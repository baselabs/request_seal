import { Agent, request } from "node:https";
import { BODY_MAX_CHUNKS } from "../constants.ts";
import type { IncomingMessage } from "node:http";
import { promises as dns } from "node:dns";
import { isIP } from "node:net";
import * as tls from "node:tls";
import { connect, checkServerIdentity, type PeerCertificate, type TLSSocket } from "node:tls";
import { X509Certificate } from "node:crypto";
import { err, ok, type Result } from "../result.ts";
import {
  withDeadline,
  isContext,
  run,
  remainingMs,
  type Context,
} from "../context.ts";
import { discoveryError } from "../errors/types.ts";
import { snapshotData } from "../brand.ts";
import { encodeBase64 } from "../bytes.ts";
import { Discovery as CoreDiscovery } from "./index.ts";
import {
  sourceUrl,
  normalizedHost,
  sourceAuthority,
  sourceOrigin,
  isDiscoverySource,
  DiscoverySource as CoreSource,
} from "./source.ts";
import { addressAllowed, parseAddress } from "./address.ts";
import {
  ensure,
  unwrap,
  failure,
  options,
  clockValue,
  systemClock,
  sslError,
  list,
} from "./support.ts";
import {
  fields, header, expiry, freshnessFields, freshnessHeaders, mediaType, mergeFreshness,
  readFreshness, responseEtag, validEtag,
} from "./headers.ts";
import { bodyDocument, type KeySet, type NotModified } from "./body.ts";
import { fromResource } from "./snapshot.ts";
import { decodeBody } from "./gzip.ts";
import {systemCertificateError} from "./node-trust.ts";
import { checkPeer, allowConnectionRetry } from "./node-connection.ts";
const lookup = dns.lookup.bind(dns);
export type DiscoverySource = import("./source.ts").DiscoverySource;
type Resource = {
  fields: ReturnType<typeof fields>;
  encoded: Uint8Array;
  decoded: Uint8Array;
  location: string;
  address: string | null;
  redirected: boolean;
} | {
  notModified: true;
  fields: ReturnType<typeof fields>;
  address: string | null;
};
function remaining(context: Context): void {
  ensure(remainingMs(context) > 0, "deadline_exceeded");
}

async function resolve(
  host: string,
  context: Context,
  servers?: readonly string[],
): Promise<string[]> {
  remaining(context);
  if (isIP(host)) return [host];
  let answers: { address: string; family: number }[];
  if (servers) {
    // An explicit independent DNS resolver never changes process/OS configuration.
    const resolver = new dns.Resolver({
      timeout: Math.ceil(remainingMs(context)),
      tries: 1,
    });
    resolver.setServers([...servers]);
    const cancel = () => resolver.cancel();
    context.signal.addEventListener("abort", cancel, { once: true });
    try {
      const found = await Promise.allSettled([
        resolver.resolve4(host),
        resolver.resolve6(host),
      ]);
      if (
        found.some(
          (r) => r.status === "rejected" && r.reason?.code === "ETIMEOUT",
        )
      )
        throw discoveryError("deadline_exceeded");
      // An authoritative NXDOMAIN on every query is a configuration error:
      // the configured domain does not exist, so retrying cannot help.
      if (
        found.every(
          (r) => r.status === "rejected" && r.reason?.code === "ENOTFOUND",
        )
      )
        throw discoveryError("domain_not_found");
      answers = found.flatMap((r, i) =>
        r.status === "fulfilled"
          ? r.value.map((address) => ({ address, family: i === 0 ? 4 : 6 }))
          : [],
      );
    } finally {
      context.signal.removeEventListener("abort", cancel);
    }
  } else {
    try {
      answers = await lookup(host, { all: true });
    } catch (error) {
      // getaddrinfo's authoritative name-not-found is the same configuration
      // error; any other resolver trouble may succeed on a later retry.
      if (
        error &&
        typeof error === "object" &&
        (error as {code?: unknown}).code === "ENOTFOUND"
      )
        throw discoveryError("domain_not_found");
      throw discoveryError("resolution_failed");
    }
  }
  remaining(context);
  ensure(
    answers.every((a) => isIP(a.address) === a.family),
    "resolution_failed",
  );
  // Match the reference resolver: IPv6 first, retaining order within each family,
  // then remove duplicates before applying the address bound.
  const addresses = [...new Set(answers.sort((a, b) => b.family - a.family).map((a) => a.address))];
  ensure(addresses.length >= 1 && addresses.length <= 64, "resolution_failed");
  return addresses;
}
/**
 * The OS trust store, or undefined when this runtime provides no usable one: Node before
 * 22.15.0 (and Deno 2.5.6) lack `tls.getCACertificates`, and a host can return an empty
 * store. Bundled roots are never a fallback (ADR 0007); callers get
 * `discovery/transport_unavailable`, the same refusal as a denied store.
 */
function systemCertificates(): string[] | undefined {
  if (typeof tls.getCACertificates !== "function") return undefined;
  try {
    const certificates = tls.getCACertificates("system");
    return certificates.length > 0 ? certificates : undefined;
  } catch (error) {
    systemCertificateError(error);
  }
}
/**
 * Check that the peer certificate names the host. An IP literal is matched against the
 * certificate's iPAddress names by OpenSSL (`X509Certificate.checkIP`), never against DNS
 * names or the subject. Node 22.23.1's `tls.checkServerIdentity` IDNA-normalizes the host
 * before testing for an IP, and `domainToASCII("::1")` is "", so every IPv6 literal fails
 * there with ERR_TLS_CERT_ALTNAME_INVALID; DNS hosts keep `tls.checkServerIdentity`.
 */
function checkHostIdentity(host: string, cert: PeerCertificate): Error | undefined {
  if (!isIP(host)) return checkServerIdentity(host, cert);
  try {
    if (new X509Certificate(cert.raw).checkIP(host) !== undefined) return undefined;
  } catch {
    // A certificate OpenSSL cannot parse names no address.
  }
  return Object.assign(new Error("certificate does not name the IP address"), {
    code: "ERR_TLS_CERT_ALTNAME_INVALID",
  });
}
function tlsSocket(
  ip: string,
  url: URL,
  source: DiscoverySource,
  context: Context,
): Promise<TLSSocket> {
  remaining(context);
  const host = normalizedHost(url),
    roots = source.cacerts;
  const ca =
    roots === "os"
      ? systemCertificates()
      : roots.map(
          (der) =>
            "-----BEGIN CERTIFICATE-----\n" +
            encodeBase64(der) +
            "\n-----END CERTIFICATE-----",
        );
  if (!ca) throw discoveryError("transport_unavailable");
  return new Promise((done, fail) => {
    const socket = connect(
      Object.assign(Object.create(null), {
        host: ip,
        port: Number(url.port || 443),
        servername: isIP(host) ? "" : host,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
        ALPNProtocols: ["http/1.1"],
        ca,
        checkServerIdentity: (_name: string, cert: PeerCertificate) =>
          checkHostIdentity(host, cert),
        lookup: () => {
          throw discoveryError("address_denied");
        },
      }),
    );
    const abort = () => {
      socket.destroy();
      fail(discoveryError("deadline_exceeded"));
    };
    context.signal.addEventListener("abort", abort, { once: true });
    const cleanup = () => context.signal.removeEventListener("abort", abort);
    socket.once("error", (error) => {
      cleanup();
      fail(sslError(error));
    });
    socket.once("secureConnect", () => {
      try {
        remaining(context);
        checkPeer({address: socket.remoteAddress, port: socket.remotePort}, ip,
          Number(url.port || 443), source.permittedAddresses);
        cleanup();
        done(socket);
      } catch (error) {
        cleanup();
        socket.destroy();
        fail(error);
      }
    });
    if (context.signal.aborted) abort();
  });
}
async function connected(
  url: URL,
  source: DiscoverySource,
  context: Context,
  servers?: readonly string[],
): Promise<TLSSocket> {
  let addresses = await resolve(normalizedHost(url), context, servers);
  ensure(
    addresses.every((ip) =>
      unwrap(addressAllowed(ip, source.permittedAddresses), "address_denied"),
    ),
    "address_denied",
  );
  if (source.addressOrder === "lowest") {
    const lowest = addresses.map((ip) => parseAddress(ip)!).reduce((best, next) =>
      next.family < best.family || next.family === best.family && next.number < best.number
        ? next
        : best,
    );
    addresses = [lowest.canonical];
  }
  let last: unknown = discoveryError("connect_failed");
  for (const ip of addresses) {
    try {
      return await tlsSocket(ip, url, source, context);
    } catch (error) {
      allowConnectionRetry(error);
      // A connect-class failure preserves an earlier TLS failure across addresses.
      if (error && typeof error === 'object' && 'reason' in error && error.reason === 'tls_failed') last = error;
      remaining(context);
    }
  }
  throw last;
}
async function get(
  url: URL,
  source: DiscoverySource,
  context: Context,
  servers?: readonly string[],
  etag?: string | null,
): Promise<{
  status: number;
  fs: ReturnType<typeof fields>;
  encoded: Uint8Array;
  address: string | null;
}> {
  const socket = await connected(url, source, context, servers);
  const address = source.addressOrder === "lowest"
    ? parseAddress(socket.remoteAddress)?.canonical ?? null
    : null;
  // HTTPS receives only an already connected, peer-checked TLS socket. No proxy,
  // pooled connection or late DNS lookup participates in this private agent.
  const agent = new Agent({
    keepAlive: false,
    maxCachedSessions: 0,
    proxyEnv: Object.create(null),
  });
  agent.createConnection = () => socket;
  let response: IncomingMessage | undefined;
  try {
    remaining(context);
    return await new Promise((done, fail) => {
      const req = request(
        Object.assign(Object.create(null), {
          hostname: normalizedHost(url),
          port: Number(url.port || 443),
          method: "GET",
          path: url.pathname + url.search,
          agent,
          maxHeaderSize: 16384,
          insecureHTTPParser: false,
          joinDuplicateHeaders: false,
          headers: {
            Host: sourceAuthority(url),
            Accept:
              source.type === "directory"
                ? "application/http-message-signatures-directory+json"
                : "application/json, application/jwk-set+json",
            "Accept-Encoding": "gzip",
            Connection: "close",
            ...(typeof etag === "string" ? {"If-None-Match": etag} : {}),
          },
          lookup: () => {
            throw discoveryError("address_denied");
          },
        }),
      );
      req.maxHeadersCount = 0;
      const abort = () => {
        req.destroy();
        socket.destroy();
        response?.destroy();
        fail(discoveryError("deadline_exceeded"));
      };
      context.signal.addEventListener("abort", abort, { once: true });
      const cleanup = () => {
        context.signal.removeEventListener("abort", abort);
        socket.removeListener("data", onWire);
      };
      const reject = (error: unknown) => {
        cleanup();
        fail(error);
        req.destroy();
        response?.destroy();
        socket.destroy();
      };
      // Observe TLS plaintext before Node's HTTP parser strips chunk framing.
      let wireBytes = 0, head = "", line = "", mode: "head" | "line" | "data" | "ending" | "done" = "head", left = 0;
      const onWire = (chunk: Buffer) => {
        try {
          remaining(context);
          wireBytes += chunk.length;
          ensure(wireBytes <= source.maxBytes * 16 + 32768, "limit");
          for (let i = 0; i < chunk.length; i++) {
            if (mode === "done") break;
            if (mode === "data" || mode === "ending") {
              const take = Math.min(left, chunk.length - i);
              left -= take; i += take - 1;
              if (left === 0) {
                if (mode === "data") { mode = "ending"; left = 2; }
                else mode = "line";
              }
              continue;
            }
            if (mode === "head") {
              head += String.fromCharCode(chunk[i]!);
              ensure(head.length <= 16384, "limit");
              if (head.endsWith("\r\n\r\n")) {
                mode = /\r\ntransfer-encoding:[ \t]*chunked[ \t]*\r\n/i.test(head) ? "line" : "done";
                head = "";
              } else ensure(head.length < 16384, "limit");
            } else {
              line += String.fromCharCode(chunk[i]!);
              ensure(line.length <= 1024, "limit");
              if (line.endsWith("\r\n")) {
                const digits = line.slice(0, -2).split(";")[0]!;
                ensure(/^[0-9a-fA-F]{1,8}$/.test(digits), "invalid_response");
                left = Number.parseInt(digits, 16);
                line = ""; mode = left === 0 ? "done" : "data";
              }
            }
          }
        } catch (error) { reject(error); }
      };
      socket.prependListener("data", onWire);
      // RFC 9110 Section 15.2: interim responses are provisional and precede
      // the final status. Five are skipped, the reference bound; a sixth
      // names a misbehaving publisher and rejects as a malformed response.
      let interims = 0;
      req.on("information", (info) => {
        if (++interims > 5)
          reject(discoveryError("invalid_response"));
      });
      req.on("upgrade", (res, upgraded) => {
        reject(discoveryError("unexpected_status", res.statusCode));
        upgraded.destroy();
      });
      req.on("error", (error) => {
        cleanup();
        const code = (error as { code?: string }).code;
        fail(
          discoveryError(
            code === "HPE_HEADER_OVERFLOW" ? "limit" : "invalid_response",
          ),
        );
      });
      req.on("response", (res) => {
        response = res;
        res.on("error", () => {
          cleanup();
          fail(discoveryError(context.signal.aborted ? "deadline_exceeded" : "invalid_response"));
        });
        try {
          remaining(context);
          ensure(
            res.statusCode !== undefined &&
              res.statusCode >= 100 &&
              res.statusCode <= 599,
            "invalid_response",
          );
          const pairs: [string, string][] = [];
          for (let i = 0; i < res.rawHeaders.length; i += 2)
            pairs.push([res.rawHeaders[i]!, res.rawHeaders[i + 1]!]);
          const fs = fields(pairs),
            length = header(fs, "content-length"),
            transfer = header(fs, "transfer-encoding");
          ensure(length === null || transfer === null, "invalid_response");
          ensure(
            transfer === null || transfer.toLowerCase() === "chunked",
            "invalid_response",
          );
          ensure(
            length === null || /^[0-9]{1,10}$/.test(length),
            "invalid_response",
          );
          if (res.statusCode !== 200) {
            cleanup();
            res.destroy();
            done({ status: res.statusCode, fs, encoded: new Uint8Array(), address });
            return;
          }
          ensure(length === null || Number(length) <= source.maxBytes, "limit");
          const chunks: Uint8Array[] = [];
          let size = 0, count = 0;
          res.on("data", (chunk: Buffer) => {
            try {
              remaining(context);
              size += chunk.length;
              ensure(++count < BODY_MAX_CHUNKS && size <= source.maxBytes, "limit");
              if (chunk.length) chunks.push(new Uint8Array(chunk));
            } catch (error) {
              cleanup();
              fail(error);
              res.destroy();
              socket.destroy();
            }
          });
          res.on("end", () => {
            try {
              remaining(context);
              ensure(
                res.complete && (length === null || Number(length) === size),
                "invalid_response",
              );
              const encoded = new Uint8Array(size);
              let offset = 0;
              for (const chunk of chunks) {
                encoded.set(chunk, offset);
                offset += chunk.length;
              }
              cleanup();
              done({ status: res.statusCode!, fs, encoded, address });
            } catch (error) {
              cleanup();
              fail(error);
            }
          });
        } catch (error) {
          cleanup();
          fail(error);
          res.destroy();
          socket.destroy();
        }
      });
      if (context.signal.aborted) abort();
      else req.end();
    });
  } finally {
    response?.destroy();
    socket.destroy();
    agent.destroy();
  }
}
function redirectUrl(current: URL, location: string): URL {
  ensure(
    location.length >= 1 &&
      location.length <= 2048 &&
      !location.includes("\\") &&
      !location.includes("#") &&
      !/[\x00-\x20\x7f-\uffff]/.test(location),
    "redirect_denied",
  );
  try {
    return sourceUrl(new URL(location, current).href);
  } catch {
    throw discoveryError("redirect_denied");
  }
}
async function resource(
  url: URL,
  source: DiscoverySource,
  context: Context,
  servers?: readonly string[],
  hops = 0,
  etag?: string | null,
): Promise<Resource> {
  const { status, fs, encoded, address } = await get(
    url,
    source,
    context,
    servers,
    etag,
  );
  if ([301, 302, 303, 307, 308].includes(status)) {
    ensure(source.maxRedirects > 0, "redirect_denied");
    ensure(hops < source.maxRedirects, "redirect_limit");
    const location = header(fs, "location");
    ensure(location !== null, "redirect_denied");
    const target = redirectUrl(url, location);
    ensure(
      source.redirectScope === "any_https" ||
        sourceOrigin(target) === sourceOrigin(sourceUrl(source.location)),
      "redirect_denied",
    );
    // A validator never crosses a redirect: the target is a different
    // resource representation.
    return resource(target, source, context, servers, hops + 1, undefined);
  }
  // RFC 9111 Section 15.4.5: 304 is valid only as the answer to the
  // conditional this client sent; an unsolicited 304 falls through to the
  // unexpected-status rejection below.
  if (status === 304 && typeof etag === "string")
    return { notModified: true, fields: fs, address };
  if (status !== 200) throw discoveryError("unexpected_status", status);
  mediaType(fs, source.type);
  const decoded = await decodeBody(
    encoded,
    header(fs, "content-encoding"),
    source.type === "cimd"
      ? Math.min(source.maxDecodedBytes, 5120)
      : source.maxDecodedBytes,
    context,
  );
  remaining(context);
  return { fields: fs, encoded, decoded, location: url.href, address, redirected: hops > 0 };
}
/** Fetch a discovery key set with bounded HTTPS, address, and redirect policies, unconditionally. A `validators` option is accepted and ignored, so this function wires directly as a cache's fetch callback; use `fetchWithValidators` for conditional revalidation. */
export async function fetch(
  source: unknown,
  input: unknown = {},
): Promise<Result<KeySet>> {
  const r = await conditional(source, input, undefined);
  // No validator was sent, so a 304 cannot occur; keep the total anyway.
  if (r.ok && "notModified" in r.value && r.value.notModified === true)
    return err(discoveryError("invalid_response"));
  return r as Result<KeySet>;
}
/** Fetch with `Discovery.validators(set)`. A matching 304 returns merged freshness without keys. */
export async function fetchWithValidators(
  source: unknown,
  validators: unknown,
  input: unknown = {},
): Promise<Result<KeySet | NotModified>> {
  try {
    if (validators === null) return await conditional(source, input, undefined);
    const { etag, freshness } = unwrap(snapshotData(validators, ["etag", "freshness"]), "invalid_options");
    ensure(validEtag(etag), "invalid_options");
    return await conditional(source, input, { etag, fields: readFreshness(freshness) });
  } catch {
    return err(discoveryError("invalid_options"));
  }
}
async function conditional(
  source: unknown,
  input: unknown,
  validator: {etag: string; fields: ReturnType<typeof fields>} | undefined,
): Promise<Result<KeySet | NotModified>> {
  try {
    ensure(isDiscoverySource(source), "invalid_source");
    if (source.cacerts === "os" && !systemCertificates()) return err(discoveryError("transport_unavailable"));
    const a = options(input, ["timeoutMs", "clock", "context", "dnsServers", "validators"]);
    const timeout = Object.hasOwn(a, "timeoutMs")
      ? a.timeoutMs
      : source.timeoutMs;
    ensure(
      Number.isSafeInteger(timeout) &&
        (timeout as number) >= 1 &&
        (timeout as number) <= 300000,
      "invalid_options",
    );
    ensure(
      !Object.hasOwn(a, "context") || isContext(a.context),
      "invalid_options",
    );
    const clock = Object.hasOwn(a, "clock") ? a.clock : systemClock;
    let servers: readonly string[] | undefined;
    if (Object.hasOwn(a, "dnsServers")) {
      servers = Object.freeze(
        Array.from(list(a.dnsServers, 16, 1), (s) => {
          ensure(
            typeof s === "string" &&
              s.length <= 64 &&
              /^[0-9a-fA-F:.\[\]]+$/.test(s),
            "invalid_options",
          );
          if (!isIP(s)) {
            const endpoint = /^(\[[0-9a-fA-F:]+\]|[0-9.]+):([0-9]+)$/.exec(s);
            ensure(
              endpoint &&
                isIP(endpoint[1]!.replace(/^\[|\]$/g, "")) &&
                Number(endpoint[2]) >= 1 &&
                Number(endpoint[2]) <= 65535,
              "invalid_options",
            );
          }
          return s;
        }),
      );
    }
    // Literal denial is synchronous validation, before scheduling any timed work.
    // Otherwise contention can replace address_denied with a dispatch deadline.
    const literal = normalizedHost(sourceUrl(source.location));
    if (isIP(literal)) ensure(unwrap(addressAllowed(literal, source.permittedAddresses), "address_denied"), "address_denied");
    const context = unwrap(
      withDeadline({
        timeoutMs: Math.min(timeout as number, source.timeoutMs),
        ...(isContext(a.context) ? { parent: a.context } : {}),
      }),
      "invalid_options",
    );
    const result = await run<KeySet | NotModified>(context, async () => {
      try {
        const url = sourceUrl(source.location);
        // A composite CIMD representation cannot be revalidated by one ETag.
        const sent = source.type === "cimd" ? undefined : validator;
        let [requestedAt] = clockValue(clock);
        let outer = await resource(url, source, context, servers, 0, sent?.etag);
        if ("notModified" in outer) {
          const tag = responseEtag(outer.fields);
          if (tag !== null) {
            ensure(sent && tag === sent.etag, "invalid_response");
            const at = clockValue(clock);
            const merged = mergeFreshness(sent.fields, freshnessFields(outer.fields));
            const freshness = freshnessHeaders(merged);
            // The merged list must fit the same header limit on subsequent revalidation.
            readFreshness(freshness);
            const fresh: NotModified = {
              notModified: true,
              etag: tag,
              fetchedAt: at[1],
              expiresAt: expiry(merged, source, at, requestedAt),
              freshness,
            };
            Object.defineProperty(fresh, "address", { value: outer.address });
            remaining(context);
            return ok(Object.freeze(fresh));
          }
          // An unidentified 304 cannot establish this representation. The
          // unconditional request gets a new clock sample under the same deadline.
          remaining(context);
          [requestedAt] = clockValue(clock);
          outer = await resource(url, source, context, servers);
          ensure(!("notModified" in outer), "invalid_response");
        }
        const at = clockValue(clock);
        if (source.type === "cimd") {
          const doc = bodyDocument(outer.decoded, source);
          ensure(doc.client_id === source.location, "client_id_mismatch");
          ensure(
            !(Object.hasOwn(doc, "jwks") && Object.hasOwn(doc, "jwks_uri")),
            "ambiguous_key_source",
          );
          if (Object.hasOwn(doc, "jwks_uri")) {
            const url = sourceUrl(doc.jwks_uri);
            ensure(
              // Compare against the origin that served this document, not the
              // configured one: a permissive redirect scope can legitimately
              // move the document to a mirror, and its jwks_uri names that
              // mirror.
              sourceOrigin(url) === sourceOrigin(sourceUrl(outer.location)),
              "redirect_denied",
            );
            // The subresource has JWKS media/body ceilings, original CIMD provenance.
            const nestedSource = unwrap(
              DiscoverySource.create({
                ...source,
                type: "jwks_uri",
                location: url.href,
              }),
              "invalid_source",
            );
            const [nestedRequestedAt] = clockValue(clock);
            const nested = await resource(url, nestedSource, context, servers);
            const nestedAt = clockValue(clock);
            // The nested subresource is always fetched unconditionally, so a
            // 304 cannot occur here; keep the rejection total anyway.
            if ("notModified" in nested)
              throw discoveryError("unexpected_status");
            const result = await fromResource(
              source,
              nested.decoded,
              nested.encoded,
              nestedAt,
              nested.fields,
              nested.location,
              expiry(outer.fields, source, at, requestedAt),
              true,
              context,
              nestedRequestedAt,
              nested.address,
              nested.redirected,
            );
            remaining(context);
            return result;
          }
        }
        const result = await fromResource(
          source,
          outer.decoded,
          outer.encoded,
          at,
          outer.fields,
          outer.location,
          undefined,
          false,
          context,
          requestedAt,
          outer.address,
          outer.redirected,
        );
        remaining(context);
        return result;
      } catch (error) {
        return failure<KeySet | NotModified>(error);
      }
    });
    return !result.ok && result.error.kind === "custody" && result.error.reason === "deadline_exceeded"
      ? err(
          discoveryError("deadline_exceeded"),
        )
      : result;
  } catch (error) {
    return failure(error, "invalid_options");
  }
}
/** Discovery resolution with the explicit Node HTTPS transport. */
export const Discovery = Object.freeze({ ...CoreDiscovery,
  /** Fetch a discovery key set through the bounded Node HTTPS transport. */
  fetch,
  /** Conditionally fetch a discovery key set (RFC 9111 Section 4.3.4). */
  fetchWithValidators });
/** Node source creation fails closed when the OS trust store is unavailable or empty. */
export const DiscoverySource = Object.freeze({
  ...CoreSource,
  /** Create a discovery source after validating Node transport options. */
  create(input: unknown): Result<import("./source.ts").DiscoverySource> {
    try {
      const result = CoreSource.create(input);
      if (result.ok && result.value.cacerts === "os" && !systemCertificates())
        return err(discoveryError("transport_unavailable"));
      return result;
    } catch (error) {
      return failure(error, "invalid_source");
    }
  },
});
