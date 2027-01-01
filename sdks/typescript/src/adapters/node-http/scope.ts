import { isBoundedAuthorityVerification } from "../../bounded-authority/verification.ts";
import { snapshotData, snapshotList, viewed } from "../../brand.ts";
import { type Context, isContext, releaseContext, run, withDeadline } from "../../context.ts";
import type { Reason } from "../../errors/parity.ts";
import { adapterError, coreError } from "../../errors/types.ts";
import { decodeJson, type JsonNode } from "../../json.ts";
import type { Message } from "../../message/index.ts";
import { err, ok, type Result } from "../../result.ts";
import { decodeUtf8Fatal } from "../../runtime.ts";
import type { Verification } from "../../verification.ts";
import { latin } from "../support.ts";
import type { VerifiedRequest } from "./index.ts";

/** Configuration for binding a signed path to a principal's tenant. */
export type PathScopeOptions = Readonly<{
  /** Origin-form path with literal segments, named captures, and an optional final wildcard. */
  template: string;
  /** The name of the capture that supplies the tenant. */
  tenant: string;
  /** Map the verified principal to a tenant under the supplied context. */
  principalTenant: (principal: Verification["principal"], context: Context) =>
    Result<string> | Promise<Result<string>>;
  /** Validate every capture as a lowercase token or lowercase UUID. Defaults to token. */
  validator?: "token" | "uuid";
  /** Limit the lookup to 1 through 30,000 ms. Defaults to 1,000 ms. */
  lookupTimeoutMs?: number;
  /** Add case-sensitive query and body names to the refused names. */
  refuseNames?: readonly string[];
  /** Add lowercase HTTP field names to the refused headers. */
  refuseHeaders?: readonly string[];
}>;

/** A branded signed-path policy compiled by PathScope.create. */
export type PathScope = Readonly<{ validator: "token" | "uuid" }>;

/** The tenant and all named captures from an accepted signed path. */
export type PathBinding = Readonly<{
  tenant: string;
  captures: Readonly<Record<string, string>>;
}>;

type TemplateSegment = { literal: string } | { capture: string } | "*";
type CompiledScope = Readonly<{
  template: readonly TemplateSegment[];
  tenant: string;
  principalTenant: PathScopeOptions["principalTenant"];
  validator: PathScope["validator"];
  lookupTimeoutMs: number;
  refuseNames: ReadonlySet<string>;
  refuseHeaders: ReadonlySet<string>;
}>;
type RoutingRequest = {
  readonly url?: string | undefined;
  readonly originalUrl?: unknown;
  readonly baseUrl?: unknown;
  readonly headers: Readonly<Record<string, unknown>>;
};

const policies = new WeakMap<object, CompiledScope>();
const branded = new WeakSet<object>();
const bindings = new WeakMap<object, Result<PathBinding> | null>();
const literalSegment = /^[A-Za-z0-9._~-]{1,128}$/;
const captureName = /^[a-z][a-z0-9_]{0,31}$/;
const tokenCapture = /^[a-z0-9_-]{1,128}$/;
const uuidCapture = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const headerName = /^[!#$%&'*+.^_\x60|~0-9a-z-]+$/;

function refused(reason: Reason<"adapter">) {
  return err(adapterError(reason, "node-http", "scope", 0));
}

function safeSegment(segment: string): boolean {
  return segment !== "." && segment !== ".." && literalSegment.test(segment);
}

function compile(template: unknown): TemplateSegment[] | undefined {
  if (typeof template !== "string" || !template.startsWith("/") ||
      template.length < 2 || template.length > 2049) return;
  const parts = template.slice(1).split("/");
  if (parts.length > 64) return;
  const captures = new Set<string>();
  const compiled: TemplateSegment[] = [];
  for (const [index, part] of parts.entries()) {
    if (part === "*" && index === parts.length - 1) compiled.push("*");
    else if (part.startsWith(":")) {
      const name = part.slice(1);
      if (!captureName.test(name) || captures.has(name)) return;
      captures.add(name);
      compiled.push({ capture: name });
    } else if (safeSegment(part)) compiled.push({ literal: part });
    else return;
  }
  return compiled;
}

function names(input: unknown): readonly string[] | undefined {
  const list = snapshotList(input, 64);
  return list?.every((name): name is string =>
    typeof name === "string" && name.length > 0 && name.length <= 256 &&
    Buffer.byteLength(name) <= 256) ? list : undefined;
}

function createPathScope(options: unknown): Result<PathScope> {
  const snapshot = snapshotData(options, [
    "template", "tenant", "principalTenant", "validator", "lookupTimeoutMs", "refuseNames", "refuseHeaders",
  ]);
  if (!snapshot.ok) return refused("invalid_options");
  const attrs = snapshot.value;
  const { tenant, principalTenant } = attrs;
  const template = compile(attrs.template);
  const validator = Object.hasOwn(attrs, "validator") ? attrs.validator : "token";
  const lookupTimeoutMs = Object.hasOwn(attrs, "lookupTimeoutMs") ? attrs.lookupTimeoutMs : 1000;
  const refuseNames = names(Object.hasOwn(attrs, "refuseNames") ? attrs.refuseNames : []);
  const refuseHeaders = names(Object.hasOwn(attrs, "refuseHeaders") ? attrs.refuseHeaders : []);
  if (!template || typeof tenant !== "string" ||
      !template.some(part => part !== "*" && "capture" in part && part.capture === tenant) ||
      typeof principalTenant !== "function" ||
      (validator !== "token" && validator !== "uuid") ||
      typeof lookupTimeoutMs !== "number" || !Number.isInteger(lookupTimeoutMs) ||
      lookupTimeoutMs < 1 || lookupTimeoutMs > 30_000 ||
      !refuseNames || !refuseHeaders || !refuseHeaders.every(name => headerName.test(name))) {
    return refused("invalid_options");
  }
  const policy = viewed<PathScope>({ validator }, () => ({ validator }));
  policies.set(policy, {
    template, tenant, validator, lookupTimeoutMs,
    principalTenant: principalTenant as PathScopeOptions["principalTenant"],
    refuseNames: new Set(["tenant", "tenant_id", tenant, ...refuseNames]),
    refuseHeaders: new Set(["x-tenant", "x-tenant-id", ...refuseHeaders]),
  });
  branded.add(policy);
  return ok(policy);
}

/** Compile a policy for binding tenant context on Node requests. */
export const PathScope = Object.freeze({
  /** Validate the template and selector rules and return a branded scope policy. */
  create: (options: PathScopeOptions): Result<PathScope> => createPathScope(options),
});

function splitTarget(target: string): { path: string; query: string | null } {
  const separator = target.indexOf("?");
  return separator < 0
    ? { path: target, query: null }
    : { path: target.slice(0, separator), query: target.slice(separator + 1) };
}

function liveQuery(req: RoutingRequest, path: string): Result<string | null> {
  const url = req.url;
  if (typeof url !== "string") return refused("path_rewritten");
  const current = splitTarget(url);
  if (typeof req.originalUrl !== "string") {
    return current.path === path ? ok(current.query) : refused("path_rewritten");
  }
  const base = req.baseUrl ?? "";
  // Express adds a slash when the mounted router has no path left.
  if (typeof base !== "string" ||
      (base + current.path !== path && !(base === path && current.path === "/"))) {
    return refused("path_rewritten");
  }
  return ok(current.query);
}

function matchTemplate(template: readonly TemplateSegment[], segments: readonly string[]) {
  const captures = Object.create(null) as Record<string, string>;
  for (const [index, part] of template.entries()) {
    if (part === "*") return captures;
    const segment = segments[index];
    if (segment === undefined) return;
    if ("capture" in part) captures[part.capture] = segment;
    else if (part.literal !== segment) return;
  }
  if (segments.length === template.length) return captures;
}

function hasPath(v: Verification): boolean {
  const profile = isBoundedAuthorityVerification(v);
  return v.signature.covered.some(([name, params]) =>
    params.length === 0 && (name === "@path" || (profile && name === "@target-uri")));
}

function formDecode(text: string): string {
  // The input string represents wire bytes one-for-one, including raw form bytes.
  const decoded = text.replace(/\+|%[0-9a-f]{2}|%/gi, sequence => {
    if (sequence === "+") return " ";
    if (sequence === "%") throw new URIError();
    return String.fromCharCode(Number.parseInt(sequence.slice(1), 16));
  });
  return decodeUtf8Fatal(Buffer.from(decoded, "latin1"));
}

function appendFormKeys(name: string, keys: string[]): void {
  // Node parsers disagree on uneven brackets: qs reads both "[tenant]" and "tenant[x]y" as tenant.
  for (const part of name.split(/[[\]]/)) keys.push(part);
  const open = name.indexOf("[");
  if (open < 1 || !name.endsWith("]")) {
    keys.push(name);
    return;
  }
  keys.push(name.slice(0, open));
  let start = open + 1;
  for (let depth = 2; depth <= 32; depth++) {
    const next = name.indexOf("][", start);
    const end = next < 0 ? name.length - 1 : next;
    keys.push(name.slice(start, end));
    if (next < 0) return;
    start = next + 2;
  }
  throw new URIError();
}

function formHasSelector(form: string, refused: ReadonlySet<string>): boolean {
  const keys: string[] = [];
  for (let start = 0; start < form.length;) {
    const next = form.indexOf("&", start);
    const end = next === -1 ? form.length : next;
    const pair = form.slice(start, end);
    if (pair.length > 0) {
      const equals = pair.indexOf("=");
      const name = formDecode(equals < 0 ? pair : pair.slice(0, equals));
      if (equals >= 0) formDecode(pair.slice(equals + 1));
      appendFormKeys(name, keys);
    }
    // A selector in one pair cannot hide malformed data in a later pair.
    start = end + 1;
  }
  return keys.some(key => refused.has(key));
}

function bodyMediaType(message: Message, headers: RoutingRequest["headers"]): string | undefined {
  const types = message.fields.filter(field => field.name.toLowerCase() === "content-type");
  const live = Object.keys(headers).filter(name => name.toLowerCase() === "content-type");
  if (types.length !== 1 || live.length !== 1) return;
  const type = latin(types[0]!.value);
  const value = headers[live[0]!];
  const current = Array.isArray(value) && value.length === 1 ? value[0] : value;
  if (current !== type) return;
  const media = type.split(";", 1)[0]!;
  return /^(?:[ \t]|\r\n)*application\/([a-z0-9.+_-]+)(?:[ \t]|\r\n)*$/i.exec(media)?.[1]?.toLowerCase();
}

function inspectBody(type: string | undefined, bytes: Uint8Array, names: ReadonlySet<string>): Result<true> {
  if (type === "x-www-form-urlencoded") {
    try {
      return formHasSelector(latin(bytes), names) ? refused("scope_in_body") : ok(true);
    } catch {
      return refused("body_uninspected");
    }
  }
  if (type !== "json" && !type?.endsWith("+json")) return refused("body_uninspected");
  const size = bytes.byteLength;
  const decoded = decodeJson(bytes, {
    maxBytes: size, maxDepth: size, maxMembers: size, maxArrayLength: size, maxStringBytes: size,
    acceptNoncharacters: true,
  });
  if (!decoded.ok) return refused("body_uninspected");
  const root = decoded.value.node;
  if (!root || typeof root !== "object" || root.kind !== "object") return refused("body_uninspected");
  const pending: JsonNode[] = [root];
  while (pending.length > 0) {
    const node = pending.pop();
    if (!node || typeof node !== "object") continue;
    if (node.kind === "object") {
      for (const [name, value] of node.pairs) {
        if (names.has(name)) return refused("scope_in_body");
        pending.push(value);
      }
    } else if (node.kind === "array") {
      for (const item of node.items) pending.push(item);
    }
  }
  return ok(true);
}

async function agree(
  policy: CompiledScope, principal: Verification["principal"], tenant: string, parent: Context | undefined,
): Promise<Result<true>> {
  const child = withDeadline({ timeoutMs: policy.lookupTimeoutMs, ...(parent === undefined ? {} : { parent }) });
  if (!child.ok) return refused("tenant_mismatch");
  try {
    const result = await run(child.value, async context => {
      const lookup = await policy.principalTenant(principal, context);
      const answer = snapshotData(lookup, ["ok", "value"]);
      return ok(answer.ok && answer.value.ok === true && answer.value.value === tenant);
    });
    if (result.ok) return result.value ? ok(true) : refused("tenant_mismatch");
    return refused(result.error.reason === "deadline_exceeded" ? "tenant_lookup_timeout" : "tenant_mismatch");
  } finally {
    releaseContext(child.value);
  }
}

function hasHeader(headers: RoutingRequest["headers"], refused: ReadonlySet<string>): boolean {
  return Object.keys(headers).some(name => refused.has(name.toLowerCase()));
}

function bind(
  req: RoutingRequest, verified: VerifiedRequest | undefined, policy: CompiledScope, parent: Context | undefined,
): Result<PathBinding> | Promise<Result<PathBinding>> {
  if (!verified) return refused("unverified");
  const { capture, verification } = verified;
  if (!hasPath(verification)) return refused("path_not_covered");
  const { message } = capture;
  const target = message.rawTarget;
  if (message.targetForm !== "origin" || target === null) return refused("path_rewritten");
  const { path, query } = splitTarget(target);
  const segments = path.slice(1).split("/");
  if (!segments.every(safeSegment)) return refused("ambiguous_path");
  const current = liveQuery(req, path);
  if (!current.ok) return current;
  const captures = matchTemplate(policy.template, segments);
  if (!captures) return refused("template_mismatch");
  const validator = policy.validator === "uuid" ? uuidCapture : tokenCapture;
  if (!Object.values(captures).every(value => validator.test(value))) return refused("invalid_scope");
  const headers = req.headers;
  if (message.fields.some(field => policy.refuseHeaders.has(field.name.toLowerCase())) ||
      hasHeader(headers, policy.refuseHeaders)) return refused("scope_in_header");
  if (current.value !== query) return refused("invalid_query");
  try {
    if (query !== null && formHasSelector(query, policy.refuseNames)) return refused("scope_in_query");
  } catch {
    return refused("invalid_query");
  }
  const bytes = message.body.bytes;
  if (bytes === null) return refused("body_uninspected");
  if (bytes.length > 0) {
    const inspected = inspectBody(bodyMediaType(message, headers), bytes, policy.refuseNames);
    if (!inspected.ok) return inspected;
  }
  const tenant = captures[policy.tenant]!;
  return agree(policy, verification.principal, tenant, parent).then(agreement => {
    if (!agreement.ok) return agreement;
    // A lookup can yield to middleware. Confirm that the live boundary still matches.
    const latest = liveQuery(req, path);
    if (!latest.ok) return latest;
    const latestHeaders = req.headers;
    if (hasHeader(latestHeaders, policy.refuseHeaders)) return refused("scope_in_header");
    if (latest.value !== query) return refused("invalid_query");
    if (bytes.length > 0 && bodyMediaType(message, latestHeaders) === undefined) return refused("body_uninspected");
    return ok(viewed({ tenant, captures: viewed(captures, () => ({})) }, () => ({})));
  });
}

/** Internal entry using the Node adapter's stored verification. */
export async function bindPathScope(
  req: RoutingRequest, verified: VerifiedRequest | undefined, scope: unknown, options: unknown,
): Promise<Result<PathBinding>> {
  if (bindings.has(req)) {
    const result = refused("already_scoped");
    bindings.set(req, result);
    return result;
  }
  bindings.set(req, null);
  let result: Result<PathBinding>;
  try {
    const policy = typeof scope === "object" && scope !== null && branded.has(scope) ? policies.get(scope) : undefined;
    const attrs = snapshotData(options, ["context"]);
    const parent = attrs.ok ? attrs.value.context : undefined;
    const binding = !policy || !attrs.ok || (Object.hasOwn(attrs.value, "context") && !isContext(parent))
      ? refused("invalid_options")
      : bind(req, verified, policy, isContext(parent) ? parent : undefined);
    result = binding instanceof Promise ? await binding : binding;
  } catch {
    result = refused("invalid_options");
  }
  const replacement = bindings.get(req);
  if (replacement) return replacement;
  bindings.set(req, result);
  return result;
}

/** Read the accepted path binding or the stored scope refusal for this request. */
export function requestScope(req: unknown): Result<PathBinding> {
  const result = typeof req === "object" && req !== null ? bindings.get(req) : undefined;
  return result ?? err(coreError("scope_unbound", "binding"));
}
