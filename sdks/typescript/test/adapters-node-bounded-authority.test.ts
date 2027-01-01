import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import type { IncomingMessage, ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect, createSecureServer, type Http2ServerRequest, type Http2ServerResponse } from "node:http2";
import nativeTest from "node:test";
import {
  AuthorityPolicy, AuthorityResponsePolicy, Custody, Message, ServicePolicy, createMemoryStore, ok, ruleId,
  signAuthorityRequest, signAuthorityResponse, signServiceRequest, verifyAuthorityRequest, verifyAuthorityResponse,
  type Result,
} from "../src/index.ts";
import { captureRequest, PathScope, requestScope, scopeRequest, verification, verifyRequest } from "../src/adapters/node-http/index.ts";
import { peer } from "./support/discovery-peer.ts";
import { nodeAdapterTest } from "./support/node-adapter-test.ts";

const test = nodeAdapterTest(import.meta.url);

const origin = "https://authority.example.test";
const path = "/tenants/acme/decisions?";
const version = "2026-11-26";
const uuid = "00000000-0000-4000-8000-000000000001";
const reply = {
  keyid: "response", version, requestId: "req_abcdefghijklmnopqrstuvwxyz", retryAfter: 0,
  location: "/api/operations/one",
  provenance: { operation: "decisions.create", tenant: uuid, consumerIdentity: uuid,
    consumerCredential: uuid, build: "a".repeat(40), contract: "current-v1.0.0" },
};
const clock = () => 100;
const freshness = { clock: () => 101, skew: 0 };
function value<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}
const pathScope = value(PathScope.create({
  template: "/tenants/:tenant/decisions",
  tenant: "tenant",
  principalTenant(principal) {
    assert.ok(principal !== "unattributed" && "value" in principal);
    assert.equal(principal.value, "sender");
    assert.equal(principal.kind[0], "baselabs");
    assert.ok(principal.kind[1] === "service_principal" || principal.kind[1] === "authority_principal");
    return ok("acme");
  },
}));
function failure(result: Result<unknown>, reason: string, source?: string): void {
  assert.ok(!result.ok);
  assert.equal(result.error.kind, "adapter");
  assert.equal(result.error.reason, reason);
  if (source !== undefined) {
    assert.ok(result.error.source);
    assert.equal(ruleId(result.error.source), source);
  }
}
const wireFields = (message: Message): [string, string][] =>
  message.fields.map(f => [f.name, Buffer.from(f.value).toString("latin1")]);
function rawFields(headers: readonly string[]): [string, string][] {
  const result: [string, string][] = [];
  for (let i = 0; i < headers.length; i += 2) {
    const name = headers[i]!;
    if (!name.startsWith(":")) result.push([name, headers[i + 1]!]);
  }
  return result;
}
async function collect(stream: AsyncIterable<Uint8Array | string>): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  for await (const data of stream) chunks.push(Buffer.from(data));
  return new Uint8Array(Buffer.concat(chunks));
}
async function receive(res: IncomingMessage, request: Message): Promise<Message> {
  return value(await Message.response(res.statusCode, rawFields(res.rawHeaders), await collect(res), { request }));
}

const wrongTenant = value(PathScope.create({
  template: "/tenants/:tenant/decisions", tenant: "tenant", principalTenant: () => ok("other"),
}));

nativeTest("a grant of 65,536 bytes signs and verifies", async () => {
  const signer = value(await Custody.generate("ed25519"));
  try {
    const key = value(await signer.publicKey());
    const body = value(await Message.request("PATCH", origin + path, [["content-type", "application/json"]], "{}"));
    const grant = { grant: "a".repeat(65_532) + ".b.c", proof: "d.e.f" };
    assert.equal(grant.grant.length, 65_536);
    const signed = value(await signAuthorityRequest(body, {
      origin, keyid: "deployment", idempotencyKey: "one", installation: uuid + ".1", version, grant,
    }, signer, { clock, nonce: "large-grant" }));
    const policy = value(AuthorityPolicy.create({ origin, keyResolver: () => ok({ key, principal: "sender" }),
      freshness, replay: "not_required", testKeys: "reject" }));
    assert.equal(Reflect.get(value(await verifyAuthorityRequest(signed, policy)).profile, "grant"), true);
  } finally { value(await signer.release()); }
});

test("authority exchange over TLS uses the verified canonical origin and exact raw target", { timeout: 30_000 }, async () => {
  const sender = value(await Custody.generate("ed25519")), serverSigner = value(await Custody.generate("ed25519"));
  const senderKey = value(await sender.publicKey()), serverKey = value(await serverSigner.publicKey());
  const store = value(createMemoryStore({ maxEntries: 16 }));
  const resolver = () => ok({ key: senderKey, principal: "sender" });
  const base = { origin, keyResolver: resolver, freshness, testKeys: "reject" as const };
  const replay = { scope: "principal" as const, identifier: "nonce" as const,
    namespace: new TextEncoder().encode("decision"), store, timeoutMs: 1000 };
  const policy = value(AuthorityPolicy.create({ ...base, replay }));
  const callerSpend = value(AuthorityPolicy.create({ ...base, replay: { ...replay, spend: "caller" } }));
  const wrong = value(AuthorityPolicy.create({ ...base, origin: "https://other.example.test",
    keyResolver: () => assert.fail("origin mismatch must precede key resolution"), replay: "not_required" }));
  const service = value(ServicePolicy.create({ ...base, replay }));
  const responsePolicy = value(AuthorityResponsePolicy.create({
    keyResolver: () => ok({ key: serverKey, principal: "responder" }), freshness, testKeys: "reject",
  }));
  let problem: unknown;
  async function serve(req: IncomingMessage, res: ServerResponse) {
    const proxy = Object.hasOwn(req.headers, "forwarded");
    const c = value(await captureRequest(req, proxy
      ? { trustedProxies: { peers: ["127.0.0.1/32"], field: "forwarded" } } : {}));
    assert.equal(c.origin.source, proxy ? "forwarded" : "connection");
    assert.equal(c.message.rawTarget, path);
    if (req.headers["x-test"] === "wrong-origin") {
      failure(await verifyRequest(req, wrong, { label: "ba-authority" }), "request_rejected", "core/profile.origin_mismatch");
      failure(verification(req), "request_rejected", "core/profile.origin_mismatch");
      failure(await verifyRequest(req, policy, { label: "ba-authority" }), "already_verified");
      res.statusCode = 401;
      res.end();
      return;
    }
    const testCase = req.headers["x-test"];
    if (testCase === "management" || testCase === "management-mismatch" || testCase === "management-rewrite") {
      const verified = value(await verifyRequest(req, service, { label: "ba-management" }));
      assert.equal(verified.message.authority, "authority.example.test");
      assert.deepEqual(verified.verification.principal, { kind: ["baselabs", "service_principal"], value: "sender" });
      if (testCase === "management-rewrite") req.url = "/tenants/other/decisions?";
      const scoped = await scopeRequest(req, testCase === "management-mismatch" ? wrongTenant : pathScope);
      assert.equal(requestScope(req), scoped);
      if (testCase === "management") assert.equal(value(scoped).tenant, "acme");
      else failure(scoped, testCase === "management-rewrite" ? "path_rewritten" : "tenant_mismatch");
      res.statusCode = scoped.ok ? 204 : 403;
      res.end();
      return;
    }
    for (const [rejected, options] of [
      [policy, { label: "wrong" }], [policy, { label: "ba-authority", representation: null }],
      [policy, { label: "ba-authority", digestState: null }], [callerSpend, { label: "ba-authority" }],
      [responsePolicy, { label: "ba-authority-response" }],
    ] as const) failure(await verifyRequest(req, rejected, options), "invalid_options");
    const verified = value(await verifyRequest(req, policy, { label: "ba-authority" }));
    assert.equal(verified.message.authority, "authority.example.test");
    assert.equal(verified.message.rawTarget, path);
    assert.equal(value(verification(req)), verified.verification);
    assert.equal(Buffer.from(verified.bytes).toString(), '{"decision":"check"}');
    assert.deepEqual(verified.verification.principal, { kind: ["baselabs", "authority_principal"], value: "sender" });
    assert.equal(value(await scopeRequest(req, pathScope)).tenant, "acme");
    failure(await verifyRequest(req, policy, { label: "ba-authority" }), "already_verified");
    const message = value(await Message.response(202, [["content-type", "application/vnd.api+json"]], '{"data":[]}',
      { request: verified.message }));
    const signed = value(await signAuthorityResponse(message, reply, serverSigner, { clock }));
    res.statusCode = signed.status!;
    for (const [name, field] of wireFields(signed)) res.setHeader(name, field);
    res.end(signed.body.bytes);
  }

  const tls = await peer((req, res) => {
    void serve(req, res).catch(error => { problem = error; res.statusCode = 500; res.end(); });
  });
  const send = (message: Message, additional: readonly (readonly [string, string])[]) => new Promise<Message>((resolve, reject) => {
    const req = httpsRequest({
      hostname: "127.0.0.1", port: tls.port, method: message.method!, path: message.rawTarget!, agent: false,
      ca: new X509Certificate(tls.ca).toString(),
      headers: [...wireFields(message), ...additional, ["Content-Length", String(message.body.bytes?.length ?? 0)]]
        .flatMap(([name, field]) => [name, field]),
    }, res => { void receive(res, message).then(resolve, reject); });
    req.on("error", reject);
    req.end(message.body.bytes);
  });
  try {
    const request = value(await Message.request("POST", origin + path, [["content-type", "application/json"]], '{"decision":"check"}'));
    for (const [nonce, route] of [["direct", [["Host", "Authority.example.test:443"]]],
      ["proxy", [["Host", "internal.example.test:9443"], ["Forwarded", 'proto=https;host="Authority.example.test:443"']]]] as const) {
      const signed = value(await signAuthorityRequest(request, { origin, keyid: "sender", version, installation: uuid + ".1",
        idempotencyKey: "one", grant: null }, sender, { clock, nonce }));
      if (nonce === "direct") {
        const refused = await send(signed, [...route, ["X-Test", "wrong-origin"]]);
        assert.equal(refused.status, 401, String(problem));
      }
      const response = await send(signed, route);
      assert.equal(response.status, 202, String(problem));
      value(await verifyAuthorityResponse(response, responsePolicy));
    }
    for (const [testCase, status] of [["management", 204], ["management-mismatch", 403], ["management-rewrite", 403]] as const) {
      const management = value(await signServiceRequest(
        value(await Message.request("POST", origin + path, [["content-type", "application/json"]], '{"operation":"check"}')),
        { origin, keyid: "sender", idempotencyKey: "one" }, sender, { clock, nonce: testCase },
      ));
      const response = await send(management, [["Host", "Authority.example.test:443"], ["X-Test", testCase]]);
      assert.equal(response.status, status, String(problem));
    }
  } finally {
    await tls.close();
    tls.tlsOptions.key.fill(0);
    await sender.release();
    await serverSigner.release();
  }
});

test("HTTP/2 authority capture retains the exact target and authenticates the selected origin", { timeout: 30_000 }, async () => {
  const signer = value(await Custody.generate("ed25519"));
  const key = value(await signer.publicKey());
  const policy = value(AuthorityPolicy.create({
    origin, keyResolver: () => ok({ key, principal: "sender" }), freshness, replay: "not_required", testKeys: "reject",
  }));
  const tls = await peer((_req, res) => res.end());
  await tls.close();
  const server = createSecureServer({ key: Buffer.from(tls.tlsOptions.key), cert: Buffer.from(tls.tlsOptions.cert) });
  let problem: unknown;
  async function serve(req: Http2ServerRequest, res: Http2ServerResponse) {
    value(await captureRequest(req));
    const verified = value(await verifyRequest(req, policy, { label: "ba-authority" }));
    assert.equal(verified.message.rawTarget, path);
    assert.equal(verified.message.transport.httpVersion, "http2");
    assert.equal(verified.message.authority, "authority.example.test");
    assert.equal(value(await scopeRequest(req, pathScope)).tenant, "acme");
    res.statusCode = 204;
    res.end();
  }
  server.on("request", (req, res) => {
    void serve(req, res).catch(error => { problem = error; res.statusCode = 500; res.end(); });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const client = connect(`https://127.0.0.1:${address.port}`, { ca: new X509Certificate(tls.ca).toString() });
  try {
    const request = value(await signAuthorityRequest(value(await Message.request("GET", origin + path, [], "")),
      { origin, keyid: "sender", installation: uuid + ".1", idempotencyKey: null, version, grant: null }, signer, { clock, nonce: "h2" }));
    const stream = client.request({
      ":method": request.method!, ":authority": "Authority.example.test:443", ":path": request.rawTarget!,
      ...Object.fromEntries(wireFields(request).map(([name, field]) => [name.toLowerCase(), field])),
    });
    const response = once(stream, "response");
    const drained = once(stream, "end");
    stream.resume();
    const [headers] = await response;
    assert.equal(headers[":status"], 204, String(problem));
    await drained;
  } finally {
    client.destroy();
    await new Promise<void>(done => server.close(() => done()));
    tls.tlsOptions.key.fill(0);
    await signer.release();
  }
});
