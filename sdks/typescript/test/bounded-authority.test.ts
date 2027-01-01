import assert from "node:assert/strict";
import test from "node:test";
import {
  AuthorityPolicy, AuthorityResponsePolicy, Custody, DenySet, Discovery, DiscoverySource, Idempotency, Message, Policy,
  Profile, PublicKey, Replay, ServicePolicy, createCache, createMemoryStore, isAuthorityPolicy, isAuthorityResponsePolicy,
  isServicePolicy, isVerification, ok, ruleId, serializeVerification, signAuthorityRequest, signAuthorityResponse,
  sign, signServiceRequest, verifyAuthorityRequest, verifyAuthorityResponse, verifyServiceRequest, withDeadline,
  type AuthorityResponseSpec, type BoundedAuthorityKeyResolver, type BoundedAuthorityReplayPolicy,
  type ClockReading, type KeyHandle, type Result,
  err,
} from "../src/index.ts";
import { isBoundedAuthorityVerification } from "../src/bounded-authority/verification.ts";

const origin = "https://authority.example.test";
const uuid = "00000000-0000-4000-8000-000000000001";
const spec = { origin, keyid: "deployment", idempotencyKey: null };
const authority = { ...spec, installation: uuid + ".1", version: "2028-02-29", grant: null };
const signing = { clock: () => 100, nonce: "one-use" };
const responseSpec: AuthorityResponseSpec = {
  keyid: "deployment", version: "2028-02-29", requestId: "req_abcdefghijklmnopqrstuvwxyz",
  provenance: {
    operation: "decisions.create", tenant: uuid, consumerIdentity: uuid,
    consumerCredential: uuid, build: "a".repeat(40), contract: "current-v1.0.0",
  },
  location: "/api/operations/one", retryAfter: 0,
};

function value<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}
function refusal(result: Result<unknown>, rule: string, detail: string | null = null): void {
  assert.ok(!result.ok, rule);
  assert.equal(ruleId(result.error), rule);
  if (result.error.kind === "core") assert.equal(result.error.detail, detail);
}
async function withKey(fn: (handle: KeyHandle, key: PublicKey) => Promise<void>): Promise<void> {
  const handle = value(await Custody.generate("ed25519"));
  try { await fn(handle, value(await handle.publicKey())); }
  finally { value(await handle.release()); }
}
const decode = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const header = (message: Message, name: string) =>
  decode(message.fields.find(field => field.name.toLowerCase() === name)!.value);
function field(message: Message, name: string, text: string): Message {
  const fields = message.fields.filter(field => field.name.toLowerCase() !== name);
  return value(Message.create({ ...message, fields: [...fields, { name, value: text, section: "headers" }] }));
}
function trailer(message: Message, name: string, move: boolean): Message {
  const fields = move ? message.fields.filter(field => field.name.toLowerCase() !== name) : message.fields;
  return value(Message.create({ ...message, fields, trailers: [{ name, value: header(message, name), section: "trailers" }] }));
}
const request = async (method = "GET", body = "", headers: readonly (readonly [string, string])[] = []) =>
  value(await Message.request(method, origin + "/decisions?", headers, body));
const response = async (request: Message) =>
  value(await Message.response(202, [["content-type", "application/vnd.api+json"]], '{"data":[]}', { request }));

function policyOptions(key: PublicKey) {
  return {
    origin, keyResolver: () => ok({ key, principal: "operator" }),
    freshness: { clock: () => 101, skew: 0 }, replay: "not_required" as const, testKeys: "reject" as const,
  };
}
function responseOptions(key: PublicKey) {
  const { keyResolver, freshness, testKeys } = policyOptions(key);
  return { keyResolver, freshness, testKeys };
}
function signatureCore(message: Message, label: string) {
  const [entries, signatures] = value(Profile.dictionaries(message, 1));
  const input = entries[0]![1];
  return { input, signature: signatures[label]!, components: header(message, "signature-input").slice(label.length + 1).split(";created=")[0]! };
}

test("bounded authority policies snapshot required own data and redact trust callbacks", async () => {
  await withKey(async (handle, key) => {
    const options = policyOptions(key);
    for (const [policy, branded] of [
      [value(ServicePolicy.create(options)), isServicePolicy],
      [value(AuthorityPolicy.create(options)), isAuthorityPolicy],
      [value(AuthorityResponsePolicy.create(responseOptions(key))), isAuthorityResponsePolicy],
    ] as const) {
      assert.ok(branded(policy) && Object.isFrozen(policy) && Object.isFrozen(policy.freshness));
      assert.equal(branded({ ...policy }), false);
      const view = "origin" in policy ? { origin, testKeys: "reject" } : { testKeys: "reject" };
      assert.deepEqual(JSON.parse(JSON.stringify(policy)), view);
      assert.deepEqual(Object.getOwnPropertyDescriptor(policy, Symbol.for("nodejs.util.inspect.custom"))?.value(), view);
    }
    let reads = 0;
    const unsigned = await request();
    refusal(await signServiceRequest(unsigned, { ...spec, get keyid() { reads++; return "deployment"; } }, handle, signing),
      "core/input.invalid_options");
    refusal(await signServiceRequest(unsigned, spec, handle, { get nonce() { reads++; return "one-use"; } }),
      "core/input.invalid_options");
    assert.equal(reads, 0);
    refusal(ServicePolicy.create({ ...options, origin: "https://Authority.example.test:443" }), "core/input.invalid_policy");
    refusal(AuthorityResponsePolicy.create({ ...responseOptions(key), deny: null }), "core/input.invalid_policy");
    refusal(await signAuthorityResponse(await response(unsigned), responseSpec, handle, { nonce: "extra" }),
      "core/input.invalid_options");
    refusal(await signServiceRequest(unsigned, { origin, keyid: "deployment" }, handle, signing), "core/input.invalid_options");
  });
});

test("management requests reuse a correct digest and preserve idempotency and content refusals", async () => {
  await withKey(async (handle, key) => {
    const policy = value(ServicePolicy.create(policyOptions(key)));
    const given = value(await Message.request("POST", origin + "/decisions?", [], "body", { digest: ["sha-256"] }));
    const mutation = { ...spec, idempotencyKey: "order.7" };
    const signed = value(await signServiceRequest(given, mutation, handle, signing));
    assert.equal(header(signed, "content-digest"), header(given, "content-digest"));
    assert.equal(signed.fields.filter(f => f.name.toLowerCase() === "content-digest").length, 1);
    assert.equal(header(signed, "signature-input"),
      'ba-management=("@method" "@target-uri" "content-digest" "idempotency-key");created=100;expires=160;nonce="one-use";keyid="deployment";alg="ed25519";tag="ba-management"');
    const verified = value(await verifyServiceRequest(signed, policy));
    assert.ok(isVerification(verified));
    assert.equal(verified.authorization, "not_evaluated");
    assert.deepEqual(JSON.parse(decode(value(serializeVerification(verified)))).principal,
      { kind: ["baselabs", "service_principal"], value: "operator" });
    const stored = await Idempotency.facts(signed, verified, { namespace: "orders", principal: "operator", retention: 600 });
    assert.ok(stored.ok, JSON.stringify(stored));
    const changed = value(Message.create({ ...signed, body: { state: "retained", bytes: "changed" } }));
    refusal(await verifyServiceRequest(changed, policy), "core/content.digest_mismatch");
    refusal(await signServiceRequest(field(given, "content-digest", "sha-256=:" + "A".repeat(43) + "=:"), mutation, handle, signing),
      "core/content.digest_mismatch");
    refusal(await signAuthorityRequest(given, { ...authority, idempotencyKey: "order.7" }, handle, signing),
      "core/profile.invalid_header", "content_digest");
    const unavailable = value(Message.create({ ...await request("POST"), body: { state: "unavailable" } }));
    refusal(await signServiceRequest(unavailable, mutation, handle, signing), "core/input.body_unavailable");
    refusal(await signAuthorityRequest(unavailable, { ...authority, idempotencyKey: "order.7" }, handle, signing), "core/input.invalid_message");
    refusal(await signServiceRequest(given, spec, handle, signing), "core/profile.idempotency_key_required");
    refusal(await signServiceRequest(await request(), mutation, handle, signing), "core/profile.unexpected_idempotency_key");
    refusal(await signServiceRequest(given, { ...mutation, idempotencyKey: "white space" }, handle, signing), "core/profile.invalid_idempotency_key");
    refusal(await signServiceRequest(await request("GET", "body"), spec, handle, signing), "core/profile.body_not_empty");
    refusal(await signServiceRequest(await request("PATCH"), spec, handle, signing), "core/profile.method_not_permitted");
    refusal(await signServiceRequest(signed, mutation, handle, signing), "core/fields.label_in_use");
    refusal(await verifyServiceRequest(trailer(signed, "content-digest", false), policy), "core/profile.invalid_header", "content_digest");
  });
});

test("ordered components and parameters are exact for each profile", async () => {
  await withKey(async (handle, key) => {
    const unsigned = await request(), read = value(await signAuthorityRequest(unsigned, authority, handle, signing));
    const management = value(await signServiceRequest(unsigned, spec, handle, signing));
    const mutation = await request("POST", "{}", [["content-type", "application/json"]]);
    const writing = { ...authority, idempotencyKey: "one" };
    const managementMutation = value(await signServiceRequest(mutation, { ...spec, idempotencyKey: "one" }, handle, signing));
    const authorityMutation = value(await signAuthorityRequest(mutation, writing, handle, signing));
    const authorityGrant = value(await signAuthorityRequest(mutation,
      { ...writing, grant: { grant: "a.b.c", proof: "d.e.f" } }, handle, signing));
    const reply = value(await signAuthorityResponse(await response(read), responseSpec, handle, { clock: signing.clock }));
    const servicePolicy = value(ServicePolicy.create(policyOptions(key)));
    const requestPolicy = value(AuthorityPolicy.create(policyOptions(key)));
    const responsePolicy = value(AuthorityResponsePolicy.create(responseOptions(key)));
    const cases = [
      [management, (m: Message) => verifyServiceRequest(m, servicePolicy)],
      [managementMutation, (m: Message) => verifyServiceRequest(m, servicePolicy)],
      [read, (m: Message) => verifyAuthorityRequest(m, requestPolicy)],
      [authorityMutation, (m: Message) => verifyAuthorityRequest(m, requestPolicy)],
      [authorityGrant, (m: Message) => verifyAuthorityRequest(m, requestPolicy)],
      [reply, (m: Message) => verifyAuthorityResponse(m, responsePolicy)],
    ] as const;
    for (const [signed, verify] of cases) {
      value(await verify(signed));
      const raw = header(signed, "signature-input");
      const close = raw.indexOf(");");
      const label = raw.slice(0, raw.indexOf("(") + 1);
      const components = raw.slice(label.length, close).split(" ");
      const parameters = raw.slice(close + 2).split(";");
      const checkAdjacent = async (members: string[], join: string, rebuild: (part: string) => string) => {
        for (let i = 0; i < members.length - 1; i++) {
          const swapped = [...members];
          [swapped[i], swapped[i + 1]] = [swapped[i + 1]!, swapped[i]!];
          refusal(await verify(field(signed, "signature-input", rebuild(swapped.join(join)))), "core/profile.invalid_signature_params");
        }
      };
      await checkAdjacent(components, " ", part => label + part + raw.slice(close));
      await checkAdjacent(parameters, ";", part => raw.slice(0, close + 2) + part);
      refusal(await verify(field(signed, "signature-input", raw.replace("expires=160", "expires=10000000000"))),
        "core/profile.invalid_signature_params");
      refusal(await verify(field(signed, "signature-input", raw.replace("expires=160", "expires=9999999999"))),
        "core/profile.window_exceeded");
    }
  });
});

test("authority requests enforce version, installation, grants, and retained content", async () => {
  await withKey(async (handle, key) => {
    const read = await request();
    for (const version of ["2026-02-29", "2026-02-30", "2100-02-29", "2028-02-29.0"])
      refusal(await signAuthorityRequest(read, { ...authority, version }, handle, signing),
        "core/profile.invalid_header", "bounded_authority_version");
    for (const installation of [uuid.replace("4000", "ABCD") + ".1", uuid + ".0", uuid + "." + "9".repeat(19)])
      refusal(await signAuthorityRequest(read, { ...authority, installation }, handle, signing),
        "core/profile.invalid_header", "bounded_authority_installation");
    const body = await request("PATCH", "{}", [["content-type", "application/json"]]);
    const deployment = { ...authority, idempotencyKey: "a b" };
    // The accepted 65,536-byte grant is signed in adapters-node-bounded-authority.test.ts: see "WebKit" in the runtime matrix.
    const grant = { grant: "a".repeat(59_996) + ".b.c", proof: "d.e.f" };
    const signed = value(await signAuthorityRequest(body, { ...deployment, grant }, handle, signing));
    const policy = value(AuthorityPolicy.create(policyOptions(key)));
    assert.equal(Reflect.get(value(await verifyAuthorityRequest(signed, policy)).profile, "grant"), true);
    refusal(await signAuthorityRequest(body, { ...deployment, grant: { ...grant, grant: "a".repeat(65_533) + ".b.c" } }, handle, signing),
      "core/profile.invalid_header", "ba_grant");
    refusal(await signAuthorityRequest(read, { ...authority, grant }, handle, signing), "core/profile.unexpected_grant");
    const incomplete = value(Message.create({ ...signed, fields: signed.fields.filter(f => f.name.toLowerCase() !== "ba-proof") }));
    refusal(await verifyAuthorityRequest(incomplete, policy), "core/profile.incomplete_grant");
    refusal(await signAuthorityRequest(await request("PATCH", "{}"), deployment, handle, signing),
      "core/profile.invalid_header", "content_type");
  });
});

test("decision response binds the request signature and preserves related refusals", async () => {
  await withKey(async (handle, key) => {
    const unsigned = await request();
    const sent = value(await signAuthorityRequest(unsigned, authority, handle, signing));
    const another = value(await signAuthorityRequest(unsigned, authority, handle, { ...signing, nonce: "different" }));
    const reply = value(await signAuthorityResponse(await response(sent), responseSpec, handle, { clock: signing.clock }));
    const policy = value(AuthorityResponsePolicy.create(responseOptions(key)));
    assert.equal(Reflect.get(value(await verifyAuthorityResponse(reply, policy)).profile, "status"), 202);
    const relink = (request: Message) => value(Message.create({ ...reply, relatedRequest: request }));
    refusal(await verifyAuthorityResponse(relink(another), policy), "core/crypto.invalid_signature");
    refusal(await verifyAuthorityResponse(relink(unsigned), policy), "core/profile.invalid_related_request");
    for (const name of ["signature", "signature-input"]) {
      refusal(await verifyAuthorityResponse(relink(trailer(sent, name, true)), policy), "core/profile.invalid_related_request");
      refusal(await verifyAuthorityResponse(relink(trailer(sent, name, false)), policy),
        "core/profile.invalid_header", name.replaceAll("-", "_"));
    }
    refusal(await verifyAuthorityResponse(relink(value(Message.create({ ...sent, body: { state: "retained", bytes: "changed" } }))), policy),
      "core/content.digest_mismatch");
    refusal(await verifyAuthorityResponse(trailer(reply, "location", false), policy), "core/profile.invalid_header", "location");
    refusal(await signAuthorityResponse(await response(sent), { ...responseSpec, retryAfter: 10000000000 }, handle, signing),
      "core/input.invalid_options");
    refusal(await signAuthorityResponse(await response(sent), { ...responseSpec, retryAfter: 10000000000 }, handle, { clock: signing.clock }),
      "core/profile.invalid_header", "retry_after");
  });
});

test("resolver refusal, purpose, deny, and freshness follow the verified key boundary", async () => {
  await withKey(async (handle, key) => {
    const signed = value(await signServiceRequest(await request(), spec, handle, signing));
    const options = policyOptions(key);
    const verify = (keyResolver: BoundedAuthorityKeyResolver, clock: () => ClockReading = () => 101) =>
      verifyServiceRequest(signed, value(ServicePolicy.create({ ...options, keyResolver, freshness: { clock, skew: 1 } })));
    refusal(await verify(() => ok(null)), "core/key.unknown_key");
    refusal(await verify(() => { throw Error("resolver failed"); }), "core/key.key_resolver_failed");
    refusal(await verify(async () => { throw Error("resolver failed asynchronously"); }), "core/key.key_resolver_failed");
    refusal(await verify(() => ok({ key, principal: "é".repeat(129) })), "core/key.key_resolver_failed");
    refusal(await verify(() => ok({ key, principal: "operator", issuedFor: "wrong" })), "core/key.key_issued_for_mismatch");
    const pinned = value(await Discovery.pinned([{ id: "another", key, validFrom: 1, validBefore: 160 }]));
    const pinnedResolver = value(Discovery.resolver(pinned, { algorithms: ["ed25519"], at: 101 }));
    const miss = await pinnedResolver({ keyid: "deployment" });
    assert.ok(!miss.ok && miss.error.reason === "unknown_key");
    refusal(await verify(() => err(miss.error)), "core/key.unknown_key");
    const source = value(DiscoverySource.create({ type: "jwks_uri", location: origin + "/keys" }));
    const cache = value(createCache({ clock: () => 101 }));
    const cacheResolver = value(Discovery.resolver({ source, cache }, { algorithms: ["ed25519"], clock: () => 101 }));
    value(cache.close());
    const unavailable = await cacheResolver({ keyid: "deployment" });
    assert.ok(!unavailable.ok && unavailable.error.reason === "source_unavailable");
    refusal(await verify(() => err(unavailable.error)), "core/key.key_resolver_failed");
    const deny = value(DenySet.create([value(await key.thumbprint())]));
    refusal(await verifyServiceRequest(signed, value(ServicePolicy.create({ ...options, deny }))), "core/key.key_denied");
    const untouched: BoundedAuthorityKeyResolver = () => assert.fail("freshness must precede resolution");
    refusal(await verify(untouched, () => [90, 98]), "core/freshness.created_in_future");
    value(await verify(options.keyResolver, () => [90, 99]));
    value(await verify(options.keyResolver, () => [99, 160]));
    refusal(await verify(untouched, () => [100, 161]), "core/freshness.expired");
    const deadline = value(withDeadline({ timeoutMs: 15 }));
    const slow = value(ServicePolicy.create({ ...options, keyResolver: () => new Promise(() => {}) }));
    refusal(await verifyServiceRequest(signed, slow, { context: deadline }), "custody/deadline_exceeded");
  });
});

test("replay spends once, pending claims recheck once, and generic stamps keep binary framing", async () => {
  await withKey(async (handle, key) => {
    const signed = value(await signServiceRequest(await request(), spec, handle, signing));
    const store = value(createMemoryStore({ maxEntries: 16 }));
    const namespace = new TextEncoder().encode("management");
    let reads = 0;
    const settings = { scope: "principal" as const, identifier: "nonce" as const, encoding: "framed" as const, namespace, store, timeoutMs: 1000 };
    const options = policyOptions(key);
    const immediate = value(ServicePolicy.create({
      ...options, replay: settings, freshness: { clock: () => ++reads === 1 ? 101 : 500, skew: 0 },
    }));
    const verified = value(await verifyServiceRequest(signed, immediate));
    assert.equal(reads, 1);
    assert.ok(verified.replay !== "not_required");
    assert.equal(verified.replay.retainUntil, 400);
    const expected = value(await Replay.key(signed, verified, { principal: "operator" }, "nonce", { namespace, encoding: "framed" }));
    const label = "ba-management";
    const { input, signature, components } = signatureCore(signed, label);
    const generic = value(Policy.create({
      algorithms: ["ed25519"], keyResolver: () => ok({ key, algorithm: "ed25519" }),
      components, content: "not_required", freshness: "not_evaluated", replay: "not_required",
    }));
    const extension = value(await Profile.verifyLabel(signed, generic, label, input, signature,
      { name: ["baselabs", "service"], kind: "read" }));
    assert.equal(extension.principal, "unattributed");
    assert.equal(isBoundedAuthorityVerification(verified), true);
    assert.equal(isBoundedAuthorityVerification(extension), false);
    const binary = value(await Replay.key(signed, extension, { principal: "operator" }, "nonce", { namespace, encoding: "framed" }));
    assert.ok(expected.some((byte, index) => byte !== binary[index]));

    let owner: string | undefined;
    const replay: BoundedAuthorityReplayPolicy = {
      identifier: "nonce", namespace, store, timeoutMs: 1000, spend: "caller",
      commitment: facts => { owner = facts.principal; return ok(new TextEncoder().encode(facts.identifier)); },
    };
    reads = 0;
    const pending = value(ServicePolicy.create({
      ...options, replay, freshness: { clock: () => ++reads === 1 ? 101 : 500, skew: 0 },
    }));
    const verifiedPending = value(await verifyServiceRequest(signed, pending));
    assert.equal(owner, "operator");
    assert.equal(reads, 1);
    refusal(await Replay.spend(verifiedPending.replay), "core/freshness.expired");
    assert.equal(reads, 2);
    const scope = value(ServicePolicy.create({ ...options, replay: { ...settings, scope: "credential" } }));
    refusal(await verifyServiceRequest(signed, scope), "core/replay.ambiguous_replay_scope");
    const early = { ...settings, retainUntil: 159 };
    const earlyScope = value(ServicePolicy.create({ ...options, replay: { ...early, scope: "credential" } }));
    refusal(await verifyServiceRequest(signed, earlyScope), "core/replay.ambiguous_replay_scope");
    const earlyEnd = value(ServicePolicy.create({ ...options, replay: early }));
    refusal(await verifyServiceRequest(signed, earlyEnd), "core/replay.retention_exceeded");
    refusal(ServicePolicy.create({ ...options, replay: { ...settings, identifier: { operation: ['"idempotency-key"'] } } }),
      "core/input.invalid_policy");
    const second = value(ServicePolicy.create({
      ...options, replay: settings, keyResolver: () => ok({ key, principal: "another" }),
    }));
    const competing = await Promise.all([verifyServiceRequest(signed, second), verifyServiceRequest(signed, second)]);
    assert.deepEqual(competing.map(result => result.ok ? "accepted" : result.error.reason).sort(), ["accepted", "replayed"]);
  });
});

test("decision response variants validate provenance and optional fields before cryptography", async () => {
  await withKey(async (handle, key) => {
    const sent = value(await signAuthorityRequest(await request(), authority, handle, signing));
    const unsigned = await response(sent);
    const policy = value(AuthorityResponsePolicy.create(responseOptions(key)));
    const opts = { clock: signing.clock };
    for (const location of [null, "/api/operations/ab_.~-09"]) {
      for (const retryAfter of [null, 9_999_999_999]) {
        const signed = value(await signAuthorityResponse(unsigned, { ...responseSpec, location, retryAfter }, handle, opts));
        const verified = value(await verifyAuthorityResponse(signed, policy));
        const covered = verified.signature.covered.map(([name]) => name);
        assert.equal(covered.includes("location"), location !== null);
        assert.equal(covered.includes("retry-after"), retryAfter !== null);
        for (const [name, wire] of [["location", "/api/operations/a"], ["retry-after", "1"]] as const) {
          const changed = covered.includes(name)
            ? value(Message.create({ ...signed, fields: signed.fields.filter(f => f.name.toLowerCase() !== name) }))
            : field(signed, name, wire);
          refusal(await verifyAuthorityResponse(changed, policy), "core/profile.invalid_signature_params");
        }
      }
    }

    const id = "req_abcdefghijklmnopqrstuvwxyz";
    const invalid = [
      ["requestId", "request-id", id.toUpperCase()],
      ["location", "location", "/api/operations/a/b"],
      ["location", "location", "/api/operations/" + "a".repeat(2033)],
    ] as const;
    const signed = value(await signAuthorityResponse(unsigned, responseSpec, handle, opts));
    for (const [property, name, wire] of invalid) {
      const rule = name.replaceAll("-", "_");
      refusal(await signAuthorityResponse(unsigned, { ...responseSpec, [property]: wire }, handle, opts), "core/profile.invalid_header", rule);
      refusal(await verifyAuthorityResponse(field(signed, name, wire), policy), "core/profile.invalid_header", rule);
    }
    for (const wire of ["1.5", "-1", "01", "Wed, 21 Oct 2015 07:28:00 GMT", "10000000000"])
      refusal(await verifyAuthorityResponse(field(signed, "retry-after", wire), policy), "core/profile.invalid_header", "retry_after");

    const name = "bounded-authority-provenance";
    const canonical = header(signed, name);
    const [first, second, ...rest] = canonical.split(", ");
    for (const wire of [canonical.replace(", ", ",  "), [second, first, ...rest].join(", "),
      canonical + ', source="extra"', canonical.replace('operation="decisions.create"', "operation=decisions.create")])
      refusal(await verifyAuthorityResponse(field(signed, name, wire), policy), "core/profile.invalid_header", "bounded_authority_provenance");
    for (const [member, value] of [["operation", "_create"], ["tenant", "not-a-uuid"], ["build", "A".repeat(40)],
      ["contract", "v1.0.0"], ["consumerIdentity", "not-an-id"], ["consumerCredential", "not-an-id"]] as const)
      refusal(await signAuthorityResponse(unsigned, { ...responseSpec,
        provenance: { ...responseSpec.provenance, [member]: value } }, handle, opts),
        "core/profile.invalid_header", "bounded_authority_provenance");

    const undotted = value(await signAuthorityResponse(unsigned, { ...responseSpec,
      provenance: { ...responseSpec.provenance, operation: "read" } }, handle, opts));
    value(await verifyAuthorityResponse(undotted, policy));
    const empty = value(await Message.response(202, [["content-type", "application/json"]], "", { request: sent }));
    refusal(await signAuthorityResponse(empty, responseSpec, handle, opts), "core/profile.body_required");
    refusal(await signAuthorityResponse(unsigned, responseSpec, handle, { clock: () => 9_999_999_999, lifetime: 1 }),
      "core/freshness.invalid_clock");
    refusal(await signAuthorityResponse(signed, responseSpec, handle, opts), "core/fields.label_in_use");
  });
});

test("authority request mutations enforce exact headers, labels, versions and windows", async () => {
  await withKey(async (handle, key) => {
    const policy = value(AuthorityPolicy.create(policyOptions(key)));
    const read = await request();
    const post = await request("POST", "{}", [["content-type", "application/json"]]);
    const mutation = { ...authority, idempotencyKey: "k".repeat(255) };
    const signed = value(await signAuthorityRequest(post, mutation, handle, signing));
    value(await verifyAuthorityRequest(signed, policy));
    for (const idempotencyKey of ["k".repeat(256), " leading", "trailing ", "\t", "é"]) {
      refusal(await signAuthorityRequest(post, { ...mutation, idempotencyKey }, handle, signing), "core/profile.invalid_idempotency_key");
      refusal(await verifyAuthorityRequest(field(signed, "idempotency-key", idempotencyKey), policy), "core/profile.invalid_idempotency_key");
    }
    for (const [name, bytes] of [
      ["bounded-authority-installation", uuid + ".01"], ["bounded-authority-version", "2026-11-26.01"],
      ["content-digest", "sha-256=:nope:"],
    ] as const) refusal(await verifyAuthorityRequest(field(signed, name, bytes), policy),
      "core/profile.invalid_header", name.replaceAll("-", "_"));

    const authorityGet = value(await signAuthorityRequest(read, authority, handle, { ...signing, lifetime: 300 }));
    value(await verifyAuthorityRequest(authorityGet, policy));
    const wrongTag = header(authorityGet, "signature-input").replace('tag="ba-authority"', 'tag="other"');
    refusal(await verifyAuthorityRequest(field(authorityGet, "signature-input", wrongTag), policy), "core/profile.invalid_signature_params");
    const wrongAlg = header(authorityGet, "signature-input").replace('alg="ed25519"', 'alg="other"');
    refusal(await verifyAuthorityRequest(field(authorityGet, "signature-input", wrongAlg), policy), "core/profile.invalid_signature_params");
    const proofTrailer = value(Message.create({ ...authorityGet,
      trailers: [{ name: "ba-proof", section: "trailers", value: "a.b.c" }] }));
    refusal(await verifyAuthorityRequest(proofTrailer, policy), "core/profile.invalid_header", "ba_proof");
    refusal(await signAuthorityRequest(read, { ...authority, keyid: "key~1" }, handle, signing), "core/profile.invalid_keyid");
    refusal(await signAuthorityRequest(read, authority, handle, { ...signing, nonce: "invalid nonce" }), "core/profile.invalid_nonce");
    refusal(await signAuthorityRequest(read, authority, handle, { ...signing, clock: () => 9_999_999_941 }), "core/freshness.invalid_clock");
    refusal(await signAuthorityRequest(await request("PUT"), authority, handle, signing), "core/profile.method_not_permitted");
    refusal(await signAuthorityRequest(await request("GET", "{}"), authority, handle, signing), "core/profile.body_not_empty");
    const differentlySealed = value(await sign(read, { label: "other", signatureInput: '("@method")', algorithm: "ed25519" }, handle));
    refusal(await signAuthorityRequest(differentlySealed, authority, handle, signing), "core/profile.unexpected_label");

    // Published Web Bot Auth protocol-00 directory example, Section 5.2.1.
    const published = value(await PublicKey.import({
      kty: "OKP", crv: "Ed25519", x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
    }));
    const keyResolver = () => ok({ key: published, principal: "fixture" });
    refusal(await verifyAuthorityRequest(authorityGet, value(AuthorityPolicy.create({ ...policyOptions(key), keyResolver }))),
      "core/profile.test_key_rejected");
    refusal(await verifyAuthorityRequest(authorityGet, value(AuthorityPolicy.create({ ...policyOptions(key), keyResolver, testKeys: "allow" }))),
      "core/crypto.invalid_signature");
    const responsePolicy = value(AuthorityResponsePolicy.create({ ...responseOptions(key), keyResolver }));
    const responseSigned = value(await signAuthorityResponse(await response(authorityGet), responseSpec, handle, { clock: signing.clock }));
    refusal(await verifyAuthorityResponse(responseSigned, responsePolicy), "core/profile.test_key_rejected");
  });
});

test("credential scope crosses key rotation while key scope distinguishes the two keys", async () => {
  await withKey(async (first, firstKey) => withKey(async (second, secondKey) => {
    const unsigned = await request();
    const a = value(await signServiceRequest(unsigned, { ...spec, keyid: "first" }, first, signing));
    const b = value(await signServiceRequest(unsigned, { ...spec, keyid: "second" }, second, signing));
    const resolver: BoundedAuthorityKeyResolver = ({ keyid }) => {
      const key = keyid === "first" ? firstKey : keyid === "second" ? secondKey : null;
      return ok(key && { key, principal: "operator", credentialId: "credential" });
    };
    for (const scope of ["principal", "credential", "key"] as const) {
      const replay = { scope, identifier: "nonce" as const, spend: "caller" as const,
        namespace: new TextEncoder().encode(scope), store: value(createMemoryStore({ maxEntries: 16 })), timeoutMs: 1000 };
      const policy = value(ServicePolicy.create({ ...policyOptions(firstKey), keyResolver: resolver, replay }));
      const first = value(await verifyServiceRequest(a, policy));
      const second = value(await verifyServiceRequest(b, policy));
      value(await Replay.spend(first.replay));
      const spent = await Replay.spend(second.replay);
      if (scope === "key") value(spent);
      else refusal(spent, "core/replay.replayed");
    }
  }));
});

test("operation replay binds mandatory read components after authentication", async () => {
  await withKey(async (handle, key) => {
    const store = value(createMemoryStore({ maxEntries: 16 }));
    const namespace = new TextEncoder().encode("operations");
    const identifier = { operation: ['"@method"', '"@target-uri"'] };
    const policy = value(AuthorityPolicy.create({
      ...policyOptions(key),
      replay: { scope: "principal", identifier, namespace, store, timeoutMs: 1000, encoding: "framed" },
    }));
    const sealed = async (path: string, nonce: string) =>
      value(await signAuthorityRequest(value(await Message.request("GET", origin + path, [], "")), authority, handle,
        { ...signing, nonce }));
    const original = await sealed("/decisions?target=one", "one-use");
    const alternate = await sealed("/decisions?target=two", "one-use");
    const reissued = await sealed("/decisions?target=one", "new-nonce");
    const changed = value(Message.create({ ...original, rawTarget: "/decisions?target=changed" }));
    refusal(await verifyAuthorityRequest(changed, policy), "core/crypto.invalid_signature");
    const first = value(await verifyAuthorityRequest(original, policy));
    const second = value(await verifyAuthorityRequest(alternate, policy));
    const a = value(await Replay.key(original, first, { principal: "operator" }, identifier, { namespace, encoding: "framed" }));
    const b = value(await Replay.key(alternate, second, { principal: "operator" }, identifier, { namespace, encoding: "framed" }));
    assert.ok(a.some((byte, index) => byte !== b[index]));
    refusal(await verifyAuthorityRequest(reissued, policy), "core/replay.replayed");
  });
});

test("request commitments see verified credential facts and ignore a changed body", async () => {
  await withKey(async (handle, key) => {
    const mutation = value(await signAuthorityRequest(
      await request("POST", "{}", [["content-type", "application/json"]]),
      { ...authority, idempotencyKey: "operation" }, handle, signing,
    ));
    const commitments: { principal: string; credentialId: string | undefined; purpose: string | null | undefined }[] = [];
    const replay: BoundedAuthorityReplayPolicy = {
      identifier: "nonce", namespace: new TextEncoder().encode("authority"),
      store: value(createMemoryStore({ maxEntries: 16 })), timeoutMs: 1000,
      commitment: facts => {
        commitments.push({ principal: facts.principal, credentialId: facts.credentialId, purpose: facts.issuedFor });
        assert.equal(facts.created, 100);
        assert.equal(facts.expires, 160);
        assert.equal(facts.keyid, "deployment");
        assert.equal(facts.profile.kind, "mutation");
        return ok(new TextEncoder().encode(facts.identifier));
      },
    };
    const policy = value(AuthorityPolicy.create({
      ...policyOptions(key), keyResolver: () => ok({ key, principal: "operator", credentialId: "holder" }), replay,
    }));
    const changed = value(Message.create({ ...mutation, body: { state: "retained", bytes: "{} " } }));
    refusal(await verifyAuthorityRequest(changed, policy), "core/content.digest_mismatch");
    assert.equal(commitments.length, 0);
    const verified = value(await verifyAuthorityRequest(mutation, policy));
    assert.ok(verified.replay !== "not_required");
    assert.equal(verified.replay.retainUntil, 160);
    assert.deepEqual(commitments, [{ principal: "operator", credentialId: "holder", purpose: null }]);
  });
});
