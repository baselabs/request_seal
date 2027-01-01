import test from "node:test";
import assert from "node:assert/strict";
import {
  Custody, Discovery, DiscoverySource, Message, Policy, PublicKey, Telemetry,
  createCache, encodeBase64Url, isKeySet, isPinnedKeySet, isPinnedResolution, isResolution,
  ok, sign, verify, type Result, type TelemetryEvent,
} from "../src/index.ts";
import { discoveryError } from "../src/errors/types.ts";
import { lookup } from "../src/discovery/body.ts";

// RFC 8037 Appendix A.2 and A.3.
const published = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
const thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
const algorithms = ["ed25519"];
const id = "retired-directory-canary";
const from = 50, before = 100;
const component = '("@method")';

function value<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}

function refused(result: Result<unknown>, reason: string, kind = "discovery") {
  assert.equal(result.ok, false, reason);
  if (!result.ok) {
    assert.equal(result.error.kind, kind);
    assert.equal(result.error.reason, reason);
    assert.doesNotMatch(JSON.stringify(result), /retired-directory-canary|kPrK_qmx|11qYAYKx/);
    if (result.error.kind === "core") assert.equal(result.error.layer, "key");
  }
}

test("the portable address check admits only public literals and exact exceptions", () => {
  for (const address of ["8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1"])
    assert.equal(value(Discovery.checkAddress(address)), true, address);
  for (const address of ["127.0.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::1", "2001:db8::1"])
    refused(Discovery.checkAddress(address), "address_denied");
  assert.equal(value(Discovery.checkAddress("0:0:0:0:0:0:0:1", { permitted: ["::1"] })), true);
  assert.equal(value(Discovery.checkAddress("::FFFF:127.0.0.1", { permitted: ["::ffff:7f00:1"] })), true);
  refused(Discovery.checkAddress("::ffff:127.0.0.1", { permitted: ["127.0.0.1"] }), "address_denied");
  for (const address of ["fe80::1%eth0", "[::1]", "localhost", "0177.0.0.1", "1.2.3.256"])
    refused(Discovery.checkAddress(address), "address_denied");
  for (const options of [{ extra: true }, { permitted: "127.0.0.1" }, { permitted: ["127.0.0.0/8"] },
    { permitted: Array<string>(17).fill("127.0.0.1") }, { permitted: ["fe80::1%eth0"] }])
    refused(Discovery.checkAddress("not-an-ip", options), "invalid_options");
  assert.equal(value(Discovery.checkAddress("127.0.0.1", { permitted: Array<string>(16).fill("127.0.0.1") })), true);
});

test("caller snapshots expose only valid bounded validators and never claim a peer address", async () => {
  const source = value(DiscoverySource.create({
    type: "jwks_uri", location: "https://publisher.example/keys", addressOrder: "lowest",
  }));
  const body = new TextEncoder().encode(JSON.stringify({ keys: [published] }));
  const snapshot = (tag: string) => Discovery.resolver.fromSnapshot(source, body, from, [
    ["content-type", "application/jwk-set+json"], ["cache-control", "max-age=60"], ["etag", tag],
  ]);
  for (const tag of ['""', 'W/"v1"', `"${"x".repeat(510)}"`, '"\xff"']) {
    const set = value(await snapshot(tag));
    assert.equal(set.address, null);
    assert.equal(set.keys[thumbprint]?.address, null);
    assert.deepEqual(Discovery.validators(set), { etag: tag, freshness: [["cache-control", "max-age=60"]] });
  }
  for (const tag of ["unquoted", 'w/"v1"', '"with space"', '"a", "b"', `"${"x".repeat(511)}"`]) {
    const set = value(await snapshot(tag));
    assert.equal(set.etag, null, tag);
    assert.equal(Discovery.validators(set), null);
  }
});

test("pinned windows, option precedence and public key restrictions", async () => {
  const key = value(await PublicKey.import(published));
  const equal = value(await PublicKey.import({ ...published }));
  const entry = { id, key, validFrom: from, validBefore: before };
  const set = value(await Discovery.pinned([entry]));
  const opts = { algorithms };
  assert.ok(isPinnedKeySet(set) && Object.isFrozen(set));
  assert.equal(isPinnedKeySet({ ...set }), false);
  assert.equal(isKeySet(set), false);
  const resolution = value(set.keyAt(id, [from, before - 1], { ...opts, embedded: equal }));
  assert.equal(resolution.key, key);
  assert.equal(resolution.keyId, id);
  assert.equal(resolution.thumbprint, thumbprint);
  assert.equal(resolution.algorithm, "ed25519");
  assert.ok(isPinnedResolution(resolution) && Object.isFrozen(resolution));
  assert.equal(isResolution(resolution), false);
  assert.equal(isPinnedResolution({ ...resolution }), false);
  const view = { kind: "PinnedResolution", algorithm: "ed25519", validFrom: from, validBefore: before };
  assert.deepEqual(JSON.parse(JSON.stringify(resolution)), view);
  const inspect = Object.getOwnPropertyDescriptor(resolution, Symbol.for("nodejs.util.inspect.custom"))?.value;
  assert.equal(typeof inspect, "function");
  assert.deepEqual(inspect(), view);
  const preferred = value(set.keyAt(id, from, { algorithms: ["ecdsa-p256-sha256", { jws: "EdDSA" }, "ed25519"] }));
  assert.deepEqual(preferred.algorithm, { jws: "EdDSA" });
  value(set.keyAt(id, from, opts));
  value(set.keyAt(id, before - 1, opts));
  for (const at of [from - 1, before, [from - 1, from], [before - 1, before]])
    refused(set.keyAt(id, at, { algorithms: ["ecdsa-p256-sha256"] }), "key_not_valid_at");
  for (const at of [-1, 253402300800, [before, from], [from, "unbounded"], () => from])
    refused(set.keyAt("absent", at, opts), "invalid_options");
  for (const options of [{ algorithms: [] }, { ...opts, embedded: null }, { ...opts, extra: 1 }])
    refused(set.keyAt("absent", from, options), "invalid_options");
  for (const invalid of ["unknown", "bad\tid", "a".repeat(257)])
    refused(set.keyAt(invalid, from, opts), "unknown_key");
  refused(set.keyAt(id, from, { algorithms: ["ecdsa-p256-sha256"] }), "unknown_key");
  for (const restrictions of [{ alg: "EdDSA" }, { key_ops: ["verify"] }]) {
    const restricted = value(await PublicKey.import({ ...published, ...restrictions }));
    const another = value(await PublicKey.import({ ...published, ...restrictions }));
    const pinned = value(await Discovery.pinned([{ ...entry, key: restricted }]));
    value(pinned.keyAt(id, from, { ...opts, embedded: another }));
    refused(pinned.keyAt(id, from, { ...opts, embedded: key }), "embedded_key_mismatch");
    refused(set.keyAt(id, from, { ...opts, embedded: restricted }), "embedded_key_mismatch");
    refused(set.keyAt(id, from, { algorithms: ["ecdsa-p256-sha256"], embedded: restricted }), "unknown_key");
    refused(await Discovery.pinned([entry, { ...entry, id: "alias", key: restricted }]), "invalid_key_set");
  }
  const ongoing = value(await Discovery.pinned([{ ...entry, validBefore: "unbounded" }]));
  value(ongoing.keyAt(id, [from, 253402300799], opts));
  refused(await lookup(set, id, algorithms, from), "invalid_options");
  const cache = value(createCache());
  const source = value(DiscoverySource.create({ type: "jwks_uri", location: "https://publisher.example/keys" }));
  try {
    refused(await cache.refresh(source, set), "invalid_options");
  } finally { value(cache.close()); }
});

test("pinned construction refuses accessors and snapshots entries at the call", async () => {
  const key = value(await PublicKey.import(published));
  const entry = { id, key, validFrom: from, validBefore: before };
  const entries = [entry];
  const pending = Discovery.pinned(entries);
  entries.length = 0;
  entry.validBefore = from;
  const set = value(await pending);
  value(set.keyAt(id, from, { algorithms }));
  let reads = 0;
  const valid = { ...entry, validBefore: before };
  const accessor = { ...valid, get validBefore() { reads++; return before; } };
  const accessorList = [valid];
  Object.defineProperty(accessorList, 0, { get() { reads++; return valid; } });
  for (const malformed of [[], null, [valid, valid], [entry], [accessor], accessorList,
    [{ ...valid, id: "" }], [{ ...valid, id: "bad\nid" }], [{ ...valid, extra: true }],
    [{ ...valid, key: published }], [{ ...valid, validFrom: -1 }], [{ ...valid, validFrom: [from, from] }]])
    refused(await Discovery.pinned(malformed), "invalid_key_set");
  assert.equal(reads, 0);
  refused(await Discovery.pinned(Array<unknown>(4097).fill(valid)), "limit");
});

test("a pinned history accepts exactly 4,096 distinct public keys", async () => {
  const last = { id: "4095", key: value(await PublicKey.import(published)), validFrom: from, validBefore: before };
  const keys = [last];
  for (let index = 0; index < 4095; index++) {
    // Each reduced u-coordinate is an X25519 public key (RFC 7748 Section 5).
    const x = new Uint8Array(32);
    x.set([index & 255, index >> 8, 9]);
    const key = value(await PublicKey.import({ kty: "OKP", crv: "X25519", x: encodeBase64Url(x) }));
    keys.push({ ...last, id: String(index), key });
  }
  const set = value(await Discovery.pinned(keys));
  assert.equal(value(set.keyAt("4095", from, { algorithms })).key, last.key);
  refused(set.keyAt("4094", from, { algorithms }), "unknown_key");
});

test("a retired key verifies an earlier signature offline and misses are bounded", async () => {
  const signer = value(await Custody.generate("ed25519"));
  const seen: TelemetryEvent[] = [];
  const telemetry = value(Telemetry.attach((event: TelemetryEvent) => seen.push(event)));
  try {
    const key = value(await signer.publicKey());
    const set = value(await Discovery.pinned([{ id, key, validFrom: from, validBefore: before }]));
    const request = value(await Message.request("GET", "https://publisher.example/", [], ""));
    const signed = value(await sign(request, {
      label: "sig", algorithm: "ed25519",
      signatureInput: `${component};keyid="${id}";created=50;expires=100`,
    }, signer));
    const policy = (keyResolver: unknown) => value(Policy.create({
      algorithms, components: component, keyResolver,
      freshness: { clock: () => 60, maxAge: 60, skew: 0, requireExpires: true },
      content: "not_required", replay: "not_required",
    }));
    const check = (resolver: unknown) => verify(signed, policy(resolver), { label: "sig" });
    for (const opts of [{ algorithms }, { algorithms, at: -1 }, { algorithms, at: from, fetch: true },
      { algorithms, at: from, fetch: false }, { algorithms, at: from, clock: undefined }, { algorithms, at: from, clock: () => from }])
      refused(Discovery.resolver(set, opts), "invalid_options");
    const at = [from, from + 10];
    const resolve = value(Discovery.resolver(set, { algorithms, at }));
    at[0] = before;
    value(await check(resolve));
    const missing = value(Discovery.resolver(value(await Discovery.pinned([{ id: "other", key, validFrom: from, validBefore: before }])), { algorithms, at: from }));
    refused(await missing({ keyid: id }), "unknown_key");
    refused(await check(missing), "unknown_key", "core");
    const late = value(Discovery.resolver(set, { algorithms, at: before }));
    refused(await late({ keyid: id }), "key_not_valid_at");
    refused(await check(late), "unknown_key", "core");
    const source = value(DiscoverySource.create({ type: "jwks_uri", location: "https://publisher.example/keys", keyId: "directory" }));
    const cache = value(createCache({ clock: () => 60 }));
    try {
      const resolveOnly = value(Discovery.resolver({ cache, source }, { algorithms, fetch: false }));
      const miss = await resolveOnly({ keyid: id });
      refused(miss, "not_cached");
      if (!miss.ok && miss.error.kind === "discovery") assert.equal(miss.error.retryable, false);
      refused(await check(resolveOnly), "key_resolver_failed", "core");
      const badClock = value(Discovery.resolver({ cache, source }, { algorithms, clock: () => NaN }));
      refused(await check(badClock), "key_resolver_failed", "core");
    } finally { value(cache.close()); }
    refused(await check(() => ({ ok: false, error: discoveryError("revoked_key") })), "unknown_key", "core");
    refused(await check(() => ({ ok: false, error: discoveryError("deadline_exceeded") })), "key_resolver_failed", "core");
    refused(await check(() => ({ ok: false, error: { ...discoveryError("unknown_key") } })), "key_resolver_failed", "core");
    assert.doesNotMatch(JSON.stringify(seen), new RegExp(`${id}|${value(await key.thumbprint())}|publisher\\.example`));
  } finally {
    telemetry.detach();
    await signer.release();
  }
});
