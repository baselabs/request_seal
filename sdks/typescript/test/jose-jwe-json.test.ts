import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { inspect } from "node:util";
import { Custody, JWE, createKeyHandle, decodeBase64Url, encodeBase64Url, ok, withDeadline, type KeyHandle, type Result } from "../src/index.ts";
import { custodian } from "./support/custody.ts";

const b = (text: string) => new TextEncoder().encode(text);
const flat = {serialization: "flattened"};
const kw = {jwe: "A256KW"} as const;
const header = [["alg", kw.jwe], ["enc", "A128GCM"]];
const failure = {kind: "jose", reason: "decryption_failed", layer: "crypto", correlation: null, retryable: false};
const value = <T>(r: Result<T>): T => {
  if (!r.ok) assert.fail(JSON.stringify(r.error));
  return r.value;
};
const error = (r: Result<unknown>) => {
  if (r.ok) assert.fail("Expected refusal");
  return r.error;
};
const policy = (key: KeyHandle, algorithm = kw.jwe as string, enc = "A128GCM") => ({
  algorithms: [algorithm], encryption: [enc], max_plaintext: 1_048_576, timeout: 5000,
  resolve_timeout: 1000, unwrap_timeout: 1000, protected: {expected: {}, permitted: ["kid", "typ"]},
  key_resolver: () => ok({algorithm, key}),
});
const startKey = async () => value(await Custody.generate(kw));
const seal = async (key: KeyHandle, opts: unknown = flat) => value(await JWE.encryptJson(header, b("plaintext"), [{key}], opts));
const source = async (name: string) => JSON.parse(await readFile(`conformance/sources/rfc7520/${name}.json`, "utf8"));

test("RFC 7520 sections 5.8, 5.10 and 5.11 open published flattened and General JWE", async () => {
  for (const [name, mode] of [
    ["5_8.key_wrap_using_aes-keywrap_with_aes-gcm", "protected"],
    ["5_10.including_additional_authentication_data", "aad"],
    ["5_11.protecting_specific_header_fields", "pinnedUnprotected"],
  ] as const) {
    const vector = await source(name), {alg, enc, key, plaintext} = vector.input;
    const held = value(await Custody.local({jwe: alg}, key));
    try {
      for (const [serialization, name] of [["flattened", "json_flat"], ["general", "json"]]) {
        const token = vector.output[name!];
        const options = {serialization, ...(serialization === "general" ? {recipient: 0} : {}),
          ...(mode === "pinnedUnprotected" ? {keyManagement: mode, recipientAlgorithm: alg} : {}),
          ...(mode === "aad" ? {aad: "present"} : {})};
        const opened = value(await JWE.decryptJson(JSON.stringify(token), policy(held, alg, enc), options));
        assert.deepEqual(opened.plaintext, b(plaintext));
        assert.deepEqual(opened.aad, token.aad === undefined ? null : value(decodeBase64Url(token.aad)));
        assert.equal(opened.protected, token.protected);
      }
    } finally {
      await held.release();
    }
  }
});

test("General binds one shared ciphertext to each configured RSA, ECDH and AES-KW recipient", async () => {
  const algorithms = ["RSA-OAEP-256", "ECDH-ES+A256KW", kw.jwe, "ECDH-ES+A256KW"];
  const handles: KeyHandle[] = [];
  try {
    for (const jwe of algorithms) {
      const options = jwe.startsWith("ECDH") ? {curve: "P-256"} : jwe.startsWith("RSA") ? {bits: 2048} : {};
      handles.push(value(await Custody.generate({jwe}, options)));
    }
    const keys = await Promise.all(handles.map(async (handle, i) => algorithms[i] === kw.jwe ? handle : value(await handle.publicKey())));
    const recipients = keys.map((key, i) => ({key, header: [["alg", algorithms[i]], ["kid", "label"]]}));
    const aad = b("context"), opts = {serialization: "general", keyManagement: "pinnedUnprotected"};
    const wire = value(await JWE.encryptJson([["enc", "A128GCM"]], b("plaintext"), recipients, {...opts, aad}));
    const root = JSON.parse(wire);
    assert.notDeepEqual(root.recipients[1].header.epk, root.recipients[3].header.epk);
    for (const [i, held] of handles.entries()) {
      const algorithm = algorithms[i]!;
      let requests = 0;
      const config = {...policy(held, algorithm), key_resolver: (request: unknown) => {
        requests++;
        assert.deepEqual(request, {algorithm, encryption: "A128GCM", header: [["enc", "A128GCM"]]});
        return ok({algorithm, key: held});
      }};
      const opened = value(await JWE.decryptJson(wire, config, {...opts, recipient: i, recipientAlgorithm: algorithm, aad: {exact: aad}}));
      assert.equal(requests, 1);
      assert.ok(JWE.isJsonResult(opened));
      assert.ok(!JWE.isResult(opened));
      assert.ok(!JWE.isJsonResult({...opened}));
      assert.deepEqual(opened.plaintext, b("plaintext"));
      opened.aad?.fill(0);
      opened.plaintext.fill(0);
      assert.deepEqual(opened.aad, aad);
      assert.deepEqual(opened.plaintext, b("plaintext"));
      assert.doesNotMatch(inspect(opened), /plaintext|context|protected|label|algorithm/);
      assert.doesNotMatch(JSON.stringify(opened), /plaintext|context|protected|label|algorithm/);
    }
  } finally {
    for (const handle of handles) await handle.release();
  }
});

test("tampering and each AAD policy yield the closed verdict", async () => {
  const key = await startKey();
  try {
    const without = await seal(key), withAad = await seal(key, {...flat, aad: b("context")}), root = JSON.parse(withAad);
    const p = policy(key);
    for (const [field, replacement] of [
      ["aad", encodeBase64Url(b("changed"))],
      ["protected", encodeBase64Url(b(JSON.stringify({alg: kw.jwe, enc: "A128GCM", typ: "changed"})))],
      ["tag", encodeBase64Url(new Uint8Array(16))],
      ["ciphertext", encodeBase64Url(new Uint8Array(b("plaintext").length))],
    ]) assert.deepEqual(error(await JWE.decryptJson(JSON.stringify({...root, [field!]: replacement}), p, {...flat, aad: "present"})), failure);

    for (const [aad, absent, present] of [["absent", true, false], ["present", false, true],
      [{exact: b("context")}, false, true], [{exact: b("wrong")}, false, false]] as const) {
      assert.equal((await JWE.decryptJson(without, p, {...flat, aad})).ok, absent);
      assert.equal((await JWE.decryptJson(withAad, p, {...flat, aad})).ok, present);
      assert.equal(error(await JWE.decryptJson(JSON.stringify({...root, aad: ""}), p, {...flat, aad})).reason, "invalid_serialization");
    }
    assert.equal(error(await JWE.encryptJson(header, b("plaintext"), [{key}], {...flat, aad: new Uint8Array()})).reason, "invalid_options");
  } finally {
    await key.release();
  }
});

test("strict option snapshots, wire framing, recipient count and permitted-name budget", async () => {
  const key = await startKey();
  try {
    let reads = 0;
    const accessor = Object.defineProperty([], "0", {get() {reads++; return kw.jwe;}});
    const p = policy(key), wire = await seal(key), root = JSON.parse(wire);
    for (const options of [{...p, algorithms: accessor}, {...p, encryption: accessor}]) {
      assert.equal(error(await JWE.decryptJson(wire, options, flat)).reason, "invalid_policy");
    }
    const recipient = Object.defineProperty({}, "key", {get() {reads++; return key;}});
    assert.equal(error(await JWE.encryptJson(header, b("payload"), [recipient], flat)).reason, "invalid_options");
    assert.equal(reads, 0);

    for (const [field, value] of [["recipients", [{}]], ["header", {}], ["unprotected", {}], ["encrypted_key", ""]]) {
      assert.equal(error(await JWE.decryptJson(JSON.stringify({...root, [field as string]: value}), p, flat)).reason, "invalid_serialization");
    }
    assert.equal(error(await JWE.decryptJson(`{"t\\u0061g":"second",${wire.slice(1)}`, p, flat)).reason, "duplicate_member");
    assert.ok((await JWE.decryptJson(JSON.stringify({...root, extension: [null, 7]}), p, flat)).ok);
    const bounded = wire.padEnd(1_048_576);
    assert.ok((await JWE.decryptJson(bounded, p, flat)).ok);
    assert.equal(error(await JWE.decryptJson(bounded + " ", p, flat)).reason, "limit");
    for (const [length, accepted] of [[8192, true], [9000, false]] as const) {
      assert.equal((await JWE.decryptJson(wire, {...p, protected: {expected: {}, permitted: ["a".repeat(length), "b".repeat(length)]}}, flat)).ok, accepted);
    }

    const general = {serialization: "general"};
    for (const length of [1, 32]) {
      const token = value(await JWE.encryptJson(header, b("payload"), Array.from({length}, () => ({key})), general));
      assert.ok((await JWE.decryptJson(token, p, {...general, recipient: length - 1})).ok);
    }
    assert.equal(error(await JWE.encryptJson(header, b("payload"), Array.from({length: 33}, () => ({key})), general)).reason, "limit");
    const generalOne = await seal(key, general);
    assert.equal(error(await JWE.decryptJson(generalOne, p, general)).reason, "invalid_options");
    assert.equal(error(await JWE.decryptJson(wire, p, {...flat, recipient: 0})).reason, "invalid_options");
    assert.deepEqual(error(await JWE.decryptJson(generalOne, p, {...general, recipient: 1})), failure);
  } finally {
    await key.release();
  }
});

test("resolution and custody use one recipient and preserve cancellation and the resolve deadline", async () => {
  const key = await startKey();
  let unwraps = 0;
  const front = value(createKeyHandle(kw, custodian(() => key, "none", [], {unwrap: (...args) => {
    unwraps++;
    return key.unwrap(...args);
  }}), ["unwrap"]));
  try {
    const wire = await seal(key), p = {...policy(front), resolve_timeout: 300};
    for (const behavior of ["success", "before", "refuse", "fault", "late", "pending", "cancel"] as const) {
      let resolves = 0;
      const controller = new AbortController();
      const context = value(withDeadline({signal: controller.signal}));
      const opts = {...flat, context};
      const attempt = await JWE.decryptJson(wire, {...p, key_resolver: async () => {
        resolves++;
        if (behavior === "refuse") return {ok: false};
        if (behavior === "fault") throw new Error("callback detail");
        if (behavior === "cancel") controller.abort();
        if (behavior === "pending") await new Promise(() => {});
        if (behavior === "before") await new Promise(resolve => setTimeout(resolve, 200));
        if (behavior === "late") await new Promise(resolve => setTimeout(resolve, 350));
        return ok({algorithm: kw.jwe, key: front});
      }}, opts);
      assert.equal(resolves, 1);
      if (behavior === "success" || behavior === "before") assert.ok(attempt.ok);
      else if (behavior === "cancel") assert.equal(error(attempt).reason, "deadline_exceeded");
      else assert.deepEqual(error(attempt), failure);
    }
    assert.equal(unwraps, 2);
  } finally {
    await key.release();
  }
});

test("algorithm placement, pinning and duplicate header checks are explicit", async () => {
  const key = await startKey();
  try {
    const p = policy(key), mode = {keyManagement: "pinnedUnprotected"};
    const pinned = {...flat, ...mode, recipientAlgorithm: kw.jwe};
    for (const place of ["protected", "shared", "recipient"]) {
      const protectedPairs = place === "protected" ? header : [["enc", "A128GCM"]];
      const recipient = place === "recipient" ? {key, header: [["alg", kw.jwe]]} : {key};
      const unprotected = place === "shared" ? {unprotected: [["alg", kw.jwe]]} : {};
      const wire = value(await JWE.encryptJson(protectedPairs, b("payload"), [recipient], {...flat, ...mode, ...unprotected}));
      assert.ok((await JWE.decryptJson(wire, p, pinned)).ok);
      if (place === "protected") assert.ok((await JWE.decryptJson(wire, p, flat)).ok);
      else assert.equal(error(await JWE.decryptJson(wire, p, flat)).reason, "unsupported_header");
      assert.equal(error(await JWE.decryptJson(wire, p, {...pinned, recipientAlgorithm: "A128KW"})).reason, "invalid_options");
      const changed = {...p, algorithms: [kw.jwe, "A128KW"]};
      assert.deepEqual(error(await JWE.decryptJson(wire, changed, {...pinned, recipientAlgorithm: "A128KW"})), failure);
    }
    const wire = await seal(key), root = JSON.parse(wire);
    const protectedHeader = {alg: kw.jwe, enc: "A128GCM"};
    assert.equal(error(await JWE.decryptJson(wire, p, {...flat, ...mode})).reason, "invalid_options");
    assert.equal(error(await JWE.decryptJson(wire, p, {...flat, recipientAlgorithm: kw.jwe})).reason, "invalid_options");
    assert.deepEqual(error(await JWE.decryptJson(wire, {...p, algorithms: ["A128KW"]}, flat)), failure);

    for (const [name, reason] of [["crit", "unsupported_critical_header"], ["zip", "compression_unsupported"],
      ["b64", "unsupported_header"], ["jku", "unsupported_header"], ["x5u", "unsupported_header"], ["jwk", "unsupported_header"]]) {
      for (const part of ["protected", "unprotected", "header"]) {
        const member = {[name!]: "refused"};
        const input = part === "protected" ? encodeBase64Url(b(JSON.stringify({...protectedHeader, ...member}))) : member;
        assert.equal(error(await JWE.decryptJson(JSON.stringify({...root, [part]: input}), p, flat)).reason, reason);
      }
    }
    for (const part of ["unprotected", "header"]) {
      assert.equal(error(await JWE.decryptJson(JSON.stringify({...root, [part]: {enc: "A128GCM"}}), p, flat)).reason, "duplicate_member");
      const protectedPart = encodeBase64Url(b(JSON.stringify({alg: kw.jwe})));
      const missing = JSON.stringify({...root, protected: protectedPart, [part]: {enc: "A128GCM"}});
      assert.equal(error(await JWE.decryptJson(missing, p, flat)).reason, "unsupported_header");
    }
    const duplicate = {unprotected: {kid: "a"}, header: {kid: "a"}};
    assert.equal(error(await JWE.decryptJson(JSON.stringify({...root, ...duplicate}), p, flat)).reason, "duplicate_member");
  } finally {
    await key.release();
  }
});

test("bad ECDH inputs, direct multi-recipient modes and a failed wrap", async () => {
  const algorithm = "ECDH-ES+A256KW";
  const agreement = value(await Custody.generate({jwe: algorithm}, {curve: "P-256"}));
  const key = await startKey(), unavailable = await startKey();
  try {
    const publicKey = value(await agreement.publicKey()), p = policy(agreement, algorithm);
    const opts = {...flat, keyManagement: "pinnedUnprotected"};
    const wire = value(await JWE.encryptJson([["enc", "A128GCM"]], b("payload"),
      [{key: publicKey, header: [["alg", algorithm]]}], opts));
    const root = JSON.parse(wire), opening = {...opts, recipientAlgorithm: algorithm};
    assert.ok((await JWE.decryptJson(wire, p, opening)).ok);
    for (const [name, malformed] of [["epk", {kty: "oct"}], ["apu", "!"], ["apv", "!"]]) {
      const changed = JSON.stringify({...root, header: {...root.header, [name as string]: malformed}});
      assert.deepEqual(error(await JWE.decryptJson(changed, p, opening)), failure);
    }
    const {header: h, encrypted_key, ...shared} = root;
    for (const alg of ["dir", "ECDH-ES"]) {
      const changed = JSON.stringify({...shared, recipients: [{header: {alg}}, {header: h, encrypted_key}]});
      const rejected = await JWE.decryptJson(changed, p, {...opening, serialization: "general", recipient: 1});
      assert.equal(error(rejected).reason, "algorithm_not_permitted");
    }
    value(await unavailable.release());
    const result = await JWE.encryptJson(header, b("payload"), [{key}, {key: unavailable}], {serialization: "general"});
    assert.equal(error(result).reason, "signer_failed");
  } finally {
    await agreement.release();
    await key.release();
    await unavailable.release();
  }
});

test("single direct recipient uses an omitted encrypted key", async () => {
  const vector = await source("5_6.direct_encryption_using_aes-gcm");
  const [protectedPart, empty, iv, ciphertext, tag] = vector.output.compact.split(".");
  assert.equal(empty, "");
  const key = value(await Custody.local({jwe: "dir"}, {cek: value(decodeBase64Url(vector.input.key.k))}));
  const algorithm = "ECDH-ES";
  const agreement = value(await Custody.generate({jwe: algorithm}, {curve: "P-256"}));
  try {
    const wire = {protected: protectedPart, iv, ciphertext, tag};
    const p = policy(key, "dir");
    assert.deepEqual(value(await JWE.decryptJson(JSON.stringify(wire), p, flat)).plaintext, b(vector.input.plaintext));
    assert.equal(error(await JWE.decryptJson(JSON.stringify({...wire, encrypted_key: ""}), p, flat)).reason, "invalid_serialization");

    const publicKey = value(await agreement.publicKey());
    const sealed = value(await JWE.encryptJson([["alg", algorithm], ["enc", "A128GCM"]], b("direct agreement"), [{key: publicKey}], flat));
    assert.ok(!Object.hasOwn(JSON.parse(sealed), "encrypted_key"));
    assert.deepEqual(value(await JWE.decryptJson(sealed, policy(agreement, algorithm), flat)).plaintext, b("direct agreement"));
  } finally {
    await key.release();
    await agreement.release();
  }
});

test("JWE JSON field and container limits apply before selected custody", async () => {
  const key = await startKey();
  try {
    const p = policy(key), wire = await seal(key), root = JSON.parse(wire);
    const aad = new Uint8Array(16384);
    const withAad = await seal(key, {...flat, aad});
    assert.deepEqual(value(await JWE.decryptJson(withAad, p, {...flat, aad: {exact: aad}})).aad, aad);
    assert.equal(error(await JWE.encryptJson(header, b("payload"), [{key}], {...flat, aad: new Uint8Array(16385)})).reason, "limit");

    for (const field of ["header", "unprotected"]) {
      const at = JSON.stringify({...root, [field]: {kid: "x".repeat(16374)}});
      const over = JSON.stringify({...root, [field]: {kid: "x".repeat(16375)}});
      assert.ok((await JWE.decryptJson(at, p, flat)).ok);
      assert.equal(error(await JWE.decryptJson(over, p, flat)).reason, "limit");
    }
    const room = 16384 - b(JSON.stringify({alg: kw.jwe, enc: "A128GCM", typ: ""})).length;
    const exact = value(await JWE.encryptJson([...header, ["typ", "x".repeat(room)]], b("42"), [{key}], flat));
    assert.equal(JSON.parse(exact).protected.length, 21846);
    assert.ok((await JWE.decryptJson(exact, {...p, max_plaintext: 2}, flat)).ok);
    assert.equal(error(await JWE.decryptJson(exact, {...p, max_plaintext: 1}, flat)).reason, "limit");
    assert.equal(error(await JWE.encryptJson([...header, ["typ", "x".repeat(room + 1)]], b("42"), [{key}], flat)).reason, "limit");

    for (const [name, bytes, reason] of [["iv", 13, "invalid_iv"], ["tag", 17, "invalid_tag"],
      ["encrypted_key", 1025, "limit"], ["aad", 16385, "limit"]] as const) {
      const changed = JSON.stringify({...root, [name]: encodeBase64Url(new Uint8Array(bytes))});
      assert.equal(error(await JWE.decryptJson(changed, p, flat)).reason, reason);
    }
    const zeroKey = JSON.stringify({...root, encrypted_key: encodeBase64Url(new Uint8Array(1024))});
    assert.deepEqual(error(await JWE.decryptJson(zeroKey, p, flat)), failure);

    for (const count of [64, 65]) {
      const extensions = Object.fromEntries(Array.from({length: count - Object.keys(root).length}, (_, i) => [String(i), null]));
      const checked = await JWE.decryptJson(JSON.stringify({...root, ...extensions}), p, flat);
      if (count === 64) assert.ok(checked.ok);
      else assert.equal(error(checked).reason, "limit");
    }
    for (const depth of [6, 7]) {
      const extension = Array.from({length: depth}).reduce<unknown>(value => [value], "leaf");
      const checked = await JWE.decryptJson(JSON.stringify({...root, extension}), p, flat);
      if (depth === 6) assert.ok(checked.ok);
      else assert.equal(error(checked).reason, "limit");
    }
    for (const count of [64, 65]) {
      const extension = Array.from({length: count}, () => null);
      const checked = await JWE.decryptJson(JSON.stringify({...root, extension}), p, flat);
      if (count === 64) assert.ok(checked.ok);
      else assert.equal(error(checked).reason, "limit");
    }
    for (const depth of [3, 4]) {
      const extension = Array.from({length: depth}).reduce<unknown>(value => [value], "leaf");
      const checked = await JWE.decryptJson(JSON.stringify({...root, header: {extension}}), p, flat);
      if (depth === 3) assert.ok(checked.ok);
      else assert.equal(error(checked).reason, "limit");
    }
    for (const size of [16384, 16385]) {
      const name = "x".repeat(size), digits = "1".repeat(size);
      const checkName = await JWE.decryptJson(JSON.stringify({...root, [name]: null}), p, flat);
      const checkNumber = await JWE.decryptJson(wire.slice(0, -1) + ',"extension":' + digits + '}', p, flat);
      for (const checked of [checkName, checkNumber]) {
        if (size === 16384) assert.ok(checked.ok);
        else assert.equal(error(checked).reason, "limit");
      }
    }
  } finally {
    await key.release();
  }
});

test("producer envelope size and configured expectation bounds refuse one extra byte", async () => {
  const key = await startKey(), recipients = [{key}];
  try {
    const empty = value(await JWE.encryptJson(header, new Uint8Array(), recipients, flat));
    const maximum = Math.floor((1_048_576 - b(empty).length) * 3 / 4);
    const fitted = value(await JWE.encryptJson(header, new Uint8Array(maximum), recipients, flat));
    assert.ok(b(fitted).length >= 1_048_575 && b(fitted).length <= 1_048_576);
    const over = await JWE.encryptJson(header, new Uint8Array(maximum + 1), recipients, flat);
    assert.equal(error(over).reason, "limit");

    const wire = await seal(key), p = policy(key);
    for (const [size, reason] of [[16374, "protected_mismatch"], [16375, "invalid_policy"]] as const) {
      const expected = {kid: "x".repeat(size)};
      const result = await JWE.decryptJson(wire, {...p, protected: {expected, permitted: []}}, flat);
      assert.equal(error(result).reason, reason);
    }
    for (const count of [64, 65]) {
      const permitted = Array.from({length: count}, (_, i) => String(i));
      const expected = Object.fromEntries(permitted.map(name => [name, null]));
      const pinned = await JWE.decryptJson(wire, {...p, protected: {expected, permitted: []}}, flat);
      assert.equal(error(pinned).reason, count === 64 ? "protected_mismatch" : "invalid_policy");
      const named = await JWE.decryptJson(wire, {...p, protected: {expected: {}, permitted}}, flat);
      if (count === 64) assert.ok(named.ok);
      else assert.equal(error(named).reason, "invalid_policy");
    }
  } finally {
    await key.release();
  }
});

test("unprotected labels cannot satisfy protected expectations and AAD gates object decoding", async () => {
  const key = await startKey();
  try {
    const aad = b("context"), options = {...flat, aad: {exact: aad}};
    const wire = value(await JWE.encryptJson(header, b("not a JSON object"), [{key}],
      {...flat, aad, unprotected: [["kid", "peer"]]}));
    const p = {...policy(key), content: "object"};
    const mismatch = await JWE.decryptJson(wire, p, {...flat, aad: {exact: b("other")}});
    assert.deepEqual(error(mismatch), failure);
    assert.equal(error(await JWE.decryptJson(wire, p, options)).reason, "invalid_header");
    const protectedPolicy = {...p, protected: {expected: {kid: "peer"}, permitted: []}};
    assert.equal(error(await JWE.decryptJson(wire, protectedPolicy, options)).reason, "protected_mismatch");
  } finally {
    await key.release();
  }
});

test("admission consumes the original resolve and total budgets", async () => {
  const key = await startKey();
  try {
    const wire = await seal(key);
    for (const timeout of [1000, 15]) {
      let calls = 0;
      const configuration = {...policy(key), timeout, resolve_timeout: 5, unwrap_timeout: 5,
        key_resolver: () => {calls++; return ok({algorithm: kw.jwe, key});}};
      // Retain the same own data descriptors, but hold the event loop in admission.
      const slow = new Proxy(configuration, {
        getOwnPropertyDescriptor(target, name) {
          if (name === "algorithms") {
            const until = performance.now() + 25;
            while (performance.now() < until) continue;
          }
          return Reflect.getOwnPropertyDescriptor(target, name);
        },
      });
      const expired = error(await JWE.decryptJson(wire, slow, flat));
      assert.equal(expired.reason, "deadline_exceeded");
      assert.equal(calls, 0);
      assert.ok(expired.kind === "jose");
      assert.equal(expired.layer, timeout === 15 ? "crypto" : "input");
    }
  } finally {
    await key.release();
  }
});

test("unwrap refusal, fault and expiry have the same verdict as a wrong key", async () => {
  const key = await startKey(), wrong = await startKey();
  const wrongAlgorithm = value(await Custody.generate({jwe: "A128KW"}));
  try {
    const wire = await seal(key);
    for (const kind of ["refused", "fault", "expired", "wrong"] as const) {
      let calls = 0;
      const handle = value(createKeyHandle(kw, custodian(() => wrong, "none", [], {unwrap: async (...args) => {
        calls++;
        if (kind === "refused") return wrong.unwrap(args[0], new Uint8Array(), args[2], args[3]);
        if (kind === "fault") throw new Error("private callback detail");
        if (kind === "expired") await new Promise(resolve => setTimeout(resolve, 100));
        return wrong.unwrap(...args);
      }}), ["unwrap"]));
      assert.deepEqual(error(await JWE.decryptJson(wire, {...policy(handle), unwrap_timeout: 50}, flat)), failure);
      assert.equal(calls, 1);
    }
    assert.deepEqual(error(await JWE.decryptJson(wire, policy(wrongAlgorithm), flat)), failure);
  } finally {
    await wrongAlgorithm.release();
    await wrong.release();
    await key.release();
  }
});
