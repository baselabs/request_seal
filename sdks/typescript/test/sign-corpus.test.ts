import test from "node:test";
import assert from "node:assert/strict";
import {surfaceRegistry} from '../tools/conformance/loader.ts';
import { readFileSync } from "node:fs";
import { Message, decodeJson, decodeBase64Url, ok, ruleId, sign } from "../src/index.ts";
import {
  resolvePointer,
  type CorpusResources,
  type CorpusCase,
} from "../tools/conformance/loader.ts";
const resources: CorpusResources = {
  read(path) {
    return ok(new Uint8Array(readFileSync("conformance/" + path)));
  },
  reference(value) {
    const ref = (value as any).ref;
    const r = decodeJson(readFileSync("conformance/" + ref.file), {
      maxBytes: 16_777_216,
      maxDepth: 64,
      maxMembers: 100000,
      maxArrayLength: 100000,
      maxStringBytes: 16_777_216,
    });
    assert.equal(r.ok, true);
    if (!r.ok) return r;
    return ok(resolvePointer(r.value.node, ref.pointer));
  },
};
test('a throwing signing callable retains its own refusal', async () => {
  const message = await Message.request('GET', 'https://example.test/', [], null);
  assert.ok(message.ok);
  const result = await sign(message.value, {
    label: 'sig', algorithm: 'ed25519', signatureInput: '("@method")',
  }, () => {throw new Error('Signing callable fault');});
  assert.ok(!result.ok);
  assert.equal(ruleId(result.error), 'core/crypto.signer_failed');
});
for (const n of [21, 22, 23, 24])
  test("randomized signing verifies Appendix B.2." + (n - 20), async () => {
    const m = JSON.parse(
      readFileSync(
        "conformance/cases/verify/rfc9421-sig-b" + n + ".json",
        "utf8",
      ),
    );
    const b = decodeBase64Url(m.inputs.append_fields[0][1].b64);
    assert.equal(b.ok, true);
    if (!b.ok) return;
    const wire = new TextDecoder().decode(b.value),
      algorithm = m.policy.key_resolver.key;
    const signing: CorpusCase = {
      ...m,
      id: "sign/appendix-b" + n,
      surface: "sign",
      class: "verify_only",
      inputs: {
        message: m.inputs.message,
        spec: {
          label: m.inputs.label,
          signature_input: wire.slice(wire.indexOf("=") + 1),
          algorithm,
        },
        key: algorithm,
      },
      expected: { valid: true },
    };
    const r = await surfaceRegistry().get("sign")!(signing, resources);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.ok ? r.value : null, { valid: true });
  });
