import test from "node:test";
import assert from "node:assert/strict";
import * as Seal from "../src/index.ts";
import * as Fetch from "../src/adapters/fetch/index.ts";
import * as NodeHttp from "../src/adapters/node-http/index.ts";
test("quorum verification is exported by the package root and not by the adapters", () => {
  const named = (api: object) => Object.keys(api).filter(k => /quorum/i.test(k)).sort();
  assert.deepEqual(named(Seal), ["Quorum", "isJwsQuorumResult", "isQuorum", "isQuorumVerification", "verifyQuorum"]);
  for (const api of [Fetch, NodeHttp]) assert.deepEqual(named(api), []);
  assert.deepEqual(Seal.ERROR_PARITY.map(e => e.rule_id).filter(id => /quorum|negotiation_unfulfilled/.test(id)).sort(), [
    "core/input.invalid_quorum", "core/negotiation.negotiation_unfulfilled", "core/quorum.ambiguous_key_identity", "core/quorum.binding_unsatisfied",
    "core/quorum.deadline", "core/quorum.nonqualifying_signature", "core/quorum.quorum_not_met", "core/quorum.unexpected_signature",
    "jose/crypto.quorum_not_met",
  ]);
  assert.deepEqual(Seal.Telemetry.events(), ["verify", "verifyQuorum", "webBotAuthVerify", "replayClaim", "custodySign", "replayPair", "idempotencyReserve", "idempotencyStore", "joseContentAuthentication", "custodyUnwrap", "custodyWrap", "joseDecryptMany"]);
});
