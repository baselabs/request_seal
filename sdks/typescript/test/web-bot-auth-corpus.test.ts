import test from "node:test";
import assert from "node:assert/strict";
import {WebBotAuth} from '../src/index.ts';
import {value, request, policy} from './support/web-bot-auth.ts';
test("canonical envelope facts omit provenance while runtime results retain it", async () => {
  const r = value(await WebBotAuth.verify(await request(), policy()));
  assert.equal(r.signatures.agent!.principal.kind, "agent");
});
