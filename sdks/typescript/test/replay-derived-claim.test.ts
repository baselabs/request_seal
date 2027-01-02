import test from "node:test";
import assert from "node:assert/strict";
import {
  Crypto, Custody, Replay, Telemetry, createClaim, createMemoryStore, err, isContext, isReplayReceipt,
  ok, withDeadline, type Context, type CoreError, type Result, type TelemetryEvent,
} from "../src/index.ts";
import { coreError } from "../src/errors/types.ts";

type Facts = Readonly<{ signer: string; nonce: string }>;
const bytes = (text: string) => new TextEncoder().encode(text);
const retentionMax = 253_402_300_799;

function value<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}

function refusal(result: Result<unknown>, reason: CoreError["reason"], layer: CoreError["layer"]): void {
  assert.ok(!result.ok && result.error.kind === "core");
  const {correlation, ...fields} = result.error;
  assert.match(correlation, /^[0-9a-f]{16}$/);
  assert.deepEqual(fields, {kind: "core", reason, layer, retryable: false, detail: null, source: null, message: null});
}

function settings(maxEntries = 16) {
  return {
    namespace: bytes("custom-profile"),
    commitment: (facts: Facts, _context: Context): Result<Uint8Array> | Promise<Result<Uint8Array>> =>
      ok(bytes(JSON.stringify([facts.signer, facts.nonce]))),
    store: value(createMemoryStore({maxEntries})),
    timeoutMs: 2000,
  };
}

const facts: Facts = Object.freeze({signer: "sender-one", nonce: "shared-nonce"});

test("claims once per authenticated signer and nonce", async () => {
  const replay = settings();
  const nonce = bytes(facts.nonce);
  for (let i = 0; i < 2; i++) {
    const signer = value(await Custody.generate("ed25519"));
    try {
      const publicKey = value(await signer.publicKey());
      const signature = value(await Crypto.sign("ed25519", signer, nonce));
      assert.equal(value(await Crypto.verify("ed25519", publicKey, signature, nonce)), true);
      const authenticated = {...facts, signer: value(await publicKey.thumbprint())};
      const receipt = value(await Replay.claimDerived(replay, authenticated, retentionMax));
      assert.ok(isReplayReceipt(receipt));
      assert.deepEqual({...receipt}, {store: "memory", retainUntil: retentionMax});
      refusal(await Replay.claimDerived(replay, authenticated, retentionMax), "replayed", "replay");
    } finally { value(await signer.release()); }
  }
});

test("refuses invalid settings, retention, and parent before reading accessors or calling commitment", async () => {
  let calls = 0, reads = 0;
  const replay = {...settings(), commitment: () => { calls++; return ok(bytes("key")); }};
  const {store: _omitted, ...missingStore} = replay;
  const testBadSettings = (invalid: unknown) => Replay.claimDerived(invalid as typeof replay, facts, 100);
  for (const invalid of [
    null, missingStore, {...replay, identifier: "nonce"}, {...replay, spend: "caller"},
    {...replay, [Symbol("unknown")]: true}, {...replay, namespace: new Uint8Array(0)},
    {...replay, namespace: new Uint8Array(257)}, {...replay, namespace: "namespace"},
    {...replay, commitment: null}, {...replay, store: {}}, {...replay, timeoutMs: 0},
    {...replay, timeoutMs: 300_001}, {...replay, timeoutMs: 1.5},
    {...replay, get commitment() { reads++; return replay.commitment; }},
    {...replay, get unknown() { reads++; return true; }},
    Object.create(replay),
  ]) refusal(await testBadSettings(invalid), "invalid_options", "input");

  for (const retainUntil of [NaN, Infinity, "100", 1.5, retentionMax + 1, Number.MIN_SAFE_INTEGER - 1]) {
    refusal(await Replay.claimDerived(replay, facts, retainUntil as number), "invalid_options", "input");
  }
  for (const parent of [null, {deadline: performance.now() + 1000, signal: new AbortController().signal}]) {
    refusal(await Replay.claimDerived(replay, facts, 100, parent as Context), "invalid_options", "input");
  }
  const controller = new AbortController();
  const canceled = value(withDeadline({signal: controller.signal}));
  controller.abort();
  refusal(await Replay.claimDerived(replay, facts, 100, canceled), "store_timeout", "replay");

  assert.equal(reads, 0);
  assert.equal(calls, 0);
});

test("safe-integer past ends pass admission and the store enforces its sweep cutoff", async () => {
  const replay = settings();
  for (const retainUntil of [Number.MIN_SAFE_INTEGER, -1, 0, 1]) {
    const authenticated = {...facts, nonce: String(retainUntil)};
    assert.equal(value(await Replay.claimDerived(replay, authenticated, retainUntil)).retainUntil, retainUntil);
  }
  assert.equal(value(await Replay.sweep(replay.store, 1, value(withDeadline()))), 4);
  refusal(await Replay.claimDerived(replay, facts, 1), "store_failed", "replay");
});

test("only 1 to 256 callback key bytes pass and failure details are discarded", async () => {
  const replay = settings();
  for (const size of [1, 256]) {
    const commitment = () => ok(new Uint8Array(size));
    assert.ok(isReplayReceipt(value(await Replay.claimDerived({...replay, commitment}, facts, 100))));
  }
  for (const callback of [
    () => { throw new Error("private callback diagnostic"); },
    async () => { throw new Error("private callback diagnostic"); },
    () => err(coreError("unknown_key", "key")),
    () => ok("private callback diagnostic"),
    () => ok(new Uint8Array(0)),
    () => ok(new Uint8Array(257)),
    () => null,
  ]) {
    const commitment = callback as typeof replay.commitment;
    refusal(await Replay.claimDerived({...replay, commitment}, facts, 100), "commitment_failed", "replay");
  }
  assert.equal(value(await Replay.sweep(replay.store, 100, value(withDeadline()))), 2);
});

test("facts reach only the callback and each call emits one bounded claim event", async () => {
  const seen: TelemetryEvent[] = [];
  const attachment = value(Telemetry.attach((event: TelemetryEvent) => {seen.push(event);}));
  const authenticated = {...facts, nonce: "private nonce", marker: Symbol("private marker")};
  const inputs: unknown[] = [];
  const replay = {...settings(), commitment: (input: typeof authenticated, context: Context) => {
    assert.ok(isContext(context));
    inputs.push(input);
    return ok(bytes("private commitment"));
  }};
  try {
    assert.deepEqual({...value(await Replay.claimDerived(replay, authenticated, 100))}, {store: "memory", retainUntil: 100});
    refusal(await Replay.claimDerived(replay, authenticated, 100), "replayed", "replay");
    refusal(await Replay.claimDerived(replay, authenticated, 1.5), "invalid_options", "input");
    const commitment = () => { throw new Error("private callback diagnostic"); };
    refusal(await Replay.claimDerived({...replay, commitment}, authenticated, 100), "commitment_failed", "replay");
    assert.equal(inputs.length, 2);
    for (const input of inputs) assert.equal(input, authenticated);

    assert.deepEqual(seen.map(event => {
      assert.ok(event.event === "replayClaim");
      assert.ok(event.durationMs >= 0);
      const {durationMs: _duration, ...bounded} = event;
      return bounded;
    }), [
      {event: "replayClaim", outcome: "claimed", reason: null, layer: null, detail: null},
      {event: "replayClaim", outcome: "already_claimed", reason: "core/replay.replayed", layer: "replay", detail: null},
      {event: "replayClaim", outcome: "error", reason: "core/input.invalid_options", layer: "input", detail: null},
      {event: "replayClaim", outcome: "error", reason: "core/replay.commitment_failed", layer: "replay", detail: null},
    ]);
  } finally { attachment.detach(); }
});

test("callback expiry and a shorter parent abort derivation before the real store is called", async () => {
  for (const withParent of [false, true]) {
    const replay = settings();
    const memory = replay.store;
    let writes = 0;
    replay.store = value(Replay.store({
      claim: (claim: Parameters<typeof memory.claim>[0], c: Context) => {
        writes++;
        return memory.claim(claim, c);
      },
      sweep: memory.sweep,
    }));
    const finished = Promise.withResolvers<void>();
    const observed: {context?: Context} = {};
    replay.timeoutMs = withParent ? 2000 : 250;
    replay.commitment = async (_facts, context) => {
      observed.context = context;
      await new Promise<void>(resolve => context.signal.addEventListener("abort", () => resolve(), {once: true}));
      finished.resolve();
      return ok(bytes("late key"));
    };
    const parent = withParent ? value(withDeadline({timeoutMs: 250})) : undefined;
    refusal(await Replay.claimDerived(replay, facts, 100, parent), "store_timeout", "replay");
    assert.ok(observed.context?.signal.aborted);
    if (parent) assert.equal(observed.context.deadline, parent.deadline);
    await finished.promise;
    assert.equal(writes, 0);
    assert.equal(value(await Replay.sweep(memory, 100, value(withDeadline()))), 0);
  }
});

test("settings and namespace bytes are captured before the callback starts", async () => {
  const replay = settings();
  const namespace = new Uint8Array(replay.namespace);
  const originalStore = replay.store;
  const started = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
  const key = bytes("snapshot key");
  replay.commitment = async () => { started.resolve(); await resume.promise; return ok(key); };
  const result = Replay.claimDerived(replay, facts, 100);
  await started.promise;
  replay.namespace.fill(0);
  replay.namespace = bytes("replacement");
  replay.store = settings().store;
  replay.commitment = () => { throw new Error("replacement commitment"); };
  replay.timeoutMs = 0;
  resume.resolve();
  assert.ok(isReplayReceipt(value(await result)));

  const claim = value(createClaim({namespace, key, retainUntil: 100}));
  assert.equal(value(await Replay.claim(originalStore, claim, value(withDeadline()))), "already_claimed");
  assert.equal(value(await Replay.claim(replay.store, claim, value(withDeadline()))), "claimed");
});

test("concurrent claimants receive one receipt and one replay refusal", async () => {
  const replay = settings();
  const results = await Promise.all([Replay.claimDerived(replay, facts, 100), Replay.claimDerived(replay, facts, 100)]);
  const winners = results.filter(result => result.ok && isReplayReceipt(result.value));
  const losers = results.filter(result => !result.ok);
  assert.equal(winners.length, 1);
  assert.equal(losers.length, 1);
  refusal(losers[0]!, "replayed", "replay");
});

test("a full store keeps the verification failure reason", async () => {
  const replay = settings(1);
  assert.ok(isReplayReceipt(value(await Replay.claimDerived(replay, facts, 100))));
  refusal(await Replay.claimDerived(replay, {...facts, nonce: "another"}, 100), "store_failed", "replay");
});
