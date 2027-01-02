import test from 'node:test';
import assert from 'node:assert/strict';
import {resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {mkdir, writeFile, appendFile} from 'node:fs/promises';
import type {webcrypto} from 'node:crypto';
import type {Request} from './driver.ts';
import {spawnPeer, requireHex} from '../../test/support/peer-process.ts';
import {peer} from '../../test/support/discovery-peer.ts';
import {ddl} from '../../src/replay/postgres.ts';
import {pool} from '../replay/pg.mjs';
import {algorithms as httpAlgorithms} from '../../src/crypto/algorithm.ts';
import {LEGACY_JWS_ALGORITHMS} from '../../src/crypto/algorithm.ts';
import {publicRecord, assertRejection, cleanupDatabase} from './records.ts';

process.chdir(resolve(dirname(fileURLToPath(import.meta.url)), '../..'));
const registry = httpAlgorithms(); assert.ok(registry.ok);
const http = registry.value;
// The peer is the published Elixir 2.0.1, which predates the exact JOSE name `Ed25519`.
const jws = LEGACY_JWS_ALGORITHMS;
const webBotAlgorithms = [...http.filter(algorithm => algorithm !== 'hmac-sha256'), ...LEGACY_JWS_ALGORITHMS.filter(algorithm => algorithm !== 'HS256').map(algorithm => 'jws:' + algorithm)];
// Encrypted messages are exchanged with Elixir 2.0.1 in `test/replay-v2-reciprocal.test.ts`.
const families = ['rfc9421', 'jws', 'web_bot_auth', 'replay'];
const rounds = 32;
const cache = resolve('interop/reciprocal/.cache');
const rows: {family: string; direction: string; rounds: number; cases: number; rejections: number; disagreements: number}[] = [];
// Xorshift32 selects message inputs only. Keys and encryption entropy are fresh runtime randomness.
function bytes(seed: number, length: number) {
  let state = seed >>> 0; const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {state ^= state << 13; state ^= state >>> 17; state ^= state << 5; out[i] = state & 255;}
  return Buffer.from(out).toString('base64url');
}
function base(family: string, algorithm: string, round: number): Request {
  const seed = 942100 + round;
  return {id: '', op: '', family, algorithm, bytes: bytes(seed, 1 + round * 7), method: round % 2 ? 'POST' : 'GET', url: `https://exchange.example/r${round}/%2F?value=${seed}&value=%20`, now: String(Math.floor(Date.now() / 1000)), nonce: bytes(seed + 7515, 32), fields: [['x-exchange', Buffer.from(`round=${round}; seed=${seed}`).toString('base64url')]]};
}
function tamper(compact: string, segment: number) {
  const parts = compact.split('.'), raw = Buffer.from(parts[segment]!, 'base64url'); raw[0]! ^= 1; parts[segment] = raw.toString('base64url'); return parts.join('.');
}
type Response = {id: string; accepted?: boolean; bytes?: string; fields?: [string, string][]; compact?: string; jwk?: webcrypto.JsonWebKey; secret?: string; location?: string; ca?: string; proof?: string; rule?: string; claim?: string; selectors?: {http: string[]; jws: string[]}};

test('fresh independently generated signatures agree in both directions for every supported selector', {timeout: 900000}, async t => {
  assert.ok(process.env.REQUESTSEAL_REPLAY_PG_URL, 'REQUESTSEAL_REPLAY_PG_URL is required for the full reciprocal exchange');
  await mkdir(cache, {recursive: true});
  await writeFile(resolve(cache, 'exchange.jsonl'), '');
  await requireHex({cwd: resolve('interop/elixir'), signal: t.signal});
  const ts = spawnPeer(process.execPath, ['--experimental-strip-types', '--no-warnings', 'interop/reciprocal/driver.ts'], {signal: t.signal});
  const ex = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'driver.exs'], {cwd: resolve('interop/elixir'), signal: t.signal});
  const db = pool(process.env.REQUESTSEAL_REPLAY_PG_URL!);
  const table = 'reciprocal_' + crypto.randomUUID().replaceAll('-', '');
  let sequence = 0;
  let original: unknown;
  const call = async (p: ReturnType<typeof spawnPeer>, request: Request, extra: Record<string, unknown> = {}): Promise<Response> => {
    const r = {...request, ...extra, id: String(++sequence)};
    const waiting = p.waitLine(line => {
      try {return (JSON.parse(line) as Response).id === r.id;} catch {return false;}
    }, 15000);
    p.write(JSON.stringify(r) + '\n');
    const response = JSON.parse(await waiting) as Response;
    // Public asymmetric key + exact input/output bytes reproduce the verification half.
    // Custody material is removed before serialization.
    await appendFile(resolve(cache, 'exchange.jsonl'), JSON.stringify(publicRecord({language: p === ts ? 'typescript' : 'elixir', request: r, response})) + '\n');
    if (response.rule && response.accepted !== false) throw new Error(JSON.stringify(response));
    return response;
  };
  const check = (condition: boolean, row: typeof rows[number], rule: string, request: unknown, sender: unknown, receiver: unknown) => {
    if (!condition) {
      row.disagreements++;
      console.error(JSON.stringify(publicRecord({rule, request, sender_bytes: sender, receiver_bytes: receiver})));
    }
    assert.ok(condition, rule + ': both sides must agree');
  };
  try {
    for (const [p, language] of [[ts, 'typescript'], [ex, 'elixir']] as const) {
      const ready = await p.waitLine(line => {
        try {return (JSON.parse(line) as {ready?: boolean}).ready === true;} catch {return false;}
      }, 20000);
      assert.deepEqual(JSON.parse(ready), language === 'elixir'
        ? {ready: true, language, version: '2.0.1'}
        : {ready: true, language});
    }
    const peerSelectors = await call(ex, base('rfc9421', http[0]!, 0), {op: 'selectors'});
    for (const [name, values] of Object.entries({http, jws})) assert.deepEqual(peerSelectors.selectors?.[name as keyof NonNullable<Response['selectors']>]?.toSorted(), values.toSorted(), name + ' registry parity');
    const definition = ddl(table); assert.ok(definition.ok); await db.query(definition.value);
    const tsDirectory = await call(ts, base('web_bot_auth', 'ed25519', 0), {op: 'directory.start'});
    // Reuse the existing TLS certificate helper; the reverse publisher itself runs in OTP SSL.
    const tls = await peer((_req, res) => {res.writeHead(503); res.end();});
    let exDirectory: Response;
    try {
      exDirectory = await call(ex, base('web_bot_auth', 'ed25519', 0), {op: 'directory.start', key: Buffer.from(tls.tlsOptions.key).toString('base64url'), cert: Buffer.from(tls.tlsOptions.cert).toString('base64url'), ca: Buffer.from(tls.ca).toString('base64url')});
    } finally {await tls.close();}
    assert.ok(exDirectory.location, JSON.stringify(exDirectory));
    for (const family of families) for (const [sender, receiver, direction, directory] of [[ts, ex, 'typescript → elixir', tsDirectory], [ex, ts, 'elixir → typescript', exDirectory]] as const) {
      const row = {family, direction, rounds: 0, cases: 0, rejections: 0, disagreements: 0}; rows.push(row);
      for (let round = 0; round < rounds; round++) {
        const algorithms = family === 'rfc9421' ? http : family === 'jws' ? jws : family === 'web_bot_auth' ? webBotAlgorithms : ['ed25519'];
        for (const algorithm of algorithms) {
          const r = base(family, algorithm, round);
          if (family === 'replay') {
            const claim = {...r, op: 'claim', table, namespace: bytes(751600, 16), nonce: `${direction}-${round}-${table}`, retainUntil: '253402300799'};
            const first = await call(sender, claim), second = await call(receiver, claim);
            check(first.claim === 'claimed' && second.claim === 'already_claimed', row, 'replay/atomic.claim', claim, first, second); row.cases++; continue;
          }
          const request = {...r, ...(family === 'web_bot_auth' ? {location: directory.location, ca: directory.ca} : {})};
          const signed = await call(sender, request as Request, {op: 'sign'});
          const verified = await call(receiver, request as Request, {...signed, op: 'verify'});
          check(verified.accepted === true && (family !== 'jws' || verified.bytes === r.bytes) && (family !== 'web_bot_auth' || verified.proof === 'signed'), row, family + '/crypto.valid', request, signed, verified); row.cases++;
          if (family === 'web_bot_auth' && round === 0 && algorithm === webBotAlgorithms[0]) {
            const opposite = directory === tsDirectory ? exDirectory : tsDirectory;
            const wrongCa = await call(receiver, request as Request, {...signed, op: 'verify', ca: opposite.ca});
            assertRejection(wrongCa, 'discovery/tls_failed'); row.rejections++;
            // Republish the real signed bytes at another trusted origin.
            const directoryBytes = await call(sender, request as Request, {op: 'directory.read'});
            await call(receiver, request as Request, {...directoryBytes, op: 'directory.publish'});
            const wrongOrigin = await call(receiver, request as Request, {...signed, op: 'verify', location: opposite.location, ca: opposite.ca});
            assertRejection(wrongOrigin, 'discovery/directory_signature_invalid'); row.rejections++;
          }
          const changed = family === 'jws' ? {compact: tamper(signed.compact!, 2)} : {fields: signed.fields!.map(([n, x]) => [n, n === 'x-exchange' ? Buffer.from('tampered').toString('base64url') : x])};
          const rejected = await call(receiver, request as Request, {...signed, ...changed, op: 'verify'});
          assertRejection(rejected, family === 'jws' ? 'jose/crypto.invalid_signature' : 'core/crypto.invalid_signature');
          check(rejected.accepted === false, row, family + '/crypto.invalid_signature', request, signed, rejected); row.rejections++;
        }
        row.rounds++;
      }
      t.diagnostic(JSON.stringify(row));
    }
    assert.equal((await db.query(`SELECT count(*) AS count FROM "${table}" WHERE namespace <> ''::bytea`)).rows[0]?.count, '64');
    const receipt = '| Family | Direction | Rounds | Cases | Rejections | Disagreements |\n| --- | --- | ---: | ---: | ---: | ---: |\n' + rows.map(r => `| ${r.family} | ${r.direction} | ${r.rounds} | ${r.cases} | ${r.rejections} | ${r.disagreements} |`).join('\n');
    console.log(receipt);
  } catch (error) {original = error; throw error;}
  finally {
    ts.end(); ex.end();
    await Promise.all([ts.stop(), ex.stop()]);
    await cleanupDatabase(db, table, original);
  }
});
