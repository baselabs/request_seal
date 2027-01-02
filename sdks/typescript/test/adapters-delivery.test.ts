import nodeTest from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import { connect, createServer as createTCPServer, type AddressInfo, type Socket } from 'node:net';
import { execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Custody, Journal, Message, Policy, createJournalMemoryStore, createMemoryStore, err, ok,
  remainingMs, sign, withDeadline, type Context, type Result, type KeyHandle } from '../src/index.ts';
import { custodyError } from '../src/errors/types.ts';
import { nodeAdapterTest } from './support/node-adapter-test.ts';
import { peer } from './support/discovery-peer.ts';
import * as fetchAdapter from '../src/adapters/fetch/index.ts';
import * as nodeAdapter from '../src/adapters/node-http/index.ts';
function value<T>(r: Result<T>): T { assert.ok(r.ok, JSON.stringify(r)); return r.value; }
async function listen(server: Server, host = '127.0.0.1'): Promise<string> {
  server.listen(0, host); await once(server, 'listening');
  const address = server.address(); assert.ok(address && typeof address === 'object');
  return `http://${host.includes(':') ? `[${host}]` : host}:${address.port}`;
}
async function close(server: Server): Promise<void> {
  if (!server.listening) {server.closeAllConnections(); return;}
  const done = new Promise<void>((resolve, reject) => server.close(e => e ? reject(e) : resolve()));
  server.closeAllConnections(); await done;
}
// Waits until a new connection to the port is refused, so a later attempt cannot reach the peer
// on any runtime, whatever its listener's close timing.
async function refusedAt(port: number): Promise<void> {
  for (let attempt = 0; attempt < 200; attempt++) {
    const code = await new Promise<string>(resolve => {
      const socket = connect(port, '127.0.0.1');
      socket.once('connect', () => {socket.destroy(); resolve('open');});
      socket.once('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'));
    });
    if (code === 'ECONNREFUSED') return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.fail('the closed listener still accepts connections');
}
async function withPeer(server: Server, check: (url: string, key: KeyHandle) => Promise<void>): Promise<void> {
  const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
  try {await check(await listen(server), key);}
  finally {await key.release(); await close(server);}
}
function expectFailure(result: Result<unknown>, reason: string, stage: string, attempt: number): void {
  assert.ok(!result.ok, 'expected a bounded adapter failure');
  assert.equal(result.error.kind, 'adapter');
  if (result.error.kind !== 'adapter') return;
  assert.equal(result.error.reason, reason);
  assert.equal(result.error.stage, stage);
  assert.equal(result.error.attempt, attempt);
  assert.equal(result.error.source, null);
  assert.equal(result.error.retryable, false);
}
const spec = {label: 'sig', components: '("@method")', algorithm: 'hmac-sha256', expiresIn: 60};
const nativeNode = !process.versions.bun && !(globalThis as {Deno?: unknown}).Deno;
const denoVersion = (globalThis as {Deno?: {version?: {deno?: string}}}).Deno?.version?.deno;
const fetchVerification = (fetchAdapter.FETCH_VERIFICATION_RUNTIMES as readonly string[]).includes(`deno:${denoVersion}`);
const nodeHTTPTest = nodeAdapterTest(import.meta.url);
const authoritySpec = {...spec, components: '("@method" "@authority")'};
const ipv6Unavailable = (error: unknown): boolean =>
  error instanceof Error && ['EAFNOSUPPORT', 'EADDRNOTAVAIL', 'ENODEV'].includes((error as NodeJS.ErrnoException).code ?? '');
for (const name of ['fetch', 'node-http'] as const) {
  const test = name === 'node-http' ? nodeHTTPTest : nodeTest;
  const classify = name === 'fetch' ? fetchAdapter.classify : nodeAdapter.classify;
  const other = name === 'fetch' ? nodeAdapter.classify : fetchAdapter.classify;
  const send = (url: string, signer: unknown, options: Record<string, unknown> = {},
    request: {method?: string; body?: Uint8Array<ArrayBuffer>; headers?: [string, string][]} = {}, signing = spec) => {
    const context = value(withDeadline({timeoutMs: 10000}));
    return name === 'fetch'
      ? fetchAdapter.signedFetch(url, request, {spec: signing, signer}, {context, ...options})
      : nodeAdapter.signedRequest({url, context, ...request, ...options}, signing, signer);
  };
  for (const status of [200, 401, 500, 502, 504]) test(`${name} delivery classifies received ${status}`, async () => {
    let received = 0;
    await withPeer(createServer((_req, res) => {received++; res.writeHead(status).end();}), async (url, key) => {
      const result = await send(url, key);
      assert.ok(result.ok, JSON.stringify(result));
      assert.equal(received, 1, 'classification never retries');
      assert.equal(classify(result), status === 502 || status === 504 ? 'unknown' : 'answered');
      const unknownStatuses = [100, status, 599];
      const outcome = classify(result, {unknownStatuses});
      unknownStatuses.splice(1, 1);
      assert.equal(outcome, 'unknown');
      assert.equal(classify(result, {unknownStatuses}), classify(result));
      for (const invalid of [{unknownStatuses: [status, status]}, {unknownStatuses: [99]},
        {unknownStatuses: [600]}, {unknownStatuses: [200.5]}, {unknownStatuses: ['200']},
        {unknownStatuses: new Array(501)}, {unknownStatuses: Array(1)}, {unknownStatuses: null},
        {unknownStatuses: undefined}, {other: true}, null,
        Object.defineProperty({}, 'unknownStatuses', {get() {assert.fail('read an accessor');}}),
        {unknownStatuses: [200, Object.create(null)]},
      ]) assert.equal(classify(result, invalid), 'unknown');
      assert.equal(other(result), 'unknown');
      assert.equal(classify({...result}), 'unknown', 'a structural copy carries no delivery evidence');
      if ('response' in result.value) await result.value.response.body?.cancel();
    });
  });
  test(`${name} delivery refuses first attach and sign failures before a peer receives bytes`, async () => {
    let received = 0;
    await withPeer(createServer((_req, res) => {received++; res.end();}), async (url, key) => {
      for (const result of [await send(url, key, {unknown: true}), await send(url, {})]) {
        assert.ok(!result.ok); assert.equal(classify(result), 'refused');
        assert.equal(other(result), 'unknown');
      }
      assert.equal(received, 0);
    });
  });
  test(`${name} delivery distinguishes transport evidence on a first closed port and reserved DNS name`, async () => {
    const server = createServer(); const closed = await listen(server); await close(server);
    await refusedAt(Number(new URL(closed).port));
    const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
    try {
      const refused = name === 'node-http';
      for (const url of [closed, 'http://delivery-canary.invalid/']) {
        for (const options of [{}, {maxRetries: 1}, {onSigned: () => ok(true)},
          {onSigned: () => ok(true), maxRetries: undefined, maxRedirects: 0}]) {
          const result = await send(url, key, options);
          expectFailure(result, refused ? 'request_not_sent' : 'invalid_request',
            refused ? 'transport' : 'sign', 1);
          assert.equal(classify(result), refused ? 'refused' : 'unknown');
          assert.doesNotMatch(JSON.stringify(result), /delivery-canary|127\.0\.0\.1|ECONN|ENOTFOUND|stack/);
        }
      }
    } finally {await key.release();}
  });
  test(`${name} only sends after onSigned approves and keeps callback failures private`, async () => {
    let connections = 0;
    const server = createServer((_req, res) => res.end());
    server.on('connection', () => connections++);
    await withPeer(server, async (url, key) => {
      let calls = 0;
      for (const reject of [
        () => {throw new Error('private callback details');},
        () => Promise.reject(new Error('private callback details')),
        () => false, () => ok(false), () => ok('not_found'),
        () => err(custodyError('deadline_exceeded')), () => undefined,
      ]) {
        const result = await send(url, key, {onSigned: () => {calls++; return reject();}});
        expectFailure(result, 'signing_failed', 'sign', 1);
        assert.equal(classify(result), 'refused');
      }
      const resolution = Promise.withResolvers<Result<true>>();
      const context = value(withDeadline({timeoutMs: 1500}));
      const ended = await send(url, key, {context, onSigned: () => {calls++; return resolution.promise;}});
      assert.ok(!ended.ok);
      assert.equal(ended.error.kind, 'custody');
      assert.equal(ended.error.reason, 'deadline_exceeded');
      assert.equal(classify(ended), 'refused');
      resolution.resolve(ok(true));
      // Give a buggy continuation time to reach the listening peer.
      await new Promise(resolve => setTimeout(resolve, 50));
      assert.equal(calls, 8);
      assert.equal(connections, 0);
    });
  });
  test(`${name} validates onSigned before reading the request or signing spec`, async () => {
    let connections = 0;
    let reads = 0;
    const server = createServer((_request, response) => response.end());
    server.on('connection', () => connections++);
    await withPeer(server, async (url, key) => {
      const blockedSpec = new Proxy(spec, {ownKeys(target) {reads++; return Reflect.ownKeys(target);}});
      const blockedRequest = {get body() {reads++; return new Uint8Array();}};
      const blockedBytes = new Proxy(new Uint8Array(), {get() {reads++; throw new Error('body read');}});
      for (const [attrs, reason] of [
        [{onSigned: () => ok(true), maxRetries: 1}, 'single_attempt_required'],
        [{onSigned: () => ok(true), maxRedirects: 1}, 'single_attempt_required'],
        [{onSigned: 1}, 'invalid_options'],
        [{singleAttempt: true}, 'invalid_options'],
      ] as const) {
        const result = name === 'fetch'
          ? await fetchAdapter.signedFetch(url, blockedRequest, {spec: blockedSpec, signer: key}, attrs)
          : await nodeAdapter.signedRequest({
            url, method: 'POST', body: blockedBytes, ...attrs,
          }, blockedSpec, key);
        expectFailure(result, reason, 'attach', 0);
        assert.equal(classify(result), 'refused');
      }
      assert.equal(reads, 0);
      assert.equal(connections, 0);
    });
  });
  // A raw TCP peer, because a node:http handler cannot reset its connection on Deno 2.5.6 and its
  // unanswered request then holds server close open.
  test(`${name} delivery keeps an open-connection reset and stalled peer unknown`, async () => {
    const received: string[] = [];
    const sockets = new Set<Socket>();
    const peer = createTCPServer(socket => {
      sockets.add(socket); socket.once('close', () => sockets.delete(socket));
      socket.once('data', chunk => {
        const line = Buffer.from(chunk).toString('latin1');
        received.push(line.split(' ', 2)[1]!);
        if (line.startsWith('GET /reset ')) socket.destroy();
      });
    });
    peer.listen(0, '127.0.0.1'); await once(peer, 'listening');
    const {port} = peer.address() as AddressInfo;
    const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
    try {
      for (const path of ['/reset', '/stall']) {
        const context = value(withDeadline({timeoutMs: 2000}));
        const result = await send(`http://127.0.0.1:${port}${path}`, key, {context});
        assert.ok(!result.ok); assert.equal(classify(result), 'unknown');
        if (path === '/reset') expectFailure(result, 'invalid_request', 'sign', 1);
        assert.doesNotMatch(JSON.stringify(result), /stack|ECONN|socket hang up/);
        assert.equal(remainingMs(context) > 0, path === '/reset', `only the stalled peer waits for the deadline (${path})`);
      }
      assert.deepEqual(received, ['/reset', '/stall'], 'both failures followed real request bytes');
    } finally {
      await key.release();
      peer.close();
      for (const socket of sockets) socket.destroy();
      // Deno 2.5.6 never calls back a TCP server close after a server-side destroy; a refused
      // connection proves the listener is gone on every runtime.
      await refusedAt(port);
    }
  });
  test(`${name} delivery keeps failed response verification unknown`, async () => {
    let received = 0;
    await withPeer(createServer((_req, res) => {received++; res.end();}), async (url, key) => {
      const policy = value(Policy.create({algorithms: ['hmac-sha256'], components: '("@status")',
        keyResolver: () => ok({algorithm: 'hmac-sha256', key}), freshness: 'not_evaluated',
        content: 'not_required', replay: 'not_required'}));
      const result = await send(url, key, {verify: {policy, label: 'sig'}});
      assert.ok(!result.ok);
      assert.equal(classify(result), 'unknown');
      assert.equal(received, name === 'fetch' && !fetchVerification ? 0 : 1);
      assert.equal(result.error.kind, 'adapter');
      if (result.error.kind === 'adapter') assert.equal(result.error.stage, 'verify');
    });
  });
  test(`${name} refuses a caller-spend response policy before transport`, async () => {
    if (name === 'fetch' && !fetchVerification) return;
    let received = 0;
    await withPeer(createServer((_req, res) => {received++; res.end();}), async (url, key) => {
      const policy = value(Policy.create({
        algorithms: ['hmac-sha256'], components: '("@status")',
        keyResolver: () => ok({algorithm: 'hmac-sha256', key}),
        freshness: {clock: () => 100, maxAge: 60, skew: 0, requireExpires: false},
        content: 'not_required',
        replay: {
          identifier: 'nonce', namespace: new Uint8Array([1]), timeoutMs: 1000,
          commitment: () => ok(new Uint8Array([2])),
          store: value(createMemoryStore({maxEntries: 1})), spend: 'caller',
        },
      }));
      const result = await send(url, key, {verify: {policy, label: 'sig'}});
      assert.ok(!result.ok);
      assert.equal(result.error.reason, 'invalid_options');
      assert.equal(classify(result), 'refused');
      assert.equal(received, 0);
      assert.equal(result.error.kind, 'adapter');
      if (result.error.kind === 'adapter') {
        assert.equal(result.error.stage, 'attach');
        assert.equal(result.error.attempt, 0);
      }
    });
  });
  test(`${name} delivery does not trust a response capture failure`, async () => {
    await withPeer(createServer((_req, res) => res.end('received')), async (url, key) => {
      const result = await send(url, key, {maxBytes: 0});
      assert.equal(classify(result), name === 'node-http' ? 'unknown' : 'answered');
      if (name === 'node-http') assert.equal(result.ok, false);
      if (result.ok && 'response' in result.value) await result.value.response.body?.cancel();
    });
  });
  for (const allowed of [false, true]) test(`${name} delivery keeps a POST 303 ${allowed ? 'followed by a closed listener' : 'to a disallowed origin'} unknown`, async () => {
    const methods: string[] = [];
    const target = createServer();
    const closed = await listen(target);
    await withPeer(createServer((req, res) => {methods.push(req.method!); req.resume();
      res.writeHead(303, {location: closed}).end();}), async (url, key) => {
      // The target closes after the peer listens, so the peer cannot receive its port.
      await close(target);
      await refusedAt(Number(new URL(closed).port));
      const result = await send(url, key, {maxRedirects: 1,
        ...(allowed ? {allowedOrigins: [closed]} : {})},
        {method: 'POST', body: new Uint8Array([1, 2, 3])});
      assert.deepEqual(methods, ['POST']);
      assert.ok(!result.ok); assert.equal(classify(result), 'unknown');
      expectFailure(result, allowed ? 'invalid_request' : 'cross_origin_redirect', 'sign', allowed ? 2 : 1);
    });
  });
  test(`${name} delivery keeps a 503 retry with a refused second connection unknown`, async () => {
    let received = 0;
    const server = createServer(async (req, res) => {
      received++; req.resume();
      const {port} = server.address() as {port: number};
      server.close(); await refusedAt(port);
      // The answering connection ends with the response, so no attempt can reuse it.
      res.writeHead(503, {connection: 'close'}).end(() => req.socket.destroy());
    });
    await withPeer(server, async (url, key) => {
      const result = await send(url, key, {maxRetries: 1});
      assert.ok(!result.ok); assert.equal(classify(result), 'unknown');
      assert.equal(received, 1, 'the first peer really answered before closing its listener');
      assert.equal(result.error.kind, 'adapter');
      if (result.error.kind === 'adapter') assert.equal(result.error.attempt, 2);
      expectFailure(result, 'invalid_request', 'sign', 2);
    });
  });
  test(`${name} delivery after a 421 from a listener that closes before replying`, async (t) => {
    let answered = 0;
    const server = createServer(async (req, res) => {
      req.resume();
      const {port} = server.address() as AddressInfo;
      server.close();
      await refusedAt(port);
      answered++;
      res.writeHead(421, {connection: 'close', 'content-length': '0'}).end();
    });
    await withPeer(server, async (url, key) => {
      const result = await send(url, key);
      assert.equal(answered, 1);
      if (name === 'fetch' && (nativeNode || !result.ok)) {
        expectFailure(result, 'invalid_request', 'sign', 1);
        assert.equal(classify(result), 'unknown');
        t.diagnostic('Fetch did not expose the 421 before its transport failed');
      } else {
        assert.ok(result.ok);
        const status = 'status' in result.value ? result.value.status : result.value.response.status;
        assert.equal(status, 421);
        assert.equal(classify(result), 'answered');
        t.diagnostic('The adapter exposed the 421 response');
        if ('response' in result.value) await result.value.response.arrayBuffer();
      }
    });
  });
  test(`${name} records the signed bytes before a lost answer and can reissue the operation`, async () => {
    const sockets = new Set<Socket>();
    const journalState: {
      recorded?: number | 'not_found';
      approved?: Message;
      received?: {head: string; recorded: number | 'not_found' | undefined};
    } = {};
    const server = createTCPServer(socket => {
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
      let head = '';
      socket.on('data', chunk => {
        head += chunk.toString('latin1');
        if (!head.includes('\r\n\r\n')) return;
        journalState.received = {head, recorded: journalState.recorded};
        socket.destroy();
      });
    });
    const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
    let port: number | undefined;
    try {
      server.listen(0, '127.0.0.1'); await once(server, 'listening');
      port = (server.address() as AddressInfo).port;
      const url = `http://127.0.0.1:${port}/order`;
      const operationKey = '"order-7"';
      const fields: [string, string][] = [['idempotency-key', operationKey]];
      const input = value(await Message.request('GET', url, fields, new Uint8Array(), {digest: ['sha-256']}));
      const context = value(withDeadline({timeoutMs: 10000}));
      const journal = value(createJournalMemoryStore({maxEntries: 1}));
      const entry = value(await Journal.entry(input, {
        operationKey, namespace: 'orders', retainUntil: Math.floor(Date.now() / 1000) + 120,
      }));
      const signing = {...spec, components: '("@method" "@target-uri" "content-digest" "idempotency-key")'};
      const request = {headers: input.fields.map((field): [string, string] => [field.name, Buffer.from(field.value).toString('latin1')])};
      const missing = await send(url, key, {
        context, onSigned: (message: Message, active: Context) => Journal.sent(journal, entry, message, {}, active),
      }, request, signing);
      expectFailure(missing, 'signing_failed', 'sign', 1);
      assert.equal(classify(missing), 'refused');
      assert.equal(Boolean(journalState.received), false);
      assert.equal(value(await Journal.record(journal, entry, context)), 'recorded');
      const result = await send(url, key, {
        context,
        onSigned: async (message: Message, active: Context) => {
          journalState.approved = message;
          assert.ok(active.deadline <= context.deadline);
          const sent = await Journal.sent(journal, entry, message, {}, active);
          journalState.recorded = value(sent);
          return typeof journalState.recorded === 'number' ? ok(true) : ok(false);
        },
      }, request, signing);
      expectFailure(result, 'invalid_request', 'sign', 1);
      assert.equal(classify(result), 'unknown');
      const {approved, received, recorded} = journalState;
      assert.equal(received?.recorded, 1);
      const signature = approved?.fields.find(field => field.name.toLowerCase() === 'signature');
      assert.ok(signature && received);
      assert.ok(received.head.split('\r\n').some(line =>
        line.toLowerCase().startsWith('signature: ') && line.slice('signature: '.length) === Buffer.from(signature.value).toString('latin1')));
      assert.equal(value(await Journal.outcome(journal, entry, recorded, classify(result), context)), 'classified');
      const reissued = value(await Journal.reissue(journal, 'orders', operationKey, {
        sign: (message: Message) => sign(message, signing, key),
      }, context));
      assert.notEqual(reissued, 'not_found');
      assert.ok(reissued !== 'not_found');
      assert.equal(reissued.rawTarget, approved?.rawTarget);
      const fresh = reissued.fields.find(field => field.name.toLowerCase() === 'signature');
      assert.ok(fresh);
      assert.notDeepEqual(fresh.value, signature.value);
    } finally {
      server.close();
      for (const socket of sockets) socket.destroy();
      if (port !== undefined) await refusedAt(port);
      await key.release();
    }
  });
  test(`${name} delivery rejects unrelated and adversarial result shapes without reading them`, () => {
    for (const result of [null, undefined, 1, 'answered', {}, {ok:true,value:{status:200}},
      {ok:false,error:{kind:'adapter',adapter:name,stage:'sign'}},
      Object.defineProperty({}, 'ok', {get() {assert.fail('classifier read caller shape');}})]) {
      assert.equal(classify(result), 'unknown');
    }
  });
}

nodeHTTPTest('Node delivery accepts exactly one matching Host and replaces it on an authority change', async () => {
  const seen: (string | undefined)[] = [];
  const target = createServer((req, res) => {seen.push(req.headers.host); res.end();});
  const destination = await listen(target);
  const server = createServer((req, res) => {
    seen.push(req.headers.host);
    res.writeHead(307, {location: destination}).end();
  });
  try {
    await withPeer(server, async (url, key) => {
      const host = new URL(url).host;
      const options = {url, maxRedirects: 1, allowedOrigins: [destination]};
      for (const headers of [[['Host', 'other.example']], [['Host', host + ' ']],
        [['Host', host], ['hOsT', host]]]) {
        expectFailure(await nodeAdapter.signedRequest({...options, headers}, authoritySpec, key),
          'invalid_options', 'attach', 0);
      }
      expectFailure(await nodeAdapter.signedRequest({...options, headers: [['Host', host]]},
        {...spec, components: '("host")'}, key), 'unsupported_component', 'sign', 1);
      assert.deepEqual(seen, []);
      const result = value(await nodeAdapter.signedRequest({...options, headers: [['hOsT', host]]}, authoritySpec, key));
      assert.deepEqual(seen, [host, new URL(destination).host]);
      assert.equal(result.request.authority, seen[1]);
      assert.equal(result.request.fields.some(field => field.name.toLowerCase() === 'host'), false);
    });
  } finally {
    await close(target);
  }
});

for (const name of ['fetch', 'node-http'] as const) {
  const test = name === 'fetch' ? nodeTest : nodeHTTPTest;
  test(`${name} sends the signed IPv6 literal authority over HTTP`, async (t) => {
    const observed: (string | string[] | undefined)[] = [];
    const server = createServer((req, res) => {
      observed.push(req.headers.host, req.headers.signature);
      res.end();
    });
    const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
    try {
      let url: string;
      try {url = await listen(server, '::1');}
      catch (error) {
        if (!ipv6Unavailable(error)) throw error;
        t.diagnostic('Skipped: IPv6 loopback ::1 is unavailable');
        return;
      }
      assert.match(url, /^http:\/\/\[::1\]:\d+$/);
      let approved: Message | undefined;
      const onSigned = (signed: Message) => {
        approved = signed;
        return ok(true as const);
      };
      let message: Message;
      if (name === 'fetch') {
        const result = value(await fetchAdapter.signedFetch(url, undefined, {spec: authoritySpec, signer: key}, {onSigned}));
        message = result.request.message;
        await result.response.arrayBuffer();
      } else {
        message = value(await nodeAdapter.signedRequest({url, onSigned}, authoritySpec, key)).request;
      }
      assert.equal(approved, message);
      assert.equal(observed[0], new URL(url).host);
      assert.equal(message.authority, observed[0]);
      const signature = message.fields.find(field => field.name.toLowerCase() === 'signature');
      assert.ok(signature);
      assert.equal(observed[1], Buffer.from(signature.value).toString('latin1'));
    } finally {
      await key.release();
      await close(server);
    }
  });
}

nodeHTTPTest('Node default HTTP and HTTPS ports are omitted from the admitted IPv6 Host and signed authority', async () => {
  const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
  try {
    for (const url of ['http://[::1]:80/', 'https://[::1]:443/']) {
      const observed: (string | null | undefined)[] = [];
      expectFailure(await nodeAdapter.signedRequest({
        url, headers: [['Host', '[::1]']], onSigned(message: Message) {
          const host = message.fields.find(field => field.name.toLowerCase() === 'host');
          observed.push(message.authority, host && Buffer.from(host.value).toString('latin1'));
          return ok(false);
        },
      }, authoritySpec, key), 'signing_failed', 'sign', 1);
      assert.deepEqual(observed, ['[::1]', '[::1]']);
    }
  } finally {
    await key.release();
  }
});

nodeHTTPTest('Node HTTPS sends the signed IPv6 Host only when the trusted certificate names the address', async (t) => {
  const key = value(await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))}));
  const observed: (string | string[] | undefined)[] = [];
  try {
    for (const accepted of [true, false]) {
      let tls: Awaited<ReturnType<typeof peer>>;
      try {
        tls = await peer((req, res) => {
          observed.push(req.headers.host, req.headers.signature);
          res.end();
        }, '::1', accepted ? 'IP:::1' : 'IP:127.0.0.1', '::1');
      } catch (error) {
        if (!ipv6Unavailable(error)) throw error;
        t.diagnostic('Skipped: IPv6 loopback ::1 is unavailable');
        return;
      }
      try {
        const url = `https://[::1]:${tls.port}/`;
        let requestBytes = 0;
        const socketClosed = new Promise<void>(resolve => {
          tls.server.once('connection', socket => socket.once('close', () => resolve()));
        });
        tls.server.on('secureConnection', socket => socket.on('data', chunk => {requestBytes += chunk.length;}));
        const ca = new TextEncoder().encode(new X509Certificate(tls.ca).toString());
        const result = await nodeAdapter.signedRequest({url, ca}, authoritySpec, key);
        if (accepted) {
          const {request} = value(result);
          assert.equal(request.authority, `[::1]:${tls.port}`);
          const signature = request.fields.find(field => field.name.toLowerCase() === 'signature');
          assert.ok(signature);
          assert.deepEqual(observed, [request.authority, Buffer.from(signature.value).toString('latin1')]);
          assert.ok(requestBytes > 0);
        } else {
          expectFailure(result, 'request_not_sent', 'transport', 1);
          assert.equal(nodeAdapter.classify(result), 'refused');
          assert.equal(tls.requests, 0);
          assert.equal(tls.connections, 1);
          await socketClosed;
          assert.equal(requestBytes, 0);
          assert.doesNotMatch(JSON.stringify(result), /::1|certificate|ERR_TLS|stack/);
        }
      } finally {
        await tls.close();
      }
    }
  } finally {
    await key.release();
  }
});

nodeTest('Node Fetch uses the runtime TLS identity check for an IPv6 literal', {skip: !nativeNode, timeout: 20000}, async (t) => {
  let host: string | undefined;
  let tls: Awaited<ReturnType<typeof peer>>;
  try {
    tls = await peer((req, res) => {host = req.headers.host; res.end();}, '::1', 'IP:::1');
  } catch (error) {
    if (!ipv6Unavailable(error)) throw error;
    t.skip('IPv6 loopback ::1 is unavailable');
    return;
  }
  let scratch: string | undefined;
  try {
    scratch = await mkdtemp(join(tmpdir(), 'request-seal-fetch-tls-'));
    const roots = join(scratch, 'ca.pem');
    await writeFile(roots, new X509Certificate(tls.ca).toString());
    const program = `
      import {Custody} from ${JSON.stringify(new URL('../src/index.ts', import.meta.url).href)};
      import {signedFetch, classify} from ${JSON.stringify(new URL('../src/adapters/fetch/index.ts', import.meta.url).href)};
      const signer = await Custody.local('hmac-sha256', {hmac: crypto.getRandomValues(new Uint8Array(32))});
      if (!signer.ok) throw new Error(signer.error.reason);
      try {
        const result = await signedFetch(${JSON.stringify(`https://[::1]:${tls.port}/`)}, undefined,
          {spec: ${JSON.stringify(authoritySpec)}, signer: signer.value});
        if (result.ok) await result.value.response.arrayBuffer();
        console.log(JSON.stringify({outcome: classify(result), reason: result.ok ? null : result.error.reason,
          authority: result.ok ? result.value.request.message.authority : null}));
      } finally {await signer.value.release();}
    `;
    const {stdout} = await promisify(execFile)(process.execPath,
      ['--experimental-strip-types', '--no-warnings', '--input-type=module', '--eval', program],
      {encoding: 'utf8', env: {NODE_EXTRA_CA_CERTS: roots}, timeout: 10000});
    if (process.versions.node === '22.23.1') {
      assert.deepEqual(JSON.parse(stdout), {outcome: 'unknown', reason: 'invalid_request', authority: null});
      assert.equal(tls.requests, 0, 'Node 22.23.1 refuses this IP SAN before HTTP');
    } else {
      assert.deepEqual(JSON.parse(stdout), {outcome: 'answered', reason: null, authority: host});
      assert.equal(host, `[::1]:${tls.port}`);
      assert.equal(tls.requests, 1);
    }
  } finally {
    await tls.close();
    if (scratch !== undefined) await rm(scratch, {recursive: true, force: true});
  }
});
