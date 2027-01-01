import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, readFile, rm, stat} from 'node:fs/promises';
import {connect, createServer} from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.ts';
import {SSHAgent} from '../src/custody/ssh-agent/index.ts';
import {spawnWithEnvSync as spawnSync} from './support/child-env.ts';
import {approval, baseOf, context, http, message, refused, spent, text, value} from './support/custody.ts';
import {jwsMembers} from './support/jose-policy.ts';
import {nodeAdapterTest} from './support/node-adapter-test.ts';

const socketTest = nodeAdapterTest(import.meta.url);
type Agent = Readonly<{root: string; socket: string; create: (name: string) => Promise<Readonly<{path: string; key: api.PublicKey}>>; add: (path: string) => void; remove: (path: string) => void}>;
/** Run with a real OpenSSH agent that holds only the keys the test adds. */
async function withAgent(run: (agent: Agent) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), 'rsp-')), socket = join(root, 'agent');
  const agent = spawn('ssh-agent', ['-D', '-a', socket], {stdio: 'ignore'});
  const command = (program: string, args: string[]) => {
    const result = spawnSync(program, args, {env: {...process.env, SSH_AUTH_SOCK: socket}, encoding: 'utf8', timeout: 10_000});
    assert.equal(result.status, 0, result.stderr.toString());
  };
  const add = (path: string) => command('ssh-add', [path]);
  try {
    for (let i = 0; ; i++) {
      try {await stat(socket); break;} catch {
        assert.ok(i < 100, 'the agent creates its socket');
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
    await run({
      root, socket, add, remove: path => command('ssh-add', ['-d', path]),
      async create(name) {
        const path = join(root, name);
        command('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path]);
        add(path);
        // RFC 8709 section 4: the blob ends with the 32-byte public key.
        const blob = Buffer.from((await readFile(path + '.pub', 'utf8')).split(' ')[1]!, 'base64');
        return {path, key: value(await api.PublicKey.import({kty: 'OKP', crv: 'Ed25519', x: api.encodeBase64Url(new Uint8Array(blob.subarray(-32)))}))};
      },
    });
  } finally {
    agent.kill('SIGTERM');
    await once(agent, 'exit');
    await rm(root, {recursive: true, force: true});
  }
}
/** The bytes that one connection asked the agent to sign, from its complete request stream. */
function signedInputs(stream: Buffer): string[] {
  const inputs: string[] = [];
  for (let at = 0; at < stream.length;) {
    const end = at + 4 + stream.readUInt32BE(at);
    if (stream[at + 4] === 13) {
      const data = at + 9 + stream.readUInt32BE(at + 5);
      inputs.push(stream.subarray(data + 4, data + 4 + stream.readUInt32BE(data)).toString('latin1'));
    }
    at = end;
  }
  return inputs;
}

socketTest('each agent handle proves possession with fresh bytes after its public key is pinned', {timeout: 30_000}, async () => {
  await withAgent(async ({root, socket, create}) => {
    // This relay passes every byte between the library and the real agent, and keeps the requests.
    const relay = join(root, 'relay'), inputs: string[] = [], closed: Promise<unknown>[] = [];
    const server = createServer(client => {
      const upstream = connect(socket), chunks: Buffer[] = [];
      client.on('data', chunk => {chunks.push(Buffer.from(chunk as Uint8Array));});
      for (const stream of [client, upstream]) stream.on('error', () => {client.destroy(); upstream.destroy();});
      closed.push(new Promise(resolve => client.once('close', resolve)).then(() => {upstream.destroy(); inputs.push(...signedInputs(Buffer.concat(chunks)));}));
      client.pipe(upstream);
      upstream.pipe(client);
    });
    server.listen(relay);
    await once(server, 'listening');
    try {
      const {key} = await create('fresh'), thumbprint = value(await key.thumbprint());
      refused(await SSHAgent.create('ed25519', relay, key, {expectedThumbprint: 'A'.repeat(43)}), 'custody/key_mismatch');
      for (const options of [{}, {expectedThumbprint: thumbprint}, {expectedThumbprint: 'A'.repeat(43)}])
        refused(await SSHAgent.create('ed25519', relay, key, {...options, deny: value(api.DenySet.create([thumbprint]))}), 'custody/key_denied');
      assert.equal(closed.length, 0, 'the agent was not contacted');
      for (const options of [{expectedThumbprint: 'short'}, {expectedThumbprint: undefined}, {deny: [thumbprint]}, {deny: undefined}, {issuedFor: 'nil'}, {issuedFor: true}])
        refused(await SSHAgent.create('ed25519', relay, key, options), 'custody/invalid_options');
      for (let i = 0; i < 2; i++) value(await value(await SSHAgent.create('ed25519', relay, key, {expectedThumbprint: thumbprint})).release());
      await Promise.all(closed);
      assert.equal(inputs.length, 2);
      assert.notEqual(inputs[0], inputs[1]);
      for (const input of inputs) {
        assert.equal(input.length, 69);
        assert.ok(input.startsWith('request-seal custody confirmation v1\0'));
      }
    } finally {await new Promise<void>(done => {server.close(() => done());});}
    const {key} = await create('unreachable');
    refused(await SSHAgent.create('ed25519', join(root, 'absent'), key, {expectedThumbprint: 'A'.repeat(43)}), 'custody/key_mismatch');
    refused(await SSHAgent.create('ed25519', join(root, 'absent'), key, {expectedThumbprint: value(await key.thumbprint())}), 'custody/custodian_unavailable');
  });
});

socketTest('an assigned agent key keeps its purpose and states only a key the agent still holds', {timeout: 30_000}, async () => {
  await withAgent(async ({socket, create, remove}) => {
    const {path, key} = await create('release'), {key: otherKey} = await create('other');
    const handle = value(await SSHAgent.create('ed25519', socket, key, {issuedFor: 'release'}));
    const jws = value(await SSHAgent.create({jws: 'EdDSA'}, socket, key, {issuedFor: 'release'})), plain = value(await SSHAgent.create('ed25519', socket, key));
    try {
      const base = baseOf(await message(), '("@method");created=1700000000'), sign = (bytes: Uint8Array, options: object) => handle.sign('ed25519', bytes, context(), options);
      const signature = value(await sign(base, http));
      assert.equal(value(await api.Crypto.verify('ed25519', key, signature, base)), true);
      assert.equal(value(await handle.verify('ed25519', signature, base, context(), http)), true);
      for (const options of [{operation: 'http'}, {...http, issuedFor: 'audit'}]) {
        refused(await sign(base, options), 'custody/issued_for_mismatch');
        refused(await handle.verify('ed25519', signature, base, context(), options), 'custody/issued_for_mismatch');
      }
      refused(await sign(base, {issuedFor: 'release'}), 'custody/unsupported_operation');
      refused(await sign(text('not a base'), http), 'custody/invalid_data');
      refused(await sign(base, {...http, declaredDigest: new Uint8Array(32)}), 'custody/digest_mismatch');
      const compact = value(await api.JWS.sign([['alg', 'EdDSA']], text('manifest'), jws, {issuedFor: 'release'}));
      value(await api.JWS.verify(compact, {algorithms: ['EdDSA'], timeout: 5000, ...jwsMembers(), requireIssuedFor: 'release', key_resolver: () => api.ok({algorithm: 'EdDSA', key: jws})}));
      value(await plain.sign('ed25519', text('ordinary bytes'), context()));
      const spec = {label: 'sig', algorithm: 'ed25519', signatureInput: '("@method");created=1700000000'}, denied = value(api.DenySet.create([value(await key.thumbprint())]));
      value(await api.sign(await message(), {...spec, deny: value(api.DenySet.create([]))}, plain));
      refused(await api.sign(await message(), {...spec, deny: denied}, plain), 'core/input.key_denied');
      refused(await handle.verify('ed25519', signature, base, context(), {...http, deny: denied}), 'custody/key_denied');
      assert.equal(value(await handle.confirm(key, context(), {issuedFor: 'release'})), true);
      refused(await handle.confirm(key, context()), 'custody/issued_for_mismatch');
      refused(await handle.confirm(otherKey, context(), {issuedFor: 'release'}), 'custody/key_mismatch');
      assert.deepEqual(value(await handle.binding()), {algorithm: 'ed25519', operationFamily: 'http', issuedFor: 'release', thumbprint: value(await key.thumbprint())});
      remove(path);
      refused(await handle.binding(), 'custody/key_not_found');
      refused(await handle.confirm(key, context(), {issuedFor: 'release'}), 'custody/key_not_found');
    } finally {await Promise.all([handle, jws, plain].map(held => held.release()));}
  });
});

socketTest('an approval in front of an agent key is spent once and stays spent when the key is gone', {timeout: 30_000}, async () => {
  await withAgent(async ({socket, create, add, remove}) => {
    const {path, key} = await create('release'), inner = value(await SSHAgent.create('ed25519', socket, key, {issuedFor: 'release'}));
    let asked = 0, decided = () => {};
    const wrap = async (approved: Awaited<ReturnType<typeof approval>>) => value(await api.Gate.wrap(inner, {
      ...approved.config, port: () => {asked++; decided(); return {ok: true, value: approved.admission};},
    }));
    try {
      const first = await approval(), wrapper = await wrap(first), results = await Promise.all([0, 1].map(() => wrapper.sign('ed25519', first.base, context(), http)));
      const won = results.filter(result => result.ok), lost = results.filter(result => !result.ok);
      assert.deepEqual([won.length, lost.length], [1, 1]);
      refused(lost[0]!, 'custody/gate_spent');
      assert.equal(value(await api.Crypto.verify('ed25519', key, value(won[0]!), first.base)), true);
      // Gone before the admission: nobody is asked and nothing is spent.
      const second = await approval(), gone = await wrap(second);
      asked = 0;
      remove(path);
      refused(await gone.sign('ed25519', second.base, context(), http), 'custody/key_not_found');
      assert.equal(asked, 0);
      add(path);
      // Gone after the admission: the signature fails and the decision stays spent.
      decided = () => remove(path);
      refused(await gone.sign('ed25519', second.base, context(), http), 'custody/key_not_found');
      decided = () => {};
      add(path);
      refused(await gone.sign('ed25519', second.base, context(), http), 'custody/gate_spent');
      assert.equal(await spent(second.store), 1);
    } finally {await inner.release();}
  });
});
