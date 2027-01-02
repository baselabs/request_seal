// Independent panva/jose producer and reciprocal consumer. Test keys only.
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { randomBytes, createHash, diffieHellman, createPrivateKey, createPublicKey } from 'node:crypto';
const jose = await import(pathToFileURL(process.env.REQUESTSEAL_NPM_JOSE));
const [mode, input, output] = process.argv.slice(2);
const b64 = b => Buffer.from(b).toString('base64url');
const configurations = ['P-256', 'X25519'].flatMap(curve => ['ECDH-ES', 'ECDH-ES+A256KW'].map(alg => ({alg, curve})))
  .concat(['A128KW', 'A256KW', 'A128GCMKW', 'A256GCMKW', 'dir'].map(alg => ({alg})));
async function make() {
  const rows = [];
  for (const {alg, curve} of configurations) for (const enc of ['A128GCM', 'A256GCM']) {
    let privateJwk, publicKey, ephemeralPrivate;
    if (curve) {
      const pair = await jose.generateKeyPair(alg, {crv: curve, extractable: true});
      privateJwk = await jose.exportJWK(pair.privateKey);
      publicKey = pair.publicKey;
      const ephemeral = await jose.generateKeyPair(alg, {crv: curve, extractable: true});
      ephemeralPrivate = await jose.exportJWK(ephemeral.privateKey);
    } else {
      const width = alg.startsWith('A128') ? 16 : alg === 'dir' && enc === 'A128GCM' ? 16 : 32;
      privateJwk = {kty: 'oct', k: b64(randomBytes(width))};
      publicKey = await jose.importJWK(privateJwk, alg);
    }
    const plaintext = randomBytes(53);
    const producer = new jose.CompactEncrypt(plaintext).setProtectedHeader({alg, enc});
    let cek;
    if (curve) {
      const epk = await jose.importJWK(ephemeralPrivate, alg);
      producer.setKeyManagementParameters({epk, apu: new TextEncoder().encode('Alice'), apv: new TextEncoder().encode('Bob')});
    }
    if (alg !== 'ECDH-ES' && alg !== 'dir') {
      cek = randomBytes(enc === 'A128GCM' ? 16 : 32);
      producer.setContentEncryptionKey(cek);
    }
    const token = await producer.encrypt(publicKey);
    const decrypted = await jose.compactDecrypt(token, await jose.importJWK(privateJwk, alg));
    if (!Buffer.from(decrypted.plaintext).equals(plaintext)) throw new Error('npm producer verification');
    const row = {provider: 'npm-jose-6.2.17', alg, enc, key: privateJwk, token, plaintext: b64(plaintext)};
    if (curve) {
      const publicJwk = {...privateJwk}; delete publicJwk.d;
      const z = diffieHellman({privateKey: createPrivateKey({key: ephemeralPrivate, format: 'jwk'}), publicKey: createPublicKey({key: publicJwk, format: 'jwk'})});
      const field = data => {data = Buffer.from(data); const len = Buffer.alloc(4); len.writeUInt32BE(data.length); return Buffer.concat([len, data]);};
      const id = alg === 'ECDH-ES' ? enc : alg;
      const bits = alg === 'ECDH-ES' && enc === 'A128GCM' ? 128 : 256;
      const counter = Buffer.from([0,0,0,1]); const length = Buffer.alloc(4); length.writeUInt32BE(bits);
      const derived = createHash('sha256').update(Buffer.concat([counter,z,field(id),field('Alice'),field('Bob'),length])).digest().subarray(0,bits/8);
      row.agreement = {ephemeral_private: ephemeralPrivate.d, cek: b64(cek ?? derived), encrypted_key: token.split('.')[1], epk: JSON.parse(Buffer.from(token.split('.')[0], 'base64url')).epk, apu: b64('Alice'), apv: b64('Bob')};
    }
    rows.push(row);
  }
  writeFileSync(output, JSON.stringify(rows));
}
if (mode === 'make') await make();
else if (mode === 'verify') {
  const rows = JSON.parse(readFileSync(input));
  for (const row of rows) {
    const {plaintext} = await jose.compactDecrypt(row.token, await jose.importJWK(row.key, row.alg));
    if (b64(plaintext) !== row.plaintext) throw new Error(`npm reciprocal ${row.alg}`);
  }
  process.stdout.write(`PASS npm jose 6.2.17 decrypted ${rows.length} RequestSeal envelopes\n`);
} else if (mode === 'jwt-make' || mode === 'jwt-verify') {
  const {key, header, claims, now} = JSON.parse(readFileSync(input));
  if (mode === 'jwt-make') {
    const token = await new jose.SignJWT(claims).setProtectedHeader(header)
      .sign(await jose.importJWK(key, header.alg));
    writeFileSync(output, JSON.stringify(token));
  } else {
    const publicKey = await jose.importJWK({kty: key.kty, n: key.n, e: key.e}, header.alg);
    for (const token of JSON.parse(readFileSync(output))) {
      const checked = await jose.jwtVerify(token, publicKey, {
        algorithms: [header.alg], typ: header.typ,
        issuer: claims.iss, audience: claims.aud, subject: claims.sub,
        currentDate: new Date(now * 1000), requiredClaims: ['iat', 'exp'],
      });
      assert.deepEqual(checked.protectedHeader, header);
      assert.deepEqual(checked.payload, claims);
    }
  }
} else if (mode === 'jws-json-make' || mode === 'jws-json-verify') {
  const {payload, signers} = JSON.parse(readFileSync(input));
  const bytes = Buffer.from(payload, 'base64url');
  if (mode === 'jws-json-make') {
    const keys = await Promise.all(signers.map(({key, algorithm}) => jose.importJWK(key, algorithm)));
    const single = await new jose.FlattenedSign(bytes).setProtectedHeader({alg: signers[0].algorithm})
      .setUnprotectedHeader({kid: 'peer-1'}).sign(keys[0]);
    const producer = new jose.GeneralSign(bytes);
    for (const [i, {algorithm}] of signers.entries()) {
      producer.addSignature(keys[i]).setProtectedHeader({alg: algorithm}).setUnprotectedHeader({kid: `peer-${i + 1}`});
    }
    const multiple = await producer.sign();
    const rows = [];
    for (const [serialization, wire] of [['flattened', single], ['general', multiple]]) {
      assert.equal(wire.payload, payload);
      rows.push({serialization, detached: false, wire});
      const {payload: _omitted, ...detached} = wire;
      rows.push({serialization, detached: true, wire: detached});
    }
    writeFileSync(output, JSON.stringify(rows));
  } else {
    const keys = await Promise.all(signers.map(({key, algorithm}) => {
      const {d, p, q, dp, dq, qi, ...publicJwk} = key;
      return jose.importJWK(publicJwk, algorithm);
    }));
    const rows = JSON.parse(readFileSync(output));
    assert.equal(rows.length, 8);
    for (const {serialization, detached, wire} of rows) {
      assert.equal(Object.hasOwn(wire, 'payload'), !detached);
      if (!detached) assert.equal(wire.payload, payload);
      const slots = serialization === 'general' ? wire.signatures : [wire];
      assert.equal(slots.length, serialization === 'general' ? keys.length : 1);
      for (const [i, slot] of slots.entries()) {
        const result = await jose.flattenedVerify({...slot, payload}, keys[i], {algorithms: [signers[i].algorithm]});
        assert.equal(b64(result.payload), payload);
        assert.equal(result.protectedHeader.alg, signers[i].algorithm);
      }
    }
  }
} else if (mode === 'jwe-json-make' || mode === 'jwe-json-open') {
  const {payload, aad, recipients} = JSON.parse(readFileSync(input));
  const contents = Buffer.from(payload, 'base64url'), associated = Buffer.from(aad, 'base64url');
  if (mode === 'jwe-json-make') {
    const keys = await Promise.all(recipients.map(({key: {d, p, q, dp, dq, qi, ...publicKey}, algorithm}) =>
      jose.importJWK(publicKey, algorithm)));
    const single = await new jose.FlattenedEncrypt(contents).setProtectedHeader({alg: recipients[0].algorithm, enc: 'A128GCM'})
      .setAdditionalAuthenticatedData(associated).encrypt(keys[0]);
    const producer = new jose.GeneralEncrypt(contents).setProtectedHeader({enc: 'A128GCM'}).setAdditionalAuthenticatedData(associated);
    for (const [i, {algorithm}] of recipients.entries()) {
      producer.addRecipient(keys[i]).setUnprotectedHeader({alg: algorithm, kid: 'peer-label'});
    }
    const general = await producer.encrypt();
    const damaged = structuredClone(general);
    const damagedIndex = recipients.length - 1;
    const bytes = Buffer.from(damaged.recipients[damagedIndex].encrypted_key, 'base64url');
    bytes[0] ^= 1;
    damaged.recipients[damagedIndex].encrypted_key = b64(bytes);
    writeFileSync(output, JSON.stringify([
      {serialization: 'flattened', wire: single}, {serialization: 'general', wire: general},
      {serialization: 'general', wire: damaged, damagedIndex},
    ]));
  } else {
    const keys = await Promise.all(recipients.map(({key, algorithm}) => jose.importJWK(key, algorithm)));
    const rows = JSON.parse(readFileSync(output));
    assert.equal(rows.length, 8);
    for (const {serialization, wire, damagedIndex} of rows) {
      if (serialization === 'flattened') {
        const opened = await jose.flattenedDecrypt(wire, keys[0], {keyManagementAlgorithms: [recipients[0].algorithm]});
        assert.equal(b64(opened.plaintext), payload);
        assert.equal(opened.additionalAuthenticatedData && b64(opened.additionalAuthenticatedData), wire.aad);
        continue;
      }
      const {recipients: slots, ...shared} = wire;
      assert.equal(slots.length, keys.length);
      for (const [i, slot] of slots.entries()) {
        const isolated = {...shared, recipients: [slot]};
        const attempt = jose.generalDecrypt(isolated, keys[i], {keyManagementAlgorithms: [recipients[i].algorithm]});
        if (i === damagedIndex) await assert.rejects(attempt);
        else {
          const opened = await attempt;
          assert.equal(b64(opened.plaintext), payload);
          assert.equal(b64(opened.additionalAuthenticatedData), aad);
        }
      }
    }
  }
} else throw new Error('mode');
