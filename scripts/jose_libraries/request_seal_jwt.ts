// Signed compact wire exchange using the RFC 7515 Appendix A.2 test key.
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {Custody, JWT, PublicKey, type Result} from '../../sdks/typescript/src/index.ts';

const [fixture, input, output] = process.argv.slice(2);
assert.ok(fixture && input && output);
const {key: jwk, header, claims, now} = JSON.parse(readFileSync(fixture, 'utf8'));
const take = <T>(result: Result<T>): T => {
  assert.ok(result.ok, 'RequestSeal JWT exchange');
  return result.value;
};
const algorithm = header.alg;
const handle = take(await Custody.local({jws: algorithm}, jwk));
try {
  const key = take(await PublicKey.import({kty: jwk.kty, n: jwk.n, e: jwk.e}));
  const policy = {
    profile: 'jwt', issuer: claims.iss, audience: {mode: 'sole', value: claims.aud},
    typ: {mode: 'exact', value: header.typ}, algorithms: [algorithm],
    time: {
      clock: () => now, maxClockWidth: 0, skew: 0, exp: 'required', nbf: 'optional',
      iat: 'required', maxAge: 60, maxFutureExp: 60,
    },
    subject: {mode: 'exact', value: claims.sub}, jti: 'not_required', timeout: 5000, deny: 'none',
  };
  const pin = {algorithm, kid: {mode: 'exact', value: header.kid}, purpose: 'unassigned'};
  const verification = take(JWT.policy({...policy, keySource: {mode: 'single', ...pin, key}}));
  for (const token of JSON.parse(readFileSync(input, 'utf8'))) {
    const result = take(await JWT.verify(token, verification));
    assert.deepEqual({...result.claims}, claims);
    assert.equal(result.algorithm, algorithm);
    assert.equal(result.checkedAt, now);
  }
  const signing = take(JWT.signingPolicy({...policy, signer: {...pin, handle}}));
  writeFileSync(output, JSON.stringify(take(await JWT.sign(claims, signing))));
} finally {
  take(await handle.release());
}
