// Signed compact wire exchange using the RFC 7515 Appendix A.2 test key.
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {Custody, JWT, PublicKey, type Result} from '../../sdks/typescript/src/index.ts';

const [fixture, input, output] = process.argv.slice(2);
assert.ok(fixture && input && output);
const {key: jwk, header, claims, now, profile} = JSON.parse(readFileSync(fixture, 'utf8'));
const take = <T>(result: Result<T>): T => {
  assert.ok(result.ok, 'RequestSeal JWT exchange');
  return result.value;
};
const algorithm = header.alg;
const exact = (value: string) => ({mode: 'exact', value});
const sole = (value: string) => ({mode: 'sole', value});
const policies = {
  jwt: {},
  rfc7523_client_authentication: {
    issuer: 'https://client.example', clientId: 'https://client.example',
    issuance: {mode: 'self_issued', value: 'https://client.example'},
    subject: exact('https://client.example'), audience: sole('https://authz.example.net'),
    typ: exact('client-authentication+jwt'),
  },
  rfc7523_authorization_grant: {
    issuer: 'https://jwt-idp.example.com', issuance: 'trusted_issuer', subject: 'required',
    audience: sole('https://authz.example.net'), audienceKind: 'as_issuer', typ: exact('grant+jwt'),
  },
  oauth_id_jag_06: {
    issuer: 'https://acme.idp.example/', subject: 'required', typ: exact('oauth-id-jag+jwt'),
    audience: sole('https://acme.chat.example/'), clientId: 'f53f191f9311af35',
    issuerTenant: 'absent', recipientTenant: 'absent', jti: 'required',
  },
};
assert.ok(Object.hasOwn(policies, profile));
const stamp = profile === 'oauth_id_jag_06' ? 'draft-ietf-oauth-identity-assertion-authz-grant-06' : profile;
const handle = take(await Custody.local({jws: algorithm}, jwk));
try {
  const key = take(await PublicKey.import({kty: jwk.kty, n: jwk.n, e: jwk.e}));
  const policy = {
    profile, issuer: claims.iss, audience: {mode: 'sole', value: claims.aud},
    typ: {mode: 'exact', value: header.typ}, algorithms: [algorithm],
    time: {
      clock: () => now, maxClockWidth: 0, skew: 0, exp: 'required', nbf: 'optional',
      iat: 'required', maxAge: 60, maxFutureExp: 3600,
    },
    subject: {mode: 'exact', value: claims.sub}, jti: 'not_required', timeout: 5000, deny: 'none',
    ...policies[profile as keyof typeof policies],
  };
  const pin = {algorithm, kid: header.kid === undefined ? 'absent' : exact(header.kid), purpose: 'unassigned'};
  const verification = take(JWT.policy({...policy, keySource: {mode: 'single', ...pin, key}}));
  for (const token of JSON.parse(readFileSync(input, 'utf8'))) {
    const result = take(await JWT.verify(token, verification));
    assert.deepEqual({...result.claims}, claims);
    assert.equal(result.algorithm, algorithm);
    assert.equal(result.checkedAt, now);
    assert.equal(result.profile, stamp);
  }
  const signing = take(JWT.signingPolicy({...policy, signer: {...pin, handle}}));
  writeFileSync(output, JSON.stringify(take(await JWT.sign(claims, signing))));
} finally {
  take(await handle.release());
}
