import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {Custody, JWS, JWT, createMemoryStore, type JwtPolicy, type KeyHandle} from '../src/index.ts';
import {generated, refused, value, type Cleanup} from './support/custody.ts';

const client = 'rfc7523_client_authentication';
const grant = 'rfc7523_authorization_grant';
const jag = 'oauth_id_jag_06';
const revision = 'draft-ietf-oauth-identity-assertion-authz-grant-06';
const as = 'https://as.example';
const endpoint = as + '/token?realm=registered';
const idp = 'https://idp.example';
const clientId = 'registered-client';
const jagType = 'oauth-id-jag+jwt';
const tenant = 'registered-tenant';
const exact = (value: string) => ({mode: 'exact', value});
const sole = (value: string) => ({mode: 'sole', value});
const selfIssued = {mode: 'self_issued', value: clientId};
const time = {clock: () => 100, maxClockWidth: 0, skew: 0, exp: 'required', nbf: 'optional',
  iat: 'optional', maxAge: 'not_required' as string | number, maxFutureExp: 60};
const publicVectors = new URL('../../../corpus/sources/rfc7515/rfc7515.json', import.meta.url);

type Attrs = {
  profile: JwtPolicy['profile'];
  issuer: string;
  audience: ReturnType<typeof sole>;
  subject: string | ReturnType<typeof exact>;
  typ: 'absent' | ReturnType<typeof exact>;
  time: typeof time;
  jti: string | object;
  algorithms: string[];
  deny: string;
  timeout: number;
  issuance?: string | typeof selfIssued;
  audienceKind?: string;
  clientId?: string;
  issuerTenant?: string | object;
  recipientTenant?: string | object;
};

function attrs(profile: Attrs['profile']): Attrs {
  const base = {profile, issuer: idp, audience: sole(as), subject: 'required',
    typ: exact('grant+jwt'), algorithms: ['RS256'], time, jti: 'not_required', deny: 'none', timeout: 5000};
  if (profile === client) return {...base, issuer: clientId, subject: exact(clientId),
    clientId, issuance: selfIssued, typ: exact('client-authentication+jwt')};
  if (profile === grant) return {...base, audienceKind: 'as_issuer', issuance: 'trusted_issuer'};
  if (profile === jag) return {...base, typ: exact(jagType), time: {...time, iat: 'required', maxAge: 30},
    jti: 'required', clientId, issuerTenant: 'absent', recipientTenant: 'absent'};
  return base;
}

function claims(p: Attrs): Record<string, unknown> {
  const base = {iss: p.issuer, aud: p.audience.value, exp: 140,
    sub: typeof p.subject === 'string' ? 'resource-owner' : p.subject.value};
  return p.profile === jag ? {...base, client_id: clientId, iat: 90, jti: 'assertion'} : base;
}

async function setup(t: Cleanup) {
  const vectors = JSON.parse(readFileSync(publicVectors, 'utf8'));
  const handle = value(await Custody.local({jws: 'RS256'}, vectors['A.2'].key));
  t.after(() => handle.release());
  return handle;
}

const pin = {algorithm: 'RS256', purpose: 'unassigned', kid: 'absent'};
const signAttrs = (p: Attrs, handle: KeyHandle) => ({...p, signer: {...pin, handle}});
const verifyAttrs = async (p: Attrs, handle: KeyHandle) =>
  ({...p, keySource: {mode: 'single', ...pin, key: value(await handle.publicKey())}});
const verifier = async (p: Attrs, handle: KeyHandle) => value(JWT.policy(await verifyAttrs(p, handle)));
const signer = (p: Attrs, handle: KeyHandle) => value(JWT.signingPolicy(signAttrs(p, handle)));

async function invalid(p: Attrs, handle: KeyHandle) {
  refused(JWT.policy(await verifyAttrs(p, handle)), 'jose/input.invalid_policy');
  refused(JWT.signingPolicy(signAttrs(p, handle)), 'jose/input.invalid_policy');
}

async function wire(handle: KeyHandle, p: Attrs, body = claims(p)) {
  const header = [['alg', 'RS256']];
  if (p.typ !== 'absent') header.push(['typ', p.typ.value]);
  return value(await JWS.sign(header, new TextEncoder().encode(JSON.stringify(body)), handle));
}

for (const profile of [client, grant, jag] as const) {
  test(profile + ' signs with RS256, preserves singleton audiences, and requires scalar issuance', async t => {
    const handle = await setup(t), p = attrs(profile), body = claims(p);
    const verify = await verifier(p, handle), sign = signer(p, handle);
    const accepted = value(await JWT.verify(value(await JWT.sign(body, sign)), verify));
    assert.equal(accepted.profile, profile === jag ? revision : profile);
    assert.equal(accepted.algorithm, 'RS256');
    assert.deepEqual({...accepted.claims}, body);
    const singleton = [body.aud], two = [body.aud, 'https://other.example'];
    assert.deepEqual(value(await JWT.verify(await wire(handle, p, {...body, aud: singleton}), verify)).claims.aud,
      singleton);
    refused(await JWT.verify(await wire(handle, p, {...body, aud: two}), verify), 'jose/input.audience_mismatch');
    for (const aud of [[], singleton, two, [null]]) {
      refused(await JWT.sign({...body, aud}, sign), 'jose/input.audience_mismatch');
    }
  });

  const required = ['iss', 'sub', 'aud', 'exp', ...(profile === jag ? ['client_id', 'iat', 'jti'] : [])];
  for (const claim of required) {
    test(profile + ' requires ' + claim + ' on sign and verify', async t => {
      const handle = await setup(t), p = attrs(profile), body = claims(p);
      delete body[claim];
      const rule = claim === 'exp' ? 'core/freshness.missing_expires' : 'jose/input.missing_claim';
      refused(await JWT.verify(await wire(handle, p, body), await verifier(p, handle)), rule);
      refused(await JWT.sign(body, signer(p, handle)), rule);
    });
  }
}

test('client assertions bind issuer and subject to the registered client', async t => {
  const handle = await setup(t), p = attrs(client), body = claims(p), verify = await verifier(p, handle);
  value(await JWT.verify(await wire(handle, p, body), verify));
  refused(await JWT.verify(await wire(handle, p, {...body, sub: 'wrong'}), verify), 'jose/input.subject_mismatch');
  refused(await JWT.verify(await wire(handle, p, {...body, iss: 'wrong'}), verify), 'jose/input.issuer_mismatch');
  for (const profile of [client, grant] as const) {
    const self = {...attrs(profile), issuance: selfIssued, issuer: clientId, subject: exact(clientId)};
    value(await JWT.verify(await wire(handle, self), await verifier(self, handle)));
    await invalid({...self, issuer: 'another-client', subject: exact('third-client')}, handle);
  }
  const thirdParty = {...p, issuer: idp, issuance: 'trusted_issuer'};
  value(await JWT.verify(await wire(handle, thirdParty), await verifier(thirdParty, handle)));
});

test('endpoint audiences are only accepted as the exact enrolled grant endpoint', async t => {
  const handle = await setup(t);
  for (const profile of [client, grant] as const) {
    const p = attrs(profile);
    refused(await JWT.verify(await wire(handle, p, {...claims(p), aud: endpoint}), await verifier(p, handle)),
      'jose/input.audience_mismatch');
  }
  const p = {...attrs(grant), audienceKind: 'token_endpoint', audience: sole(endpoint)};
  const verify = await verifier(p, handle), body = claims(p);
  value(await JWT.verify(value(await JWT.sign(body, signer(p, handle))), verify));
  for (const aud of [as, as + '/token']) {
    refused(await JWT.verify(await wire(handle, p, {...body, aud}), verify), 'jose/input.audience_mismatch');
  }
});

test('issuer URLs refuse queries, fragments and HTTP at enrollment', async t => {
  const handle = await setup(t);
  for (const bad of [as + '?q', as + '#frag', 'http://as.example']) {
    for (const profile of [client, grant, jag] as const) await invalid({...attrs(profile), audience: sole(bad)}, handle);
    await invalid({...attrs(jag), issuer: bad}, handle);
  }
});

test('protected types separate roles, reject ID-JAG aliases and require exact presence', async t => {
  const handle = await setup(t), a = attrs(client), b = attrs(grant);
  const untyped: Attrs = {...a, typ: 'absent'};
  for (const [from, to] of [[a, b], [b, a], [a, untyped], [untyped, a]] as const) {
    refused(await JWT.verify(await wire(handle, from), await verifier(to, handle)), 'jose/input.protected_mismatch');
  }
  for (const typ of [jagType, jagType.toUpperCase(), 'application/' + jagType, 'Application/' + jagType.toUpperCase()]) {
    const compact = await wire(handle, {...attrs(jag), typ: exact(typ)});
    for (const profile of ['jwt', client, grant] as const) {
      const p = attrs(profile);
      refused(await JWT.verify(compact, await verifier(p, handle)), 'jose/input.protected_mismatch');
      await invalid({...p, typ: exact(typ)}, handle);
    }
  }
});

test('different role keys separate grants from client assertions with identical claims and types', async t => {
  const a = await setup(t), b = await generated(t, {jws: 'RS256'}, {bits: 2048});
  for (const typ of ['absent', exact('shared+jwt')] as const) {
    const clientPolicy = {...attrs(client), typ};
    const grantPolicy = {...attrs(grant), typ, issuer: clientId};
    const body = claims(clientPolicy);
    const av = await verifier(clientPolicy, a), bv = await verifier(grantPolicy, b);
    const one = await wire(a, clientPolicy, body), two = await wire(b, grantPolicy, body);
    value(await JWT.verify(one, av));
    value(await JWT.verify(two, bv));
    refused(await JWT.verify(one, bv), 'jose/crypto.invalid_signature');
    refused(await JWT.verify(two, av), 'jose/crypto.invalid_signature');
  }
});

test('ID-JAG requires asymmetric keys, max age, iat and jti at construction', async t => {
  const handle = await setup(t), p = attrs(jag);
  await invalid({...p, time: {...p.time, maxAge: 'not_required'}}, handle);
  await invalid({...p, time: {...p.time, iat: 'optional'}}, handle);
  await invalid({...p, jti: 'not_required'}, handle);
  await invalid({...p, typ: 'absent'}, handle);
  const key = await generated(t, {jws: 'HS256'});
  const common = {...pin, algorithm: 'HS256'};
  const signing = {...common, handle: key}, keySource = {mode: 'single', ...common, key};
  const generic = {...attrs('jwt'), algorithms: ['HS256']}, symmetric = {...p, algorithms: ['HS256']};
  value(JWT.policy({...generic, keySource}));
  value(JWT.signingPolicy({...generic, signer: signing}));
  refused(JWT.policy({...symmetric, keySource}), 'jose/input.invalid_policy');
  refused(JWT.signingPolicy({...symmetric, signer: signing}), 'jose/input.invalid_policy');
});

test('ID-JAG client, tenant and cnf refusals do not claim the token ID', async t => {
  const handle = await setup(t), p = attrs(jag), body = claims(p), sign = signer(p, handle);
  const store = value(createMemoryStore({maxEntries: 1}));
  const verify = await verifier({...p, jti: {mode: 'claim', namespace: new Uint8Array([1]), store}}, handle);
  for (const [change, rule] of [
    [{client_id: 'wrong'}, 'jose/input.client_mismatch'],
    [{cnf: null}, 'jose/input.unsupported_claim'],
    [{tenant: 'other'}, 'jose/input.tenant_mismatch'],
  ] as const) {
    refused(await JWT.verify(await wire(handle, p, {...body, ...change}), verify), rule);
    refused(await JWT.sign({...body, ...change}, sign), rule);
  }
  const compact = await wire(handle, p, body);
  const first = value(await JWT.verify(compact, verify));
  assert.equal(first.profile, revision);
  assert.equal(first.replay, 'claimed');
  refused(await JWT.verify(compact, verify), 'core/replay.replayed');
  const noStore = await verifier(p, handle);
  assert.equal(value(await JWT.verify(compact, noStore)).replay, 'not_required');
  assert.equal(value(await JWT.verify(compact, noStore)).replay, 'not_required');
});

const absentCases = ['tenant_mismatch', 'tenant_mismatch', 'ok', 'tenant_mismatch'];
const exactCases = ['ok', 'tenant_mismatch', 'missing_claim', 'invalid_claims'];
const tenantCases = [
  ['issuerTenant', 'tenant', 'absent', absentCases],
  ['issuerTenant', 'tenant', exact(tenant), exactCases],
  ['recipientTenant', 'aud_tenant', 'absent', absentCases],
  ['recipientTenant', 'aud_tenant', exact(tenant), exactCases],
  ['recipientTenant', 'aud_tenant', {mode: 'optional_match', value: tenant},
    ['ok', 'tenant_mismatch', 'ok', 'invalid_claims']],
] as const;
for (const [option, claim, mode, reasons] of tenantCases) {
  test('ID-JAG ' + option + ' ' + (typeof mode === 'string' ? mode : mode.mode), async t => {
    const handle = await setup(t), p = {...attrs(jag), [option]: mode};
    const verify = await verifier(p, handle), sign = signer(p, handle);
    for (const [index, claimValue] of [tenant, 'other', undefined, null].entries()) {
      const body = claimValue === undefined ? claims(p) : {...claims(p), [claim]: claimValue};
      const checked = await JWT.verify(await wire(handle, p, body), verify);
      const issued = await JWT.sign(body, sign);
      if (reasons[index] === 'ok') {
        assert.deepEqual({...value(checked).claims}, body);
        value(issued);
      } else {
        refused(checked, 'jose/input.' + reasons[index]);
        refused(issued, 'jose/input.' + reasons[index]);
      }
    }
  });
}
