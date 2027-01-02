import {snapshotData} from '../brand.ts';
import {need} from '../jose/header.ts';
import {authority} from '../message/index.ts';
import {identifier} from './claims.ts';

/** Check an enrolled issuer or token endpoint without normalizing its spelling. */
export function httpsIdentifier(value: unknown, kind: 'as_issuer' | 'token_endpoint'): boolean {
  if (!identifier(value) || value.includes('#') || (kind === 'as_issuer' && value.includes('?'))) return false;
  const host = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  return authority(host);
}

/** Bind a self-issued OAuth assertion to one enrolled client. */
export function assertionIssuance(input: unknown, issuer: string, subject: unknown): void {
  if (input === 'trusted_issuer') return;
  const fields = snapshotData(input, ['mode', 'value']);
  need(fields.ok && fields.value.mode === 'self_issued' && fields.value.value === issuer &&
    subject === issuer, 'invalid_policy');
}
