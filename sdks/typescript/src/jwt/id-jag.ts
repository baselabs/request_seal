import {snapshotData} from '../brand.ts';
import {need} from '../jose/header.ts';
import {text} from './claims.ts';

export const ID_JAG_TYPE = 'oauth-id-jag+jwt';
export const ID_JAG_REVISION = 'draft-ietf-oauth-identity-assertion-authz-grant-06';

type Tenant = 'absent' | Readonly<{mode: 'exact' | 'optional_match'; value: string}>;
export type IdJagBindings = Readonly<{clientId: string; issuerTenant: Tenant; recipientTenant: Tenant}>;

function tenant(input: unknown, optional: boolean): Tenant {
  if (input === 'absent') return input;
  const fields = snapshotData(input, ['mode', 'value']);
  need(fields.ok, 'invalid_policy');
  const {mode, value} = fields.value;
  need((mode === 'exact' || (optional && mode === 'optional_match')) && text(value, 256), 'invalid_policy');
  return Object.freeze({mode, value});
}

/** Snapshot the client and tenant enrollment for the pinned draft. */
export function idJagBindings(clientId: unknown, issuerTenant: unknown, recipientTenant: unknown): IdJagBindings {
  need(text(clientId, 1024), 'invalid_policy');
  return Object.freeze({clientId, issuerTenant: tenant(issuerTenant, false), recipientTenant: tenant(recipientTenant, true)});
}
