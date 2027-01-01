import {snapshotData} from '../brand.ts';
import {coreError} from '../errors/types.ts';
import {Message, isMessage, type Message as HttpMessage} from '../message/index.ts';
import {fieldSchemas} from '../policy.ts';
import {err, type Result} from '../result.ts';
import {components} from '../signature-base/index.ts';
import {dictionaries, parameters} from '../signature-fields.ts';
import type {InnerList, Schema} from '../structured-fields/index.ts';
import {isVerification} from '../verification.ts';
import {schemas as webBotAuthSchemas} from '../web-bot-auth/support.ts';
import {boundedReplayBytes} from './claim.ts';
import {operationLines, parseOperation, parseScope, replayKey, type KeyScope, type OperationLines} from './commitment.ts';

const MAX_LABELS = 64;
const invalid = () => err(coreError('invalid_options', 'input'));

/** Derive the named components of one signature, or null when one is absent or underivable. */
export function signedLines(message: HttpMessage, input: InnerList, ids: readonly string[], schemas: Readonly<Record<string, Schema>>): OperationLines | null {
  const parts = components(message, input, {fieldSchemas: schemas});
  return parts.ok ? operationLines(ids, parts.value.components) : null;
}
/** The Signature-Input member of one label when both signature fields name the same labels. */
export function namedInput(message: HttpMessage, label: string): InnerList | undefined {
  try {
    const [inputs, signatures] = dictionaries(message, MAX_LABELS);
    return inputs.size === signatures.size && [...inputs.keys()].every(name => signatures.has(name)) ? inputs.get(label) : undefined;
  } catch {return undefined;}
}
/**
 * Build the key a library replay policy would claim, from a verified message.
 *
 * It verifies nothing and claims nothing: pass the message that produced the verification
 * and a scope you authenticated. A policy with the same scope, identifier and encoding
 * claims the same bytes, in TypeScript and in Elixir.
 *
 * @param message - The branded Message that was verified.
 * @param verification - A branded Verification, or one signature of a Web Bot Auth envelope.
 * @param scope - `{principal}`, `{credential, purpose?}`, or `"namespace"`. `"namespace"` needs
 *   the framed encoding and a namespace.
 * @param identifier - `"nonce"` or `{operation: [...]}` with 1 to 64 canonical component identifiers.
 * @param options - `{encoding?, namespace?, fieldSchemas?}`. `encoding` is `"digest"` (default) or
 *   `"framed"`. `namespace` is allowed only with `"framed"`.
 * @returns `ok(key)`; `core` `input.invalid_options` for a malformed argument; or
 *   `replay.ambiguous_replay_scope`, `replay.missing_replay_identifier`, or `replay.limit`.
 */
export async function key(message: unknown, verification: unknown, scope: unknown, identifier: unknown, options: unknown = {}): Promise<Result<Uint8Array>> {
  try {
    const o = snapshotData(options, ['encoding', 'namespace', 'fieldSchemas']);
    if (!o.ok || !isVerification(verification) || !isMessage(message)) return invalid();
    const a = o.value, encoding = Object.hasOwn(a, 'encoding') ? a.encoding : 'digest';
    const named = Object.hasOwn(a, 'namespace');
    if (encoding !== 'digest' && encoding !== 'framed') return invalid();
    if (named && (encoding !== 'framed' || !boundedReplayBytes(a.namespace))) return invalid();
    const extra = fieldSchemas(Object.hasOwn(a, 'fieldSchemas') ? a.fieldSchemas : {});
    const validated = Message.create(message);
    if (!extra.ok || !validated.ok) return invalid();
    const selected: KeyScope | null = scope === 'namespace' ? (named ? {kind: 'namespace'} : null) : parseScope(scope);
    const operation = identifier === 'nonce' ? null : parseOperation(identifier);
    if (!selected || identifier !== 'nonce' && !operation) return invalid();
    const namespace = named ? new Uint8Array(a.namespace as Uint8Array) : new Uint8Array();
    if (!operation) {
      const {nonce} = parameters({kind: 'inner_list', value: [], parameters: verification.signature.parameters});
      return await replayKey(verification.profile, selected, {nonce}, encoding, namespace);
    }
    const input = namedInput(validated.value, verification.label);
    const schemas = verification.profile.name === 'web_bot_auth' ? webBotAuthSchemas(extra.value) : extra.value;
    const lines = input ? signedLines(validated.value, input, operation, schemas) : null;
    return await replayKey(verification.profile, selected, {operation: lines}, encoding, namespace);
  } catch {return invalid();}
}
