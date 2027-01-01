import {denoInspection, snapshotList} from './brand.ts';
import type {Reason} from './errors/parity.ts';
import {coreError} from './errors/types.ts';
import {isPublicKey} from './public_key.ts';
import {err, ok, type Result} from './result.ts';

const MAX_ENTRIES = 65_536;
const MAX_SIGNERS = 64;
/** Why a key cannot pass a set. Each entry point reports it in its own error family and layer. */
export type Denial = Extract<Reason<'core'>, 'key_denied' | 'key_fingerprint_unknown'>;

/** Whether the value is a canonical RFC 7638 SHA-256 thumbprint: 43 characters of unpadded Base64url. */
export function thumbprintId(value: unknown): value is string {
  // 256 bits leave two unused bits in the last character, which canonical Base64url keeps zero.
  return typeof value === 'string' && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
}

// Web Bot Auth policies refuse these by default.
const PUBLISHED_TEST_KEYS: readonly string[] = Object.freeze([
  'BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo',
  'oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA',
  'ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI',
  'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U',
]);
const branded = new WeakSet<object>();
const token = Object.freeze({});
let listed!: (set: DenySet, thumbprint: string) => boolean;
/** Check the private brand of a deny set. */
export function isDenySet(value: unknown): value is DenySet {
  return typeof value === 'object' && value !== null && branded.has(value);
}
/**
 * A branded set of public keys to refuse, by RFC 7638 thumbprint.
 *
 * Pass it as `deny` when you sign, verify, encrypt, or load a key. A set, even an empty one, also
 * refuses a key whose public half is unknown. Its JSON and inspection do not show its entries.
 */
export class DenySet {
  readonly #entries: ReadonlySet<string>;
  static {
    listed = (set, thumbprint) => set.#entries.has(thumbprint);
  }
  private constructor(t: object, entries: ReadonlySet<string>) {
    if (t !== token) throw new TypeError('Invalid deny set construction');
    this.#entries = entries;
    branded.add(this);
    Object.freeze(this);
  }
  /**
   * Copy an array of 0 to 65,536 SHA-256 thumbprints, each 43 characters of canonical unpadded
   * Base64url. Anything else is `core` `input.invalid_options`. A repeated thumbprint is one key.
   */
  static create(thumbprints: unknown): Result<DenySet> {
    const entries = snapshotList(thumbprints, MAX_ENTRIES);
    return entries?.every(thumbprintId)
      ? ok(new DenySet(token, new Set(entries as readonly string[])))
      : err(coreError('invalid_options', 'input'));
  }
  /**
   * Check one public key against a set. A null set permits every key.
   *
   * @returns `ok(true)`, or a `core` error: `key.key_denied` for a listed key,
   *   `key.key_fingerprint_unknown` when `key` is not a branded PublicKey, or
   *   `input.invalid_options` when `set` is not a deny set.
   */
  static async check(set: unknown, key: unknown): Promise<Result<true>> {
    const deny = denySet(set);
    if (deny === undefined) return err(coreError('invalid_options', 'input'));
    const denial = await screened(deny, key);
    return denial ? err(coreError(denial, 'key')) : ok(true);
  }
  /** The thumbprints of the published test keys, whose private halves are public. */
  static publishedTestKeys(): readonly string[] {
    return PUBLISHED_TEST_KEYS;
  }
  /** Return an inspection view without the entries. */
  toJSON(): Readonly<{kind: 'DenySet'}> {
    return Object.freeze({kind: 'DenySet'});
  }
  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }
  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(DenySet.prototype);
Object.freeze(DenySet);

/** A caller's `deny` value: a branded set, null for no set, or undefined when it is neither. */
export function denySet(value: unknown): DenySet | null | undefined {
  return value === null || isDenySet(value) ? value : undefined;
}
/** The `deny` member of an options snapshot. An omitted one is null; undefined marks a bad one. */
export function denyOption(options: Readonly<{deny?: unknown}>): DenySet | null | undefined {
  return Object.hasOwn(options, 'deny') ? denySet(options.deny) : null;
}
/** Why the set refuses this key. Without a set no key is refused and no thumbprint is computed. */
export async function screened(set: DenySet | null, key: unknown): Promise<Denial | undefined> {
  if (set === null) return undefined;
  if (!isPublicKey(key)) return 'key_fingerprint_unknown';
  const thumbprint = await key.thumbprint();
  if (!thumbprint.ok) return 'key_fingerprint_unknown';
  return listed(set, thumbprint.value) ? 'key_denied' : undefined;
}
/** Whether a directory proof names 1 to 64 usable signers. */
export function usableSigners(signers: readonly string[]): boolean {
  return signers.length >= 1 && signers.length <= MAX_SIGNERS && signers.every(thumbprintId);
}
/** Why the set refuses a key that this directory proof introduced. */
export function screenedSigners(set: DenySet | null, signers: readonly string[]): Denial | undefined {
  if (set === null) return undefined;
  if (!usableSigners(signers)) return 'key_fingerprint_unknown';
  return signers.some(signer => listed(set, signer)) ? 'key_denied' : undefined;
}
