import {denoInspection, snapshotOptions} from '../brand.ts';
import {isContext, run, withDeadline, type Context} from '../context.ts';
import {resolveCustodyAlgorithm, selection} from '../crypto/algorithm.ts';
import {isAgreementCurve} from '../crypto/curve.ts';
import {derivable} from '../crypto/derivation.ts';
import {binaryByteLength, boundedBinary} from '../crypto/primitive.ts';
import {custodyError, type RequestSealError} from '../errors/types.ts';
import {
  answer, derivedHandle, deriveHeld, dropCandidate, isKeyHandle, type DerivedCandidate, type DeriveRequest, type KeyHandle,
} from '../key_handle.ts';
import {err, ok, type Result} from '../result.ts';
import {defaultCapabilities, selectedCapabilities} from './local.ts';
const DOMAIN_MAX_BYTES = 255, CLEANUP_MS = 1000;
const cleanups = new WeakSet<object>();
const token = Object.freeze({});
/** The duty to release a derived key whose commit has no known result. It is not a key handle. */
export type DerivationCleanup = Readonly<{
  /**
   * Ask the custodian to release the key. It answers `ok(true)` only for a confirmed release, and you can
   * call it until it does. After that it stays `ok(true)` and does not call the custodian. Without a context
   * it has 5,000 ms.
   */
  release: (context?: Context) => Promise<Result<true>>;
}>;
/** The handle of a derived key, or an error. `cleanup` is there when a committed key can remain in custody. */
export type DerivationResult =
  | Readonly<{ok: true; value: KeyHandle}>
  | Readonly<{ok: false; error: RequestSealError; cleanup?: DerivationCleanup}>;
/** Check the private brand of a derivation cleanup. */
export function isDerivationCleanup(value: unknown): value is DerivationCleanup {
  return typeof value === 'object' && value !== null && cleanups.has(value);
}
class Cleanup implements DerivationCleanup {
  /** The custodian's own release. A confirmation clears it, also one that arrives after its deadline. */
  #release: (() => Promise<unknown>) | undefined;
  constructor(t: object, release: () => Promise<unknown>) {
    if (t !== token) throw new TypeError('Invalid cleanup construction');
    this.#release = release;
    cleanups.add(this);
    Object.freeze(this);
  }
  async release(context?: Context): Promise<Result<true>> {
    const c = context === undefined ? withDeadline() : isContext(context) ? ok(context) : err<Context>(custodyError('invalid_options'));
    if (!c.ok) return c;
    const release = this.#release;
    if (!release) return ok(true);
    const result = await run<true>(c.value, async () => {
      const given = answer(await release());
      if (!given.ok) return given;
      if (given.value !== true) return err(custodyError('custodian_failure'));
      this.#release = undefined;
      return ok(true);
    });
    return this.#release ? result : ok(true);
  }
  toJSON(): Readonly<{kind: string}> {
    return Object.freeze({kind: 'DerivationCleanup'});
  }
  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }
  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(Cleanup.prototype);
Object.freeze(Cleanup);
/** Put a checked candidate into use, or make sure that it does not remain. */
async function commit(candidate: DerivedCandidate, handle: KeyHandle, context: Context): Promise<DerivationResult> {
  const release = (): Promise<unknown> => candidate.custodian.release();
  const facts = {sent: false, refused: false};
  const result = await run<true>(context, async c => {
    facts.sent = true;
    const given: unknown = await candidate.commit(c);
    const stated = given && typeof given === 'object' ? given as Readonly<Record<'ok' | 'value', unknown>> : undefined;
    facts.refused = stated?.ok === false;
    const read = answer(given);
    if (!read.ok) return read;
    return read.value === true ? ok(true) : err(custodyError('custodian_failure'));
  });
  if (result.ok) return ok(handle);
  if (!facts.sent) void dropCandidate(candidate);
  if (!facts.sent || facts.refused) return result;
  // The custodian may have committed without an answer that arrived. Only a confirmed release settles it.
  const cleanup = new Cleanup(token, release), fresh = withDeadline({timeoutMs: CLEANUP_MS});
  const released = fresh.ok ? await cleanup.release(fresh.value) : fresh;
  return released.ok ? result : Object.freeze({ok: false, error: result.error, cleanup});
}
/** Derive a key from a root key inside custody. The facade documents the options and the three results. */
export async function derive(
  parent: unknown, algorithm: unknown, domain: unknown, options: unknown = {},
): Promise<DerivationResult> {
  const opts = snapshotOptions(options, ['timeoutMs', 'curve', 'capabilities']);
  if (!opts.ok) return err(custodyError('invalid_options'));
  const attrs = opts.value, resolved = resolveCustodyAlgorithm(algorithm);
  const context = withDeadline(Object.hasOwn(attrs, 'timeoutMs') ? {timeoutMs: attrs.timeoutMs} : {});
  const agrees = resolved.ok && resolved.value.family === 'ecdh', curve = isAgreementCurve(attrs.curve) ? attrs.curve : null;
  if (!context.ok || agrees !== Object.hasOwn(attrs, 'curve') || agrees && !curve) return err(custodyError('invalid_options'));
  if (!resolved.ok || !derivable(resolved.value)) return err(custodyError('unsupported_algorithm'));
  const spec = resolved.value, defaults = defaultCapabilities(spec);
  const capabilities = Object.hasOwn(attrs, 'capabilities') ? selectedCapabilities(attrs.capabilities, defaults) : defaults;
  if (!capabilities) return err(custodyError('invalid_options'));
  if (!boundedBinary(domain, DOMAIN_MAX_BYTES) || binaryByteLength(domain) === 0) return err(custodyError('invalid_data'));
  const request: DeriveRequest = Object.freeze({
    algorithm: selection(spec), curve, domain: new Uint8Array(domain), capabilities: Object.freeze([...capabilities]),
  });
  if (!isKeyHandle(parent)) return err(custodyError('invalid_handle'));
  const candidate = await deriveHeld(parent, request, context.value);
  if (!candidate.ok) return candidate;
  const handle = derivedHandle(candidate.value, request);
  if (handle.ok) return commit(candidate.value, handle.value, context.value);
  void dropCandidate(candidate.value);
  return err(custodyError('custodian_failure'));
}
