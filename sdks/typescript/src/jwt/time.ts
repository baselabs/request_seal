import {snapshotData} from '../brand.ts';
import {coreError, joseError} from '../errors/types.ts';
import {readClock, type ClockReading} from '../freshness.ts';
import {need} from '../jose/header.ts';
import type {JoseObject} from '../jose/object.ts';
import {err, ok, type Result} from '../result.ts';

const MAX_SECOND = 253_402_300_799;
const MAX_WINDOW = 2_592_000;
const FIELDS = ['clock', 'maxClockWidth', 'skew', 'exp', 'nbf', 'iat', 'maxAge', 'maxFutureExp'] as const;
type Presence = 'required' | 'optional';

/** Trusted clock and whole-second bounds for JWT claim admission. */
export type JwtTimePolicy = Readonly<{
  /** Read the trusted clock: an exact Unix second, or the bounds that contain the true time. */
  clock: () => ClockReading;
  maxClockWidth: number;
  skew: number;
  exp: 'required' | 'optional';
  nbf: 'required' | 'optional';
  iat: 'required' | 'optional';
  maxAge: number | 'not_required';
  maxFutureExp: number;
}>;

type Window = Readonly<{exp: number | null; nbf: number | null; iat: number | null}>;

function whole(input: unknown, minimum: number, maximum: number): input is number {
  return typeof input === 'number' && Number.isInteger(input) && input >= minimum && input <= maximum;
}

function presence(input: unknown): input is Presence {
  return input === 'required' || input === 'optional';
}

/** Validate the closed whole-second clock policy. */
export function timePolicy(input: unknown): JwtTimePolicy {
  const r = snapshotData(input, FIELDS);
  need(r.ok, 'invalid_policy');
  const {clock, maxClockWidth, skew, exp, nbf, iat, maxAge, maxFutureExp} = r.value;
  need(
    typeof clock === 'function' && whole(maxClockWidth, 0, 300) && whole(skew, 0, 300) &&
      presence(exp) && presence(nbf) && presence(iat) && whole(maxFutureExp, 1, MAX_WINDOW) &&
      (maxAge === 'not_required' || (whole(maxAge, 1, MAX_WINDOW) && iat === 'required')) &&
      (exp === 'required' || maxAge !== 'not_required'),
    'invalid_policy',
  );
  return Object.freeze({clock: clock as JwtTimePolicy['clock'], maxClockWidth, skew, exp, nbf, iat, maxAge, maxFutureExp});
}

function date(claims: JoseObject, name: 'exp' | 'nbf' | 'iat', mode: Presence): number | null {
  if (!Object.hasOwn(claims, name)) {
    need(mode === 'optional' || name === 'exp', 'missing_claim');
    return null;
  }
  const value = claims[name];
  need(whole(value, 0, MAX_SECOND), 'invalid_claims');
  return value;
}

/** Read the temporal claims and enforce their consistency. */
export function window(claims: JoseObject, time: JwtTimePolicy): Window {
  const exp = date(claims, 'exp', time.exp), nbf = date(claims, 'nbf', time.nbf), iat = date(claims, 'iat', time.iat);
  need(exp === null || ((iat === null || iat < exp) && (nbf === null || nbf < exp)), 'invalid_claims');
  return {exp, nbf, iat};
}

/** Read one clock interval under the JWT policy's width bound. */
export function read(time: JwtTimePolicy): Result<readonly [number, number]> {
  const clock = readClock(time.clock);
  if (!clock.ok) return clock;
  const [lower, upper] = clock.value;
  return upper - lower <= time.maxClockWidth ? clock : err(coreError('invalid_clock', 'freshness'));
}

/** Evaluate the temporal claims against one trusted clock sample. */
export function checkInterval({exp, nbf, iat}: Window, time: JwtTimePolicy): Result<readonly [number, number]> {
  const clock = read(time);
  if (!clock.ok) return clock;
  const [lower, upper] = clock.value, {skew, maxAge, maxFutureExp} = time;
  if (exp === null && time.exp === 'required') return err(coreError('missing_expires', 'freshness'));
  if (exp !== null && upper >= exp + skew) return err(coreError('expired', 'freshness'));
  if (exp !== null && exp > lower + maxFutureExp) return err(joseError('expiration_too_far', 'input'));
  if (nbf !== null && lower + skew < nbf) return err(joseError('not_yet_valid', 'input'));
  if (iat !== null && iat > upper + skew) return err(joseError('issued_in_future', 'input'));
  if (maxAge !== 'not_required' && iat !== null && upper > iat + maxAge + skew) return err(coreError('too_old', 'freshness'));
  return clock;
}

/** Read the upper endpoint of a successful temporal check. */
export function check(window: Window, time: JwtTimePolicy): Result<number> {
  const checked = checkInterval(window, time);
  return checked.ok ? ok(checked.value[1]) : checked;
}
