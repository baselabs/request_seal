import type { Verification } from "../verification.ts";

/** A trusted identity attributed by one of the three Bounded Authority verifiers. */
export type BoundedAuthorityPrincipal = Readonly<{
  kind: readonly ["baselabs", "service_principal" | "authority_principal" | "authority_response_principal"];
  value: string;
}>;

const builtIn = new WeakSet<object>();
const atomKinds = new WeakSet<object>();

export function markAtomKind(profile: Verification["profile"]): void {
  atomKinds.add(profile);
}

export function markBoundedAuthority(value: Verification): Verification {
  builtIn.add(value);
  atomKinds.add(value.profile);
  return value;
}

/** Internal authority to distinguish built-in verifications from extension stamps. */
export function isBoundedAuthorityVerification(value: Verification): boolean {
  return builtIn.has(value);
}

export function hasAtomKind(profile: Verification["profile"]): boolean {
  return atomKinds.has(profile);
}
