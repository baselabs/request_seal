/** The required `protected` of a JWS policy. Its tokens carry `alg` and only the members named here. */
export function jwsMembers(...permitted: string[]) {
  return {protected: {expected: {}, permitted, embedded_key: 'refuse'}};
}
/** The required budgets and `protected` of a JWE policy whose `timeout` is over four seconds. */
export function jweMembers(...permitted: string[]) {
  return {resolve_timeout: 2000, unwrap_timeout: 2000, protected: {expected: {}, permitted}};
}
