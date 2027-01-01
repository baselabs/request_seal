# Extension profiles

`Profile` shares HTTP signature parsing, coverage, freshness, cryptography, content,
and replay with independently maintained extension packages. The profile extension
interface is stable within a major under the [compatibility contract](compatibility.md);
before 1.0, that promise holds within each 0.x minor line. Extensions enforce
their source-specific predicates and select their profile name as a constant
in their code.

The program below plays both sides: it signs a request, then verifies it the way an
extension package would, with its own constant stamp.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, Profile, PublicKey, ok, sign, type ProfileStamp, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const components = '("@method" "@authority" "@path")';
const policy = must(Policy.create({
  algorithms: ["ed25519"], components, keyResolver: () => ok({ algorithm: "ed25519", key: trusted }),
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: "not_required", replay: "not_required",
}));
const label = "reading";
const message = must(await sign(must(await Message.request("GET", "https://sensors.example/readings/7", [], "")),
  { label, components, algorithm: "ed25519", expiresIn: 60 }, signer));

// The extension selects its profile name as a constant in its own code.
const stamp: ProfileStamp<"revision"> = Object.freeze({ name: Object.freeze(["example_pkg", "example"] as const), revision: "1" });
const [entries, signatures] = must(Profile.dictionaries(message, 16));
const input = new Map(entries).get(label);
assert.ok(input && Profile.validSignatureInput(input));
// Check coverage and freshness before any discovery or key resolution.
must(await Profile.preflight(input, components, "reject", policy.freshness));
const verified = must(await Profile.verifyLabel(message, policy, label, input, signatures[label], stamp));
assert.equal(JSON.stringify(verified.profile), JSON.stringify({ name: ["example_pkg", "example"], revision: "1" }));
assert.equal(verified.authorization, "not_evaluated"); // The stamp records selection; you still authorize.

// Reserved package names are refused.
const reserved = await Profile.verifyLabel(message, policy, label, input, signatures[label], { name: ["request_seal", "example"] });
assert.ok(!reserved.ok && reserved.error.kind === "core" && reserved.error.reason === "invalid_profile");
```

`Profile.validSignatureInput(input)` returns a boolean for the semantic rules of a
parsed Signature-Input inner list. Malformed values return false. It does not parse
wire text, establish key trust, or validate the entire Structured Fields grammar.
Empty coverage is allowed; policy chooses the required components.

`Profile.dictionaries(message, max)` returns a Result containing ordered
`[label, input]` pairs and a frozen null-prototype signature lookup. It checks paired
labels and preserves encounter order. A non-Message or a max outside the integer
range 1 to 1,024 returns `invalid_policy` at `input`. `Profile.preflight(input, components, extra,
freshness)` asynchronously checks coverage and freshness before discovery or key
resolution. Components use the signature-input inner-list form; extra is `"allow"`
or `"reject"`; freshness is `"not_evaluated"` or the four explicit clock, maxAge,
skew, and requireExpires choices used by Policy. Unknown freshness keys reject.
Components parse limits return `limit` at `input`; other components parse failures
return `invalid_signature_input` at `fields`.

`Profile.verifyLabel(message, policy, label, input, signature, stamp, options?)` reparses under
`policy.maxSignatures`, requires the supplied nodes to structurally equal that label's
parsed entries, then uses the shared authentication pipeline. Component and parameter
order, bare value types, and decoded signature bytes matter; parser object identity
does not. A selected decimal with parser provenance compares the source coefficient
and fractional scale against the authoritative parsed decimal's source fields.
Without provenance, including after `structuredClone`, it compares its own
`{scaled, scale}` against the authoritative node's own `{scaled, scale}`.
Both fields must match; decimals from separate parses retain source-scale
distinctions, so `1.0` and `1.00` differ. Its only option is `capture`, which keeps the evidence for a
[verification record](verification-records.md). Required content checks use retained message body bytes. Generic `verify` retains its explicit content options.

A stamp is a plain object with at most eight own string keys including name. Name is
exactly `[package, kind]`, both strings. Bare string names reject. Packages
`request_seal`, `request-seal`, `rfc9421`, `web_bot_auth`, and `web-bot-auth` are
reserved; those strings can be kinds under an independent package. Metadata accepts
booleans, null, safe integers from -999,999,999,999,999 through 999,999,999,999,999,
and strings through 256 UTF-8 bytes. JavaScript strings cannot distinguish atoms from
binaries; all metadata strings use that byte limit. Name parts and metadata keys
have at most 255 Unicode code points, matching the reference's atom keys and
names and the [BEAM atom limit](https://www.erlang.org/doc/system/system_limits.html).
Every stamp string must contain Unicode scalar values; lone surrogates reject.
Class instances, symbol keys,
compound values, and additional tuple keys reject. Own values and tuple elements are
read once into owned null-prototype snapshots. `name` is inserted first and the
remaining keys in UTF-16 code-unit order, so equal stamps share one key order; as for every JavaScript object,
array-index keys are listed first in ascending order. Metadata
negative zero normalizes to zero. Returned stamp objects and tuples are frozen.

`ProfileStamp<MetadataKey>` types the two-string name tuple and named metadata
keys with `ProfileMetadataValue` (`string | boolean | null | number`). For example,
use `ProfileStamp<"revision" | "enabled">` for those two metadata keys. The default
type describes name alone. TypeScript cannot express the integer range, byte and
code-point bounds, or reserved package names in an arbitrary string; runtime
validation remains authoritative. `verifyLabel` accepts typed stamps and unknown
input through overloads; both execute the same validation.

Rejection precedence is stamp, policy, label, message, signature shape, paired
fields, unknown label, selected input, selected signature, and input semantics.
A malformed stamp returns `invalid_profile` at `input`; a malformed signature returns
`invalid_signature_field` and a malformed selected input `invalid_signature_input`, both
at `fields`. Failures return bounded Results without caller bytes or callback
diagnostics; unexpected boundary faults become `invalid_policy` at `input`.

Successful verification carries the stamp in `Verification.profile` and in replay
commitment `facts.profile`. Commitments must bind the whole stamp to distinguish
security scopes. Library replay keys use the name and the `revision`, and the framed form adds
`kind`; see [extension profiles shared with Elixir](replay.md#extension-profiles-shared-with-elixir). Default JSON and inspection include public profile metadata along
with label, replay, and authorization; signature parameters require explicit access.
`serializeVerification` uses `{name: [package, kind], ...metadata}` for extension
facts as UTF-8 canonical JSON, preserves metadata spelling and integers, and encodes
boolean/null metadata as `"true"`, `"false"`, and `""`, matching the reference
atom-to-string conversion (`to_string(nil)` is the empty string).
Core profile facts retain their existing string names and revision fields.

A stamp records selection; it does not establish that extension predicates ran.
Consumers allowlist trusted profiles and their verification code. Generic verification
refuses profile and principal options. Cryptographic validity grants no authorization;
these results retain principal `"unattributed"` and authorization `"not_evaluated"`.

## Bounded Authority

These built-in profiles use Ed25519 with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)
signatures and a single canonical [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html)
SHA-256 digest. They share the wire contract with the [Elixir profiles](https://hexdocs.pm/request_seal/bounded-authority-profiles.html).
See the [management request](../guides/service-profile.md) and [decision exchange](../guides/bounded-authority.md) guides.

| Profile | API | Label and tag | Shape |
| --- | --- | --- | --- |
| Management request | `signServiceRequest`, `verifyServiceRequest`, `ServicePolicy.create` | `ba-management` | Empty GET or POST with an idempotency key. Signs method, target URI, digest, and the mutation key when present. |
| Decision request | `signAuthorityRequest`, `verifyAuthorityRequest`, `AuthorityPolicy.create` | `ba-authority` | Empty GET, or POST or PATCH with a content type and idempotency key. Signs version and installation. A mutation may sign a grant and proof pair. |
| Decision response | `signAuthorityResponse`, `verifyAuthorityResponse`, `AuthorityResponsePolicy.create` | `ba-authority-response` | Nonempty response with a content type, version, request ID, and provenance. Optional location and retry delay are also signed when present. Binds the request method, target URI, digest, and Authority signature. |

Both request policies take `origin`, `keyResolver`, `freshness: {clock, skew}`,
`replay`, and `testKeys: "allow" | "reject"`. `requireIssuedFor` and `deny` are
optional. A response policy takes only `keyResolver`, `freshness`, and `testKeys`.
Policy values are frozen and have private brands, checked by `isServicePolicy`,
`isAuthorityPolicy`, or `isAuthorityResponsePolicy`.

The key resolver receives `({keyid}, context)` and returns `ok({key, principal})`
or `ok(null)`. A principal is 1 to 256 UTF-8 bytes. A resolver may return an
`issuedFor` or a `credentialId`. Verification requires the expected purpose,
checks the deny set, and applies the published test-key policy before verifying
the signature. Availability failures and unknown keys have separate [errors](errors.md).

Signers take `(message, spec, signer, options?)` with optional `clock`,
`lifetime` (1 to 300 seconds, default 60), and `context`. The two request
signers also accept `nonce`. Verification takes `(message, policy, {context}?)`.
A freshness clock can report a second or an inclusive interval. Verification
judges the upper bound before resolving a key.

For a management request, supply `origin`, `keyid`, and `idempotencyKey`.
For a decision request, also supply `version`, `installation`, and
`grant` as `{grant, proof}` or null. For a decision response, supply `keyid`,
`version`, `requestId`, `provenance`, `location`, and `retryAfter`. Provenance
contains `operation`, `tenant`, `consumerIdentity`, `consumerCredential`,
`build`, and `contract`. Use null for absent idempotency keys, grant pairs,
locations, and retry delays. Each signer also accepts `issuedFor` and `deny`
in its spec.

A management signer retains an existing digest only if it agrees with the body.
The decision request and response signers require the digest field to be absent.
A response links to a signed decision request with `Message.response(..., {request})`.
A related request needs its signature and signature input in headers. A covered
field supplied in trailers alongside a suitable request is refused. A different
signed request fails response verification even if its target and body match.

Request profiles support the [shared replay key formats](replay.md#library-keys).
A verifiable response is scoped to a request and has no profile replay policy.
All three return a `Verification` with a principal of the form
`{kind: ["baselabs", role], value: principal}`, where the role is
`service_principal`, `authority_principal`, or `authority_response_principal`.
`Profile.verifyLabel` keeps `principal: "unattributed"` for extension stamps.
Node can [bind scope](adapters.md#node-signed-path-scope) from the verified
target URI of either built-in request profile.
