<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Domain glossary

Use this glossary to look up the HTTP, custody, replay, and verification terms used in RequestSeal.

| Term | Meaning |
|---|---|
| Message | One HTTP request or response with raw field occurrences and its relevant transport context. |
| Component | A field or derived value selected by an RFC 9421 component identifier and parameters. |
| Signature base | The exact ordered bytes authenticated by the selected signature. |
| Signature label | The dictionary key linking one Signature-Input entry to one Signature entry. |
| Profile | An explicit standards/application contract constraining coverage, algorithms, freshness and trust. |
| Cryptographic validity | The signature matches the selected key and exact base; no authority is implied. |
| Identity attribution | Verified association between the signing key and a claimed agent/domain/issuer. |
| Authentication | Successful cryptography plus all required profile, trust, integrity, time and replay rules. |
| Authorization | The caller's decision about what the authenticated party may do. |
| Custodian | Owner of signing, secret-bearing verification, key-wrapping, key-unwrapping, or key-derivation capability; an opaque handle may invoke a remote HSM/KMS without exposing its key. |
| Key handle | An opaque, algorithm-bound reference to a key held by a custodian; private operations use the custody contract, with no raw-key closure alternative. Imports can originate in caller memory, and direct unwrap returns CEKs to its caller. |
| Generated key | Key material drawn from the CSPRNG inside a sensitive Local holder by `RequestSeal.Custody.Local.generate/2`; only a handle is returned. |
| Derivation parent | A `{:derive, "hkdf-sha256"}` handle holding 32 to 64 IKM bytes and granting only `:derive`. |
| Derivation family | A versioned HKDF label separating DHKEM, Ed25519 seed, HMAC, and AES-KW outputs independently of domain bytes. |
| Derive request | `RequestSeal.Custody.DeriveRequest`: target algorithm and curve, domain, narrowed capabilities, final owner, and a commitment token; no child key material. |
| Atomic child commit | A single holder transition before its commit deadline, with a live owner and matching token; only its acknowledgement makes derivation successful. Uncommitted children refuse use and expire. |
| Cleanup capability | Redacted `RequestSeal.Custody.Cleanup` returned when a possibly committed child's destruction is unconfirmed. It grants only idempotent `RequestSeal.Custody.cleanup/2`; `:ok` confirms destruction or absence. |
| Signing spec | The label, algorithm, covered components, lifetime, and optional parameters of a signature to create (`t:RequestSeal.signing_spec/0`). |
| Policy | The verifier's explicit acceptance choices: algorithms, required components, key resolver, freshness, body integrity, and replay (`RequestSeal.Policy`). |
| Key resolver | The policy's caller function selecting an authoritative algorithm and a public key or custody handle. An explicitly required embedded JWS key is approved with `:embedded`. Selection establishes no identity. |
| Agent trust function | The Web Bot Auth policy's `agents` function mapping a `Signature-Agent` location and type to a trusted source or key set before attribution. |
| Verification result | The facts established by a successful verification (`RequestSeal.Verification`); `authorization` is always `:not_evaluated`. |
| Principal | The verified attribution in a result. Generic results are `:unattributed`; Web Bot Auth reports an agent or a held key. |
| Held key | A public key the verifier configured directly; verification attributes only its thumbprint, never an agent URL. |
| Thumbprint | The RFC 7638 SHA-256 JWK thumbprint identifying a public key; Web Bot Auth uses it as the key ID. |
| Possession proof | A signed key-directory response; it proves possession of the listed keys, not the identity of their owner. |
| Profile stamp | The descriptive profile name in a result; consumers allowlist the profiles they trust. |
| Replay namespace | The caller's trust and tenant scope under which replay claims are unique. |
| Retention end | The first second at which a replay claim may be swept; `RequestSeal.Policy` defines how it is derived. |
| Error layer | The check that rejected a message, such as `:fields`, `:policy`, `:crypto`, `:content`, `:freshness`, or `:replay`. |
| Correlation | A random token in an error that lets logs and reports refer to one failure without recording its inputs. |
| Replay claim | An atomic claim using a caller-supplied commitment bound to a verified nonce, challenge, or transaction identifier and caller-defined security scope; expiry controls retention. |
| Handle identity | The identity of a custody handle's key (`RequestSeal.Custody.identity/1`), compared with `RequestSeal.KeyIdentity.same?/2`: public components for asymmetric keys, an opaque custodian-supplied value for symmetric keys that RequestSeal never derives. |
| Envelope | Source-selected authenticated unit: HTTP signatures and required nested signatures, or explicitly selected generic JOSE nesting. |
| Transport evidence | Caller-declared HTTP version and TLS facts (`evidence: :declared`); a declaration cannot prove a connection's security prerequisites. |
| Recipient integrity | Successful authenticated decryption under an approved recipient key; independently required origin and request association remain separate. |
| Protected map | Explicit JOSE `expected` values and `permitted` member names; JWS also chooses `embedded_key`. Public header checks precede key resolution and authentication. |
| Decryption phase budget | Explicit JWE admission/resolution (R), per-group unwrap (U), and overall content (D) deadlines; no default budget is inferred. |
| Indexed unwrap | One custody call that delivers each indexed CEK outcome directly to its owner's revocable sink, with an ordered final result list. |
| Strict object content | JWE `content: :object` authenticates before bounded JSON object decoding. Success adds `object`; decoding failure returns no plaintext. |
| Content digest | Hash of the HTTP message content; distinct from a selected representation's digest. |
| Counterpart | A specific independent implementation or deployed peer used for interoperability evidence. |
| Conformance corpus | Source-attributed positive and negative wire cases with deterministic expected results. |
| Evidence resolution | Design term with no API: obtaining definitive bytes or rules where source text or examples conflict. |
