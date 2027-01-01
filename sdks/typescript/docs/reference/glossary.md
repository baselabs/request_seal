# Glossary

Look up the HTTP, custody, verification and replay terms used in the SDK.

| Term | Meaning | Where it is described |
| --- | --- | --- |
| Message | A lossless model of one HTTP request or response: method or status, target, header and trailer occurrences in order, body bytes, and transport facts. `sign` and `verify` work on Messages, never on framework objects. | [Wire APIs](wire.md), [signing and verifying](../guides/signing-and-verifying.md#messages-are-lossless-models) |
| Field occurrence | One header or trailer line as received, with its name case, value bytes, and position preserved. Repeated fields stay separate occurrences. | [Wire APIs](wire.md) |
| Component | A field or derived value (such as `@method` or `@authority`) that a signature covers, named by an RFC 9421 component identifier and its parameters. | [Signing and verification](sign-and-verify.md) |
| Signature base | The exact ordered bytes a signature is computed over, built from the covered components and the signature parameters. | [Wire APIs](wire.md) |
| Label | The dictionary key that pairs one `Signature-Input` entry with one `Signature` entry, such as `sig`. `verify` checks exactly the label you name. | [Signing and verifying](../guides/signing-and-verifying.md#verify) |
| Generated spec, exact-input spec | The two forms of signing specification. A generated spec names components and lets `sign` build the parameters; an exact-input spec supplies the serialized `signatureInput` and nothing is generated. | [Signing and verification](sign-and-verify.md) |
| Policy | A frozen, branded statement of what a verifier accepts: algorithms, required components, key resolver, freshness, content checking, and replay. None of the six has a default. | [Signing and verifying](../guides/signing-and-verifying.md#verify) |
| Key resolver | Your callback that maps a `keyid`, label, and tag to a key you already trust, or to `null` for an unknown key. A `keyid` selects among trusted keys; it never says where to fetch one. | [Getting started](../guides/getting-started.md#habits-that-keep-you-safe) |
| Freshness | The clock, maximum age, skew, and expiry rules a signature must meet. | [Signing and verification](sign-and-verify.md) |
| Content digest, representation digest | `Content-Digest` covers the message content as sent; `Repr-Digest` covers the selected representation. They are different values and one cannot stand in for the other. | [Signing and verifying](../guides/signing-and-verifying.md#stream-large-bodies) |
| DigestState | An incremental hash over a streamed body, passed to `verify` instead of retained body bytes. | [Signing and verifying](../guides/signing-and-verifying.md#stream-large-bodies) |
| Verification | The frozen result of a successful `verify`: the label, signature, profile, principal, freshness, content, and replay facts, with `authorization: "not_evaluated"`. | [Signing and verification](sign-and-verify.md) |
| Verification record | The public key, exact signed bytes, and signature of one accepted signature, in canonical JSON that can be checked without the message. | [Verification records](../guides/verification-records.md) |
| Authentication, authorization | Authentication is what a Verification establishes: these covered bytes were signed by a key you trust, under your policy. Authorization is your decision about what that sender may do; the library never makes it. | [Threat model](../design/threat-model.md#verification-and-result-boundaries) |
| Principal | Who a Verification attributes the signature to: `"unattributed"` for generic verification, an agent principal when a trusted Web Bot Auth source vouched for the key, a held-key principal, or the trusted identity from a Bounded Authority resolver. | [Signing and verification](sign-and-verify.md) |
| Quorum | A policy for several independent signatures on one message: slots, what to count, and one replay claim. | [Quorums](../guides/quorum.md) |
| Slot | One place in a quorum, with its own verification policy and the principal or role it stands for. | [Quorum verification](sign-and-verify.md#quorum-verification) |
| Profile | The contract a Verification was checked under: `rfc9421`, `web_bot_auth`, or an extension stamp. | [Extension profiles](profiles.md) |
| KeyHandle | A custody handle that can sign, verify, wrap, unwrap, compute MACs, or derive keys without ever returning the private or secret key. `Custody.local`, `Custody.generate`, `Custody.derive`, `createKeyHandle`, and `createSshAgent` create them. | [Key custody](../guides/key-custody.md) |
| Content key | The one-time AES key that encrypts one JWE. A custody handle wraps and unwraps it. | [JWE keys](jose.md#jwe-keys) |
| Ephemeral key | The key pair that a sender creates for one ECDH-ES message. Its public half travels as `epk`. | [JOSE encryption](jose.md#encryption) |
| Custodian | Trusted code behind a KeyHandle, such as a key service or hardware module, wrapped by `createKeyHandle`. | [Key custody](../guides/key-custody.md#hardware-vaults-and-key-services) |
| Purpose | A name, `issuedFor`, for the one use of a key. The custodian refuses a request for another purpose. | [Key custody](../guides/key-custody.md#give-a-key-one-purpose) |
| One-time approval | A decision that lets a key sign one exact request once. `Gate` and the `admission` option put it in front of a key. | [One-time approval](../guides/one-time-approval.md) |
| Signing commitment | The 32-byte digest of the covered components and values that an approval names. `Gate.commitment` computes it. | [One-time approval](../guides/one-time-approval.md#how-it-works) |
| MAC-only key | An HMAC key that computes tags over labeled, framed fields and grants nothing else. | [Key custody](../guides/key-custody.md#keys-that-only-compute-macs) |
| Root key | A secret of 32 to 64 bytes in custody that only derives other keys. | [Derive keys from one root](../guides/key-custody.md#derive-keys-from-one-root) |
| Derived key | A key that custody computes from a root key, an algorithm, and a domain. The same three give the same key everywhere. | [Derive keys from one root](../guides/key-custody.md#derive-keys-from-one-root) |
| Domain | The 1 to 255 bytes that separate one derived key from the others of its root, such as a tenant and a purpose. | [Derive keys from one root](../guides/key-custody.md#derive-keys-from-one-root) |
| PublicKey | A branded, validated public key used for verification and encryption. | [Key custody](../guides/key-custody.md) |
| Deny set | Public keys to refuse, by RFC 7638 thumbprint, when you sign, verify, encrypt, or load a key. | [Deny a leaked key](../guides/key-rotation.md#deny-a-leaked-key) |
| Context | A deadline and cancellation signal created with `withDeadline` and passed through an operation. | [Key custody](../guides/key-custody.md#deadlines-and-cancellation) |
| Result | Every fallible operation returns `{ ok: true, value }` or `{ ok: false, error }`. Errors carry a bounded `kind`, `reason`, and, for some kinds, `layer`. | [Error vocabulary](error-parity.md) |
| Replay claim | One atomic record in a replay store, keyed by your namespace and a library or caller key, that lets a signature be accepted once. | [Replay protection](../guides/replay-protection.md) |
| Commitment | Your callback that turns authenticated facts into the 1 to 256 bytes that identify "the same request" for replay. It replaces the library key. | [Caller keys](replay.md#caller-keys) |
| Replay scope | The verified signer that a library replay key belongs to: a key, a principal, or a credential. A quorum uses all its configured principals or the namespace. | [Signer scope](replay.md#signer-scope) |
| Replay store | A caller-owned port with atomic `claim` and `sweep`; `createMemoryStore` and the PostgreSQL `createStore` provide two. | [Replay](replay.md) |
| Idempotency key | The client's name for one operation, sent in `Idempotency-Key` and repeated with each retry. | [Stored responses](../guides/stored-responses.md) |
| Stored response | The first response to an operation, kept so that a retry gets the same answer. | [Stored responses](../guides/stored-responses.md) |
| Reservation, lease | The right to run one operation, and the time for which it lasts. A token lets only the current holder store the response. | [Reservations](stored-responses.md#reservations) |
| Send journal | The client's record of a request before it is sent, and of each send attempt with its outcome. | [The send journal](../guides/send-journal.md) |
| Discovery source | A described location of public keys: a key directory, a JWKS URI, or a client metadata document. | [Key discovery](../guides/key-discovery.md#sources-and-key-sets) |
| Key set | The validated keys from one discovery response, looked up by RFC 7638 thumbprint for the algorithms you allow. | [Key discovery](../guides/key-discovery.md#sources-and-key-sets) |
| Pinned key set | Caller-owned public key history with an explicit validity window for each key. | [Pinned keys](discovery.md#pinned-keys) |
| Cache-only resolution | Resolve from a fresh cached representation or return a bounded refusal before fetching. | [Resolve only from cache](../guides/key-discovery.md#resolve-only-from-cache) |
| Delivery classification | The socket or response evidence for a signed send, expressed as `answered`, `refused`, or `unknown`. | [Delivery classification](adapters.md#delivery-classification) |
| Snapshot | Response bytes you fetched yourself, turned into a key set with `Discovery.resolver.fromSnapshot`. | [Key discovery](../guides/key-discovery.md#snapshots-the-path-for-any-runtime) |
| Agent | In Web Bot Auth, an automated client that signs its requests and names its key directory in `Signature-Agent`. | [Web Bot Auth](../guides/web-bot-auth.md) |
| Capture | The Node adapter's retained copy of an incoming request's line, headers, and body, taken before any parser runs. | [Node HTTP](../guides/node-http.md#why-capture-comes-first) |
| Path scope | The tenant and captures from a verified request's signed path, after the configured lookup confirms the tenant belongs to the principal. | [Node signed-path scope](adapters.md#node-signed-path-scope) |
| Conformance corpus | The shared, checksummed set of published vectors and expected outcomes that both language implementations execute. | [Corpus format](corpus-format.md) |
| Runtime limitation | A declared, exactly scoped case where a runtime's WebCrypto or transport disagrees with the corpus, reported instead of loosening a check. | [Runtime matrix](runtime-matrix.md) |
