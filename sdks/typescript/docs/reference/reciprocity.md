# Reciprocal interoperability

The isolated exchange runs the TypeScript implementation and the published
RequestSeal Hex package against each other. Each direction executes 32 rounds
for every HTTP algorithm and every shared JWS algorithm. Web Bot Auth runs all five
asymmetric HTTP algorithms and all seven asymmetric JOSE signing selectors (both
signing implementations reject HMAC) and serves real signed directories over
loopback TLS from each runtime, with explicit test CA trust. Both discovery
implementations enumerate HTTP algorithms for directory possession proofs
(`src/discovery/proof.ts` and Hex `discovery.ex`); JOSE bot rounds therefore
prove possession with an HTTP handle over the same private key. The bot request
retains its requested JOSE selector. Replay rounds independently hash
identifiers and claim one PostgreSQL table through each implementation. A
separate contention test uses 32 fresh nonces under simultaneous release. Both
implementations must block on the same PostgreSQL advisory-lock barrier before
release. It then runs 32 additional nonces with a measured TypeScript delay
after barrier release so Elixir wins. Every nonce must produce one winner and
one stored row; the loser sees `already_claimed`. Across both orderings, each
side must win at least once. The test proves one winner under simultaneous
release and that either side can win when release timing changes. It reports the
observed winner counts and measured delays without claiming fairness.

This establishes agreement between these two versions on generated inputs.
Published conformance vectors remain a separate, byte-preserved check. Tampered
signatures must reject with their exact rule IDs. Per direction, one wrong-CA round must reject with
`discovery/tls_failed`; a real signed directory republished at the other origin
must reject with `discovery/directory_signature_invalid`. Every successful Web
Bot Auth verification requires a signed directory possession proof; TLS hostname
and CA verification remain enabled.

## Install and run

Use the default Node, Elixir, and Erlang versions in the repository root's
`.tool-versions`. The projects require Elixir 1.20 and OTP 29. Hosted
qualification checks the exact patch versions before starting the peers. Install Hex and rebar3
non-interactively before starting peers:

```sh
npm ci --ignore-scripts
npm ci --prefix interop --ignore-scripts
npm ci --prefix interop/adapters --ignore-scripts
npm ci --prefix interop/reciprocal --ignore-scripts
mix local.hex --force
mix local.rebar --force
npm run setup --prefix interop/reciprocal
(cd interop/replay && mix deps.get --check-locked && mix compile --warnings-as-errors)
(cd interop/replay-v2 && mix deps.get --check-locked && mix compile --warnings-as-errors)
```

Set `REQUESTSEAL_REPLAY_PG_URL` to an existing authorized PostgreSQL database
with permission to create and drop the exchange's temporary table. No check
starts a database. Then run:

```sh
elixir --version
npm run typecheck --prefix interop/reciprocal
npm run exchange --prefix interop/reciprocal
REQUESTSEAL_REPLAY_ELIXIR=1 node --experimental-strip-types --no-warnings --test \
  test/peer-process.test.ts test/replay-reciprocal.test.ts test/replay-v2-reciprocal.test.ts test/reciprocal.test.ts \
  test/reciprocal-driver.test.ts test/reciprocal-record.test.ts
```

The full exchange requires the database URL; it never skips a surface. Each peer
readiness or response wait has a parent-owned deadline. Timeout or caller
cancellation kills its process group and rejects with the last 8 KiB of each
output stream. Captures retain at most the last 1 MiB per stream. Mix setup
failures use the same 8 KiB diagnostic tails. A separate watchdog ends the process group if the exchange runner exits or
is killed, including during startup. It also detects a dead or replaced
parent.
Closed children are never signaled again. Hex availability is checked with
closed stdin before Mix starts the driver. Elixir drivers read stdin as raw
bytes and write encoded JSON as UTF-8 bytes. Locale tests round-trip a non-ASCII
id and nonce with a UTF-8 locale, an empty locale, C.UTF-8, and LANG, LC_ALL,
and LC_CTYPE unset. Drivers retain stdin only for their JSON protocol; Mix runs
with compilation and dependency checking disabled after explicit setup. A
missing Hex archive fails with `PEER_HEX_UNAVAILABLE`, instead of prompting.

## Exchange records and replay

Both drivers read one JSON object per stdin line and write one JSON object per
stdout line. Startup is a JSON readiness record. `id` identifies the response;
`op` selects sign, verify, directory.start, directory.read, directory.publish,
selectors, or claim. `family` selects rfc9421, jws, web_bot_auth, or replay.
`algorithm` is an exact selector. In Web Bot Auth rounds, `jws:` prefixes a JOSE selector; the
drivers construct the implementation’s JOSE selection object or tuple before
signing, directory proof, and verification. `bytes`, field values, CA
certificates, and test symmetric material use canonical unpadded base64url.
Exact integers (`now` and `retainUntil`) are decimal strings. The response
echoes `id` unchanged, including non-ASCII text. Public JWK components retain
their standard JWK representation. Compact JOSE and HTTP
component selections are wire strings. Headers retain their ordered occurrences.

The xorshift32 message seed is `942100 + round`; nonce inputs use that seed plus
7515. Replay uses namespace seed 751600. Each signer generates fresh asymmetric
keys in its own runtime, from runtime randomness. The exchange records public keys and exact inputs/outputs under
`interop/reciprocal/.cache/exchange.jsonl`, which is ignored and excluded from
the package. Signing private keys never leave their runtime. The record removes
TLS private keys, asymmetric private JWK fields, and HMAC secrets before serialization. Public certificates and public
inputs/outputs remain. Symmetric replay needs caller-owned custody material; the
artifact alone cannot reproduce those operations. Replay an asymmetric
verification by sending its recorded verify request to the corresponding driver:

```sh
npm run driver --silent --prefix interop/reciprocal
(cd interop/elixir && mix run --no-compile --no-deps-check driver.exs)
```

Directory replay also needs the recorded publisher running. The public-key
verification record alone does not reconstruct it. A disagreement prints the rule ID,
input, sender bytes, and receiver result, then fails. The final output reports
rounds, cases, rejections, and disagreements per family and direction.

## Pins and CI

The peer is Hex `request_seal == 1.0.0`, checksum
`b2c9746349be720d7052d209b697a62829e1c2dd89467562633a2f60d9c56285`, in both interop projects.
The corpus and public error vocabulary pin release commit
`511fed142044ccea28bdcbb317c091cb2c8a515d`. The published corpus archive SHA-256 is
`7be50afc500fad4148cbb8368181796858396cd40bb44dd5ad3575bf95c26ea0`;
its index SHA-256 is `34dcdcae8af03d45d7bf222d46cd368a683b365ae2f470756dd1d461c9ecd798`.
CI runs the full exchange with locked peers and PostgreSQL and retains its sanitized JSONL artifact.
Peer or registry failures fail qualification.

## Shared replay table

A separate exchange uses Hex `request_seal == 2.0.0`, checksum
`df2cb240e5fbd05810c8e01b650b1d51851b87dd64ffad7a204662ee49de7012`.
It creates a PostgreSQL table with each library's DDL, exchanges byte-identical
claim inputs, contends for one claim per nonce, and checks that each library
refuses replays after the other's sweep. See [RFC 9421 §7.2.2][rfc-replay].

Signed requests also cross in both directions. For each scope (`key`, `principal`, `credential`),
each identifier (nonce and operation), and each encoding (digest and framed), one library accepts a
request and the other refuses it as `replayed`. The test compares the namespace and key bytes that
each library claims. It repeats this for a Web Bot Auth request and for an extension profile with a
string revision, and shows that an Elixir atom revision builds another key. It also sends one
request to both libraries at the same time: one accepts it.

Quorums cross in the same way. A request with two signers meets a quorum in one library and is
`replayed` in the other, for both scopes (`namespace` and `principals`), identifiers, and encodings. A copy
without the optional signature and with another label stays `replayed`. With four valid signatures
for three slots, both libraries report the same count, filled slots, and selected labels.

The published `replay.commitment/v1` corpus cases are not part of this package's conformance report.

## Approvals and MAC tags

The same Hex release computes one signing commitment with this package for the same request. Each
library then signs behind an approval that holds the other's commitment, and spends the decision
through the shared replay table. Whichever library comes second refuses with `gate_spent`. The test
compares the stored claim key and its retention end. Both libraries also compute the same framed MAC
tags, for empty, binary, and text fields.

## Stored responses and journal entries

The same Hex release shares two more PostgreSQL tables with this package. Each library creates
them once. For [stored responses](stored-responses.md), one library reserves a signed request and
the other reports `in_progress`, then `conflict` for another body, then the stored response with
the same bytes. For the [send journal](send-journal.md), one library records and sends, and the
other loads the same entry and attempts. Both give one signed request the same attempt digest, and
both refuse a send after an answer.

The exchange then holds a row lock in one library while the other waits for it:

- Of two reservations at once, one wins.
- A reservation that waits behind a sweep starts its lease after the wait.
- A completion that waits past the end of its lease returns `not_reserved`.
- A record that waits behind an uncommitted insert compares the committed digest.
- Two sends at once get the numbers 1 and 2.

## Verification records

The same Hex release and this package check each other's [verification records](verification-records.md).
Each library verifies a signed request with capture, encodes the record, and passes the bytes to the
other, which decodes them, checks the signature, and encodes the same bytes again. The exchange
covers Ed25519, a PSS-only RSA key with restrictions, an extension profile, and a Web Bot Auth agent
whose directory is served over real HTTPS.

## Token keys, detached payloads, and quorums

The same Hex release and this package verify each other's JWS with an embedded public key, JWS with a
detached payload, and two-signer JWS quorum, all with new Ed25519 keys. Each library signs, both verify,
and the test compares the payload or the signer thumbprints. Both must also refuse a changed signature, a
changed detached payload, and a quorum in which one signer appears twice, with the same rule ID.

## Encrypted tokens

The same Hex release and this package open each other's JWE. Each creates the recipient key in its own
custody and publishes only the public half; for A128KW and A256KW both hold one new AES key. The exchange
covers RSA-OAEP, RSA-OAEP-256, A128KW, A256KW, and the three ECDH-ES algorithms on P-256, P-384, and
X25519, each with A128GCM and A256GCM. It also covers `apu` with `apv`, `apu` alone, and a signed token
inside an encrypted one. Each message is sent a second time with a changed authentication tag, and the
receiver must return `jose/crypto.decryption_failed`.

A128GCMKW, A256GCMKW, and `dir` have no encrypting side in either library. The conformance corpus and
Web Crypto messages cover their decryption.

## Derived keys and batches

The same Hex release and this package derive keys from one new root secret, for three domains each: Ed25519,
HMAC-SHA256, A128KW, A256KW, and ECDH on P-256, P-384, and X25519. Both must give the same public key, the
same HMAC tag, or the same wrapped content key.

Each library also encrypts a list of five messages with derived A256KW and X25519 keys, under A128GCM and
A256GCM, and the other decrypts the list in one batch call. One message has a changed authentication tag and
one is for another key. Both must return `jose/crypto.decryption_failed`, and the other three their plaintext.

[rfc-replay]: https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2

## Bounded Authority requests

TypeScript and Elixir sign each request profile in both directions and verify on
one PostgreSQL replay table. For digest and framed encodings, the first peer spends
the nonce and the other returns `replayed`. The checks compare the complete key and
the row retention, including `retainUntil = 400` for `created = 100` at zero skew.
