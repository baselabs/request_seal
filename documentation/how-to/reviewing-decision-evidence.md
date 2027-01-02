<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Review a request verification offline

Use decision evidence when an operator needs to show an offline reviewer which checks passed
for an accepted request. Capture one asymmetric HTTP message signature and sign a separate
statement that binds the verification facts to its version 1 record.

## Capture the decision

The sender signs a sample order and its Content-Digest. In production, start with the received
request, your verification policy, and an operator signing handle. Configure the reviewer with
the operator's public key and the sender's thumbprint through a trusted channel.

```elixir
alias RequestSeal.{Custody, DecisionEvidence, Message, Policy, PublicKey}
alias RequestSeal.JOSE.JWS
alias RequestSeal.Replay.ETS

{:ok, sender} = Custody.Local.generate("ed25519", [])
{:ok, sender_key} = Custody.public_key(sender)
{:ok, sender_pin} = PublicKey.thumbprint(sender_key)
{:ok, operator} = Custody.Local.generate({:jws, "EdDSA"}, issued_for: :decision_evidence)
{:ok, operator_key} = Custody.public_key(operator)
{:ok, operator_pin} = PublicKey.thumbprint(operator_key)
{:ok, store} = ETS.start_link(max_entries: 100)

body = ~s({"order":"A-1","total":"25.00"})
components = ~s[("@method" "@target-uri" "content-digest")]
now = System.system_time(:second)

{:ok, request} =
  Message.request("POST", "https://api.example.test/orders", [], body, digest: ["sha-256"])

input = ~s[#{components};created=#{now};keyid="#{sender_pin}";nonce="order-A-1"]
spec = %{label: "sig", signature_input: input, algorithm: "ed25519"}
{:ok, signed} = RequestSeal.sign(request, spec, sender)

{:ok, policy} =
  Policy.new(%{
    algorithms: ["ed25519"],
    components: components,
    key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: sender_key}} end,
    freshness: %{
      clock: fn -> System.system_time(:second) end,
      max_age: 60,
      skew: 2,
      require_expires: false
    },
    content: %{kind: :content, section: :headers, algorithms: ["sha-256"]},
    replay: %{
      identifier: :nonce,
      namespace: "orders",
      scope: :key,
      spend: :caller,
      store: ETS.store(store),
      timeout: 1_000
    }
  })

{:ok, verified} = RequestSeal.verify(signed, policy, label: "sig", capture: true)
{:ok, pending} = DecisionEvidence.from_verification(verified)
```

A caller-spent policy leaves a pending claim. Spend it through the draft to prepare a claimed
statement. Keep the pending JWS if you need a record of that earlier observation. If signing
fails after the claim succeeds, retry signing with the same claimed draft.

```elixir
alias RequestSeal.{Custody, DecisionEvidence}
alias RequestSeal.JOSE.JWS

header = [{"alg", "EdDSA"}, {"kid", operator_pin}, {"typ", "request-seal-decision-evidence+jws"}]

attest = fn draft ->
  {:ok, payload} = DecisionEvidence.encode(draft)
  {:ok, compact} = JWS.sign(header, payload, operator, issued_for: :decision_evidence)
  compact
end

pending_jws = attest.(pending)
{:ok, _receipt, claimed} = DecisionEvidence.spend(pending)
compact = attest.(claimed)

# Release these bytes only after reviewing all covered values for this recipient.
{:ok, records} = DecisionEvidence.records(claimed, :full)
statement_digest = Base.url_encode64(:crypto.hash(:sha256, compact), padding: false)

:ok = Custody.release(sender)
:ok = Custody.release(operator)
:ok = GenServer.stop(store)
```

Save the compact JWS unchanged. Record its digest at collection time outside the evidence
bundle and give the reviewer that digest through a trusted channel. Pending and claimed
observations of the same request can share a record and key pins while having different
statement digests.

## Open the evidence

The reviewer needs the historical keys and the artifacts approved for release. With full
records, the reviewer can establish the sender signature, the covered identifiers and the
signed timestamps, then check the reported freshness arithmetic. Providing exact body bytes
under the recorded digest kind lets the reviewer reproduce the digest match for up to 16 MiB.

```elixir
alias RequestSeal.DecisionEvidence

trust = %{
  operator_key: operator_key,
  partner_thumbprints: [sender_pin],
  statement_digest: statement_digest
}

{:ok, %{observation: :identified, verdict: :accepted, body: :supplied_bytes_match} = report} =
  DecisionEvidence.review(compact, trust, records: records, bodies: %{0 => {:content, body}})

{:ok, %{verdict: :accepted, sender: :withheld, body: :reported}} =
  DecisionEvidence.review(compact, trust)

{:ok, %{verdict: :replay_claim_pending}} =
  DecisionEvidence.review(pending_jws, Map.delete(trust, :statement_digest), records: records)
```

The statement reports the operator's verification clock, policy and replay status. For
`claimed`, it reports an atomic claim with an exclusive retention end. For `pending`, the
report says the claim was still pending. Every statement carries `authorization: not_evaluated`.

Withhold records to keep exact signed values private. Records may reveal targets, query
parameters, nonces, key IDs and directory metadata. A statement-only review authenticates the
operator and checks the statement. Its sender checks are withheld, and a historical digest match
is reported. A full review with no body can still check signed digest coverage. Exact values are
available to recipients of the unchanged record and omitted from the report.

## Review across key changes

1. For a sender resolved from a TLS JWKS directory, configure your policy with
   `Discovery.resolver(set, algorithms: ["ed25519"])`. Look up the key with
   `Discovery.KeySet.lookup/3` and pass the matching `directory: resolution` to
   `DecisionEvidence.from_verification/2`. Keep the historical sender pin.
2. Record evidence before changing operator custody. Provision the replacement Ed25519 handle
   and give the reviewer its public key. For an OpenSSH agent, use
   `Custody.SSHAgent.new({:jws, "EdDSA"}, socket, public_key, issued_for: :decision_evidence)`.
   Sign the next fresh observation with that handle while the original sender key still resolves.
3. Publish the replacement sender key at the same TLS JWKS URI. Fetch again with
   `Discovery.fetch/2`, confirm the old sender pin no longer resolves, and verify a fresh request
   from the replacement key. Keep the new sender pin and the evidence from all three observations.
4. Review each JWS using the operator key and sender pin for its own observation. The reviewer
   can work after the original keys leave the directory and the operator stops its store and
   custodian. A later key compromise makes trusted collection-time identification important.

For TypeScript, use the same statement format and retained record bytes. Here `must` unwraps
a successful SDK result, and `verified` comes from `verify` with `capture: true`.

```typescript
import {DecisionEvidence, JWS} from "@request-seal/core";

const pending = must(await DecisionEvidence.fromVerification(verified, {directory: resolution}));
const {draft} = must(await DecisionEvidence.spend(pending));
const payload = must(DecisionEvidence.encode(draft));
const compact = must(await JWS.sign([
  ["alg", "EdDSA"], ["kid", operatorThumbprint], ["typ", "request-seal-decision-evidence+jws"],
], payload, operatorHandle, {issuedFor: "decision_evidence"}));
const records = must(DecisionEvidence.records(draft, "full"));

const report = must(await DecisionEvidence.review(compact, {
  operatorKey: historicalOperatorKey,
  partnerThumbprints: [historicalSenderPin],
  statementDigest: retainedDigest,
}, {records, bodies: {0: {kind: "content", bytes: body}}}));
```

The format uses [HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html),
[JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515.html),
[Ed25519 in JOSE](https://www.rfc-editor.org/rfc/rfc8037.html),
[JSON canonicalization](https://www.rfc-editor.org/rfc/rfc8785.html), and
[HTTP Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html).
