<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verifying a signature quorum

Use a quorum when several trusted signers must approve the same request.
Give each signer slot its own full verification policy. One signature cannot
satisfy two slots, and two labels for the same key cannot count twice. Choose
the quorum's replay policy explicitly. Use a shared nonce when the signers
coordinate on an attempt. Use mandatory operation components when independent
signatures should approve the same single-use operation.

Run the [quorum notebook](../../../livebooks/quorum.livemd) to compare the two replay policies
with a two-of-three threshold.

This example requires two distinct Ed25519 signers and claims the operation
once, using its method and target. It uses an empty GET request so there is no
body to authenticate.

```elixir
alias RequestSeal.{Custody, Message, Policy, Quorum, Replay}

now = System.system_time(:second)
clock = fn -> now end
components = ~s[("@method" "@target-uri")]
{:ok, message} = Message.request("GET", "https://api.example.test/jobs/7", [], nil)
{:ok, store} = Replay.ETS.start_link(max_entries: 100)

{signed, slots, handles} =
  Enum.reduce([:build, :review], {message, [], []}, fn id, {message, slots, handles} ->
    {:ok, handle} = Custody.Local.generate("ed25519", [])
    {:ok, key} = Custody.public_key(handle)
    label = Atom.to_string(id)
    spec = %{label: label, components: components, algorithm: "ed25519", expires_in: 60}
    {:ok, message} = RequestSeal.sign(message, spec, handle, clock: clock)

    {:ok, policy} =
      Policy.new(%{
        algorithms: ["ed25519"],
        components: components,
        key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end,
        freshness: %{clock: clock, max_age: 60, skew: 0, require_expires: true},
        content: :not_required,
        replay: :not_required
      })

    slot = %{id: id, label: label, required: true, policy: policy}
    {message, [slot | slots], [handle | handles]}
  end)

{:ok, quorum} =
  Quorum.new(%{
    slots: slots,
    mode: :all,
    unit: :key,
    invalid: :reject,
    unexpected: :reject,
    replay: %{
      identifier: {:operation, [~s["@method"], ~s["@target-uri"]]},
      scope: :namespace,
      namespace: "jobs",
      retain_until: now + 120,
      store: Replay.ETS.store(store),
      timeout: 1_000
    }
  })

{:ok, %Quorum.Verification{count: 2} = verdict} = RequestSeal.verify_quorum(signed, quorum, [])
[%{label: "review", slot: :review}, %{label: "build", slot: :build}] = verdict.qualifying
{:error, %RequestSeal.Error{reason: :replayed}} =
  RequestSeal.verify_quorum(signed, quorum, [])
Enum.each(handles, fn handle -> :ok = Custody.Local.release(handle) end)
:ok = GenServer.stop(store)
```

Every required slot must qualify. `:unit` selects distinct keys, configured principals, or roles.
Use `{:role, shared_principal: false}` to require distinct principals across counted roles.
The verdict lists selected slots in `satisfied`, selected label and slot pairs in `qualifying`,
and the single-signature verdicts by label in `signatures`. `nonqualifying` lists failed slot
checks, including labels ignored by policy, with a reason and layer. The principal and role in
each qualifying entry are the slot's configured counting values.

Key counting requires known equivalence. For principal or role counting, at most one unknown HMAC
class can count alongside public keys. A verified known symmetric signature can displace an
unknown-only label because the two may use the same secret. A label observed both as known and
unknown connects its known class to the shared unknown class. Configure a common
`key_identity_salt` or a consistent opaque equivalence identity to establish HMAC key independence.

Nested bindings can require the outer signer to cover both inner signature dictionary members.
Same-parameter bindings require a common authenticated value among their referenced slots. Pass parsed
`Accept-Signature` requests as `:accept_signature` to require a qualifying candidate for each challenge
before the claim.

Choose a namespace that names the verifier trust boundary. Under `scope: :principals`, scope
additionally commits to the complete configured principal set, even for an optional slot that
supplies no signature. The retention end is fixed for the boundary. Share that setting across all
verifiers and account for clock skew and in-flight verification when sweeping.

With shared nonce replay, confirm all signers cover the intended scope and payload, and coordinate so
they use the same unique nonce. For operation replay, require the same complete operation-defining
coverage in every slot, including a checked Content-Digest for requests with bodies. Set the same schema
in every slot for each structured operation field. Adding an optional signer cannot change the replay key
of an otherwise accepted request.

Every slot sets `replay: :not_required` in its single-signature policy. Select
`replay: :not_required` on the quorum to evaluate signatures without a store. A second
evaluation of the same message can also succeed. These quorum slots can use
`freshness: :not_evaluated` or any configured freshness policy. Composite claims
require finite freshness in every slot.

The verifier reads each distinct configured clock once, after wire admission. Slots with
freshness checks use the largest second or upper endpoint returned. Unevaluated slots
supply no clock and report `:not_evaluated`.

With a replay claim, verification admits up to 128 eligible label-slot pairs. Construction
checks whether a satisfying assignment fits that limit. Additional wire signatures can exhaust
it. Without replay, verification admits up to 64 labels across 16 slots, subject to each slot's
signature limit. Assignment uses augmenting-path matching for policies without bindings or exclusive
principal-to-role counting. The 16,384-work-unit assignment cap also covers the search used for
policies with those constraints.

An absolute monotonic deadline bounds callbacks, assignment, and any store call. The default is
the replay timeout for a quorum that claims replay state, and 5,000 milliseconds without one.
A remaining interval above 4,294,967,295 milliseconds is invalid.

The replay store refuses a claim whose retention ends at or before its greatest sweep cutoff, even if
verification started before the sweep. The verifier returns a replay receipt by default. See [caller
spending](replay-protection.md#spend-a-claim-after-checking-the-request) to check the request before
spending the composite claim. Application authorization and effect uniqueness remain separate decisions.
