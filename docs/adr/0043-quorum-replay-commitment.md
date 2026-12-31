# 0043: Bind quorum replay to one operation

Status: Accepted

## Context

[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) defines independently
verifiable signatures and dictionary labels. It leaves multi-signature
acceptance to applications.

## Decision

Require explicit trust resolution in each slot and verify every selector-eligible
label against its complete slot policy. Assignment uses each label and key
identity class at most once. The verdict records selected labels and slots,
independent signature evidence, failed slot checks and binding outcomes.
Authorization remains unevaluated.

The policy explicitly chooses whether to claim replay state. Composite claims
require finite freshness in each slot. Without a claim, slots may also skip
freshness or use a freshness policy without a finite lifetime. Sample each
distinct configured clock once after wire admission and apply the freshness
checks at the latest upper endpoint.

When configured, derive one atomic claim after assignment, binding, and
signature-negotiation checks. The commitment uses the configured namespace and optional set of
configured trusted principals, plus one identity shared by every verified
candidate. Shared-nonce mode requires one identical nonempty authenticated
nonce. Operation mode requires the same ordered mandatory components in every
slot, and derives their exact values from verified bases. Policy construction
requires a shared schema for each structured operation field so that disjoint
signer sets interpret the same wire bytes identically. Signatures and their
dictionary fields cannot appear in the commitment input. The exclusive
retention end is fixed in the replay policy. All qualifying signature windows
must fit it, including when the only supplied signatures are required ones.
ETS and Postgrex advance the cutoff with deletion and refuse claims whose
retention end is at or before it. The AshOnetime integration uses AshOnetime's
native nonce cleanup bound during admission.

### Reasons

- Relabeling leaves each authenticated nonce or operation value unchanged
  under RFC 9421 Section 7.2.5. Labels can select slots and can affect the
  verdict. An accepted relabeling cannot produce a different replay key.
- Recombined signatures from different attempts either disagree on a shared
  nonce or share the operation key. Changed operation bytes fail coverage or
  cryptographic verification under the configured slot policy. Commit to all
  effect-relevant values for the operation, and verify body integrity when it
  carries content.
- Adding or removing optional signers does not change trusted replay scope,
  identifier order, or the retention end. Commitment agreement checks every
  verified candidate, including one the assignment leaves unused. A subset
  cannot shorten the store lifetime.

A claim per slot can consume state before a quorum verdict. An aggregate over
wire labels, signature bytes, or key IDs lets the wire choose the uniqueness
boundary. The single post-verdict claim avoids both failure modes.

## Consequences

Claim admission limits verification to 128 selector-eligible label-slot pairs.
Construction checks whether a satisfying set of slots fits the claim budget. It
accounts for required and bound slots, distinct counted units, fixed label
collisions and tag bindings. Extra signatures on received messages can
exhaust the budget of an otherwise valid policy. Verification without a claim
admits up to 64 labels across 16 slots.

Identical digest policies reuse one body check while each signature proves
digest coverage independently. The 16,384-unit assignment budget covers
identity traversal, search nodes, candidate scans, binding checks and role
matching. Key, principal and shared-principal role counts use augmenting-path
matching when there are no bindings. Other cases use bounded search. A completed
satisfying assignment may be returned at the work bound. If none has been found,
the verdict fails closed.

The absolute monotonic deadline bounds the evaluation worker and caller callbacks.
It defaults to the replay timeout for a claim and 5,000 milliseconds without
one. Expiry cancels and joins the worker before returning. The replay claim uses
the earlier of the evaluation deadline and the store timeout. A store timeout
may leave a committed claim. Callers control clock agreement, safe sweep timing,
and consistent policy across verifiers.
