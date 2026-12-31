<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Record and reissue a signed request

Use the journal in a client that needs to recover a request after losing its
transport result. Record the request before signing and persist the attempt
before dispatch. The receiver can use [stored-response recovery](../topics/security/idempotency.md)
to return the previous response to a freshly signed retry.

The example stores a request in ETS, signs it with a caller-owned key, and
records a send attempt. An unknown result leaves the request eligible for
reissue. An answered attempt closes it to further sends.

```elixir
alias RequestSeal.{Custody, Journal, Message}

{:ok, journal_pid} = Journal.ETS.start_link(max_entries: 100)
journal = Journal.ETS.store(journal_pid)
{:ok, signer} = Custody.Local.generate("ed25519", [])
now = System.system_time(:second)
operation_key = ~s["shipment-7"]
opts = [timeout: 1_000]

{:ok, request} =
  Message.request(
    "POST",
    "https://api.example.test/shipments",
    [{"idempotency-key", operation_key}],
    ~s({"size":"small"}),
    digest: ["sha-256"]
  )

{:ok, entry} =
  Journal.entry(request,
    namespace: "shipping",
    operation_key: operation_key,
    retain_until: now + 3_600
  )

:recorded = Journal.record(journal, entry, opts)

spec = %{
  label: "sig",
  algorithm: "ed25519",
  components: ~s[("@method" "@target-uri" "content-digest" "idempotency-key")],
  expires_in: 60
}

signing = %{sign: &RequestSeal.sign(&1, spec, signer, []), timeout: 1_000}
{:ok, signed} = Journal.reissue(journal, "shipping", operation_key, signing)
{:ok, attempt} = Journal.sent(journal, entry, signed, opts)
:classified = Journal.outcome(journal, entry, attempt, :unknown, opts)

{:ok, retry} = Journal.reissue(journal, "shipping", operation_key, signing)
{:ok, attempt} = Journal.sent(journal, entry, retry, opts)
:classified = Journal.outcome(journal, entry, attempt, :answered, opts)
{:error, %{reason: :already_answered}} =
  Journal.reissue(journal, "shipping", operation_key, signing)

:ok = Custody.Local.release(signer)
:ok = GenServer.stop(journal_pid)
```

Use the [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) signature's
method, target URI, Content-Digest and Idempotency-Key components. The
signing callback draws a fresh nonce each time. It can add absent fields,
including the digest or key, when the signature covers them directly.
The key must equal the retained operation key and the digest must match
the body. Pass credentials through `:attach` and list any additional
credential names in `:credential_fields`.

Choose `Journal.Postgres.store/2` over a caller-owned Postgrex pool when
entries must survive process or node restarts. The adapter supplies
`ddl/1` and `ddl_index/1`. Schedule `Journal.sweep/3` for expired entries
or use `Journal.forget/4` to remove a settled entry. Classify or abandon
every attempt before sweeping or forgetting its entry.

Protect the stored body and fields with the same access controls as the
underlying request. Use `:signer` on an entry to pin a key ID, a public-key
thumbprint, or both. For a material pin, pass the authoritative public key
and algorithm as `:signer_key`. Pass an explicit `:rotation` with the same
pin fields when a reissue may use a different signer.
