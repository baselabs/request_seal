<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Rotate signing keys

Use this guide to rotate an Ed25519 signing key while your verifier accepts both keys during the
overlap.

Install RequestSeal first. The calling process owns the generated handles for this example. For
persistent keys across owner restarts, use the supervised import owner in
[key custody](../topics/security/key-custody.md#long-lived-owner).

Rotation has four steps: add the new key next to the old one, trust both on the verifier, switch the signer, then stop trusting and holding the old key.

## 1. Add the new key next to the old one

Generate each fresh key inside custody. The caller receives handles, never seeds;
keep its process alive through the overlap and release the retired key explicitly.

```elixir
{:ok, current_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, next_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
```

Publish the new public key wherever verifiers find keys. For a JWKS or a Web Bot Auth key directory, export it as a JWK; its thumbprint is the Web Bot Auth key ID:

```elixir
{:ok, next_key} = RequestSeal.Custody.public_key(next_handle)
{:ok, next_jwk} = RequestSeal.PublicKey.export(next_key, :jwk)
{:ok, next_thumbprint} = RequestSeal.PublicKey.thumbprint(next_key)
%{"kty" => "OKP", "crv" => "Ed25519"} = next_jwk
```

## 2. Trust both keys on the verifier

The verifier's resolver maps each key ID to a configured key. During the overlap it accepts either:

```elixir
{:ok, current_key} = RequestSeal.Custody.public_key(current_handle)
components = ~s[("@method" "@scheme" "@authority" "@path")]

policy_for = fn trusted ->
  {:ok, policy} =
    RequestSeal.Policy.new(%{
      algorithms: ["ed25519"],
      components: components,
      key_resolver: fn %{keyid: keyid} ->
        case Map.fetch(trusted, keyid) do
          {:ok, key} -> {:ok, %{algorithm: "ed25519", key: key}}
          :error -> :error
        end
      end,
      freshness: %{
        clock: fn -> System.system_time(:second) end,
        max_age: 60,
        skew: 5,
        require_expires: true
      },
      content: :not_required,
      replay: :not_required
    })

  policy
end

overlap_policy = policy_for.(%{"build-2" => current_key, "build-3" => next_key})
```

## 3. Switch the signer

Select the handle and key ID together for each signing operation. Requests signed before the switch still verify during the overlap:

```elixir
sign_with = fn handle, keyid ->
  {:ok, message} = RequestSeal.Message.request("POST", "https://ci.example.com/artifacts", [], nil)
  spec = %{label: "sig", algorithm: "ed25519", components: components, expires_in: 60, keyid: keyid}
  RequestSeal.sign(message, spec, handle)
end

{:ok, before_switch} = sign_with.(current_handle, "build-2")
{:ok, after_switch} = sign_with.(next_handle, "build-3")
{:ok, _} = RequestSeal.verify(before_switch, overlap_policy, label: "sig")
{:ok, _} = RequestSeal.verify(after_switch, overlap_policy, label: "sig")
```

Keep trusting the old key until no signature it made can still be accepted. A signature created at second
`C` with the signer's `expires_in` passes the expiry check while the verifier's clock is below `C +
expires_in + skew`, and, when the policy sets `max_age`, passes the age check while the clock is at most
`C + max_age + skew`.

When both bounds apply, keep the old key until the first rejected second,
`C + min(expires_in + skew, max_age + skew + 1)`. With no `max_age`, use
`C + expires_in + skew`. In this example the first rejected second is `C + 65`.
For a trusted clock interval, the upper endpoint is the verification time used for these checks.

## 4. Retire the old key

Remove the old key ID from the verifier. A request still signed with it now rejects as an unknown key:

```elixir
retired_policy = policy_for.(%{"build-3" => next_key})
{:ok, _} = RequestSeal.verify(after_switch, retired_policy, label: "sig")

{:error, %{reason: :unknown_key, layer: :key}} =
  RequestSeal.verify(before_switch, retired_policy, label: "sig")
```

Release the retired private key. Releasing it leaves the new handle usable;
release the new key too when the example ends:

```elixir
:ok = RequestSeal.Custody.release(current_handle)
{:error, %{reason: :signing_failed, source: %{reason: :key_not_found}}} =
  sign_with.(current_handle, "build-2")
{:ok, _} = sign_with.(next_handle, "build-3")
:ok = RequestSeal.Custody.release(next_handle)
```

With provisioned Owner sources, remove the retired entry from the child
specification and restart the Owner. It rereads every source and ends every
previously issued handle; fetch the current handle per operation. Generated
handles belong to their original process and do not persist through its exit.

## Discovered keys

When verifiers fetch keys from a JWKS URI or a key directory, publish the new key before signing with it, and remove the old key after the overlap. Verifiers using `RequestSeal.Discovery.Cache` pick up changes on refresh; `RequestSeal.Discovery.Cache.refresh/2` forces one, and `RequestSeal.Discovery.Cache.remove/3` revokes a thumbprint immediately. [Key discovery](../topics/security/key-discovery.md) shows both against a real HTTPS publisher.

For decryption keys, generate or import the new recipient handle, check it with
`RequestSeal.Custody.public_key/1`, let your JWE key resolver choose among the configured handles,
and release the old handle once no message for it can still arrive. See [JOSE](../tutorials/jose.md).
