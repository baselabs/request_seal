<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# 0049: Sealed webhook key custody

Status: Accepted

## Context

ash_hooks uses opaque references to sign outbound deliveries and verify inbound
webhooks. The host needs to store the corresponding material, bind each
reference to its canonical tenant, and rotate the key that protects stored
material while continuing to use the same webhook key.

## Decision

Use a host-owned transactional Ash resource and a host-owned keyring. Seal
material with AES-256-GCM as specified by [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final),
with a fresh 12-byte nonce and a 16-byte tag. Store the ciphertext followed by
the tag, and store the nonce and key-encryption key ID in separate columns.

The associated data starts with the ASCII label `request_seal ash_hooks custody`
and a zero byte. It continues with the version byte (1) and the reference with
a one-byte length prefix. Encode a nil tenant as `00`. Encode a text tenant
as `01`, an unsigned 64-bit big-endian byte length, and the tenant bytes.
Append the stored kind label with a one-byte length prefix.

Keep references globally unique and lock rows during mutations. When a key
is destroyed, clear the seal and retain a permanent tombstone for the
reference and tenant. Report `:indeterminate` if the mutation body succeeds
and the commit result is unknown.

## Consequences

Resealing changes the envelope under a new key-encryption key. It preserves
the material that produces webhook signatures. A batch commits one row at a
time, so a host can resume after a failure using the current and retiring keys.
See [webhook key custody](../../documentation/how-to/webhook-key-custody.md).
