# YubiKey

The `yubikey` provider connects to a YubiKey's PIV application. It adds support for on-card key
generation, PIN and touch policies, a management key stored on the card, and attestation. YubiKeys
use the PIV slots, PIN, preinstalled keys, and `serial` field described on [PIV](piv.md).

```yaml
backends:
  token:
    provider: yubikey
```

## Rite and `ykman` operations

| Operation | Rite, during a ceremony | `ykman`, before it |
|---|---|---|
| Enter the PIN | `authenticate` with a credential under `credentials` | |
| Authenticate with the management key | `authenticate` with an admin credential | |
| Generate a key in a slot with its PIN and touch policies | `generate_key` after management-key authentication | `ykman piv keys generate` |
| Sign or decrypt content sealed to a slot key | `sign_data`, `decrypt_data` | |
| Read a slot's certificate | `piv_read_certificate` | |
| Show whether a key was generated on the card and its stated policies | `attest_key`, then `verify_attestation` against Yubico's roots | |
| Write a certificate to a slot | | `ykman piv certificates import` |
| Change the PIN, PUK, or management key | | `ykman piv access` |
| Set retries, unblock the PIN, or reset the card | | `ykman piv access`, `ykman piv reset` |

When the operator must run a `ykman` command during the ceremony, record the operation with a
`confirm` step. The transcript records the operator's confirmation, not the card's state.

## The management key in a ceremony

Generating a key on the card requires a session granting `manage_keys`. Add an `authenticate` step
with the management key, declared as a credential with `grants: [manage_keys]`. An `authenticate` step also warns
when the card's PIN or PUK is still at its factory value. The credential's `source` describes how
the management key is supplied:

- `factory_default` uses the factory management key on a card that has not been prepared.
- `protected_by: ${credential.<pin>}` identifies the management key that `ykman --protect` stores
  on the card. The step prompts for the PIN, then reads the management key from the card. The PIN
  remains verified for later steps.
- `held` identifies a management key kept outside the card. The step reads it from an artifact as
  `value`, such as a value recombined from custodians' shares with `combine_shares` (see
  [Secret sharing](../actions/secret-sharing.md#combine_shares)), or typed with `enter_secret` and
  `format: hex` (see [Manual entry](../actions/manual-entry.md#input-formats)). The artifact must
  contain the key's bytes. Without `format: hex`, typed input is hex text and twice the required
  length, so the card refuses it.

```yaml
backends:
  token:
    provider: yubikey

credentials:
  card_pin:
    backend: token
    grants: [use_keys]
    source: entered
  card_admin:
    backend: token
    grants: [manage_keys]
    source:
      protected_by: ${credential.card_pin}

steps:
  admin_login:
    action: authenticate
    backend: token
    reads:
      credential: ${credential.card_admin}
  make_key:
    action: generate_key
    backend: token
    with:
      algorithm: ECDSA-P256
      slot: "9c"
      policy:
        authentication: per_use   # PIN policy ALWAYS
        presence: cached          # touch policy CACHED
    creates: signing_key
```

A YubiKey generates RSA-2048, RSA-4096 (firmware 5.7 and later), ECDSA-P256, and ECDSA-P384
keys. `slot` is required: Rite never picks a slot itself.

Generating never replaces a key. `rite check` refuses a slot that an earlier step fills or that a
`backend_key` material declares. During the run, Rite asks the card whether the slot is empty before
it generates. The step fails, and cannot be retried, when the slot holds a key or when the card does
not report its contents. YubiKeys report them from firmware 5.3. On an older card, generate the key
with `ykman` before the ceremony and declare it as a `backend_key` material.

Rite does not delete keys on a YubiKey. Clear an occupied slot before the ceremony, as described in
[Preparing a card](#preparing-a-card).

The card reports the management key's algorithm, 3DES or AES, and whether it is still the factory
key. The `authenticate` step's `backend_operation` fact records both, never the key.
`rite check` refuses `generate_key` when no admin `authenticate` precedes it. See the
[example YubiKey key-generation ceremony](https://github.com/rite-ly/rite/blob/main/examples/piv/yubikey_key_generation.rite.yaml).

## Access policy

`policy` on `generate_key` (see [Key policy](../actions/key-generation.md#key-policy)) sets the
key's PIN policy with `authentication` and its touch policy with `presence`. Both are fixed when
the key is created:

| Value | `authentication` (PIN) | `presence` (touch) |
|---|---|---|
| `never` | `NEVER` | `NEVER` |
| `per_session` | `ONCE` | refused |
| `cached` | refused | `CACHED`, 15 seconds |
| `per_use` | `ALWAYS` | `ALWAYS` |

When a step uses a key with `cached` or `per_use` presence, Rite prompts the operator to touch the
card when its indicator blinks. If the operator does not touch the card within 15 seconds, the
step fails with "No touch" and can be retried. See
[Errors and retries](../writing/error-handling.md).

An omitted field uses the slot's default. Write each policy as a value, not an expression. A key's
access policy is fixed when the key is made. The `generate_key` step's `backend_operation` fact
records the requested policy and the policy the card reports. The step fails if they differ.

## Attestation

An attestation records that the card generated a key and reports the key's PIN and touch policies.
Three certificates are involved:

- **The attestation certificate** describes the slot key. The card creates it on demand and signs
  it with the attestation key in slot F9.
- **The F9 certificate** identifies the card's attestation key. Yubico installs it at the factory;
  it chains to a Yubico root.
- **The Yubico root** is the trust anchor the ceremony names.

Rite reads YubiKey attestations in the `yubico-piv/v1` format. `attest_key` returns the attestation
certificate and the F9 certificate. The attestation key, not the slot key, signs the attestation
certificate, so attestation needs no PIN. A key imported into a slot has no attestation, and the
card refuses to attest it. See [Key attestation](../actions/key-attestation.md) for the actions that
create and verify an attestation.

For firmware before 5.7.4, YubiKey PIV attestations chain to PIV Root CA Serial 263751. Later
firmware uses Attestation Root 1 and its intermediates. The
[Yubico certificate files](https://github.com/rite-ly/rite/tree/main/examples/piv/yubico) contain
the certificates as Yubico publishes them. Check the roots against Yubico's publication before a
real ceremony. A YubiKey 4 attestation issuer is not marked as a CA, so Rite refuses its chain.

## Preparing a card

On a YubiKey with firmware 5.7 and factory settings, prepare the card:

```sh
ykman piv reset
ykman piv access set-retries 5 3
ykman piv access change-pin
ykman piv access change-puk
ykman piv access change-management-key --generate --protect
```

- Set retries first. This resets the PIN and PUK to their factory values.
- `--protect` stores the new management key on the card, protected by the PIN. Later `ykman`
  commands request the PIN instead of the key, and so does Rite. See
  [The management key in a ceremony](#the-management-key-in-a-ceremony).

`ykman piv reset` erases every PIV key and certificate on the card. To clear one slot and keep the
others, delete its key. This needs firmware 5.7 or later:

```sh
ykman piv keys delete 9c
```

Generate a key and request a certificate. `ykman` replaces any key the slot holds:

```sh
ykman piv keys generate --algorithm ECCP256 --pin-policy ALWAYS --touch-policy CACHED 9c 9c.pub
ykman piv certificates request --subject "CN=Release Signing" 9c 9c.pub 9c.csr
```

Have the CA sign `9c.csr`, then import the certificate:

```sh
ykman piv certificates import 9c 9c.crt
```

The PIN and touch policies are fixed when the key is generated. Declare the key as a
`backend_key` material (see
[Keys placed before the ceremony](piv.md#keys-placed-before-the-ceremony)). See
[Attestation](#attestation) for evidence that the card generated it.
