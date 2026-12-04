# PIV and YubiKey

Before a ceremony, the operator prepares a YubiKey by setting its PIN, PUK, and management key.
During a ceremony, Rite generates keys on the card or uses keys placed in its slots beforehand.

## Rite and `ykman` operations

| Operation | Rite, during a ceremony | `ykman`, before it |
|---|---|---|
| Enter the PIN | `authenticate` with a credential under `credentials` | |
| Authenticate with the management key | `authenticate` with an admin credential | |
| Generate a key in a slot with its PIN and touch policies | `generate_key` after the management key | `ykman piv keys generate` |
| Sign or open content sealed to a slot key | `sign_data`, `decrypt_data` | |
| Read a slot's certificate | `piv_read_certificate` | |
| Show whether a key was generated on the card and its stated policies | `attest_key`, then `verify_attestation` against Yubico's roots | |
| Write a certificate to a slot | | `ykman piv certificates import` |
| Change the PIN, PUK, or management key | | `ykman piv access` |
| Set retries, unblock the PIN, or reset the card | | `ykman piv access`, `ykman piv reset` |

If a ceremony needs a `ykman` operation in the room, run the command and record it with a
`confirm` step. The transcript records the operator's confirmation, not the card's contents.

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

Generate a key and request a certificate:

```sh
ykman piv keys generate --algorithm ECCP256 --pin-policy ALWAYS --touch-policy CACHED 9c 9c.pub
ykman piv certificates request --subject "CN=Release Signing" 9c 9c.pub 9c.csr
```

Have the CA sign `9c.csr`, then import the certificate:

```sh
ykman piv certificates import 9c 9c.crt
```

The PIN and touch policies are fixed when the key is generated. The ceremony reads the key as a
`backend_key` material. `attest_key` obtains the YubiKey's attestation. `verify_attestation`
checks its chain against the roots named by the ceremony, confirms that it describes the key, and
checks any required claims. Rite parses the `yubico-piv/v1` format. The ceremony declares the
PIN under `credentials` with `grants: user` and `source: entered`; an `authenticate` step asks the
credential's holder for it.

## The management key in a ceremony

Generating a key on the card requires an admin session: an `authenticate` step with the
management key, declared as a credential with `grants: admin`. Its `source` identifies where the
key comes from:

- `factory_default` is the card's factory key, on a card not yet prepared.
- `protected_by: ${credential.<pin>}` is the key `--protect` stores on the card. The step asks for
  the PIN, then reads the key from the card. The PIN stays verified for later steps.
- `held` is a key kept outside the card. The step reads it from an artifact as `value`, such as a
  value recombined from custodians' shares with `combine_shares` (see
  [Secret sharing](../actions/secret-sharing.md#combine_shares)), or typed with
  `enter_secret` and `format: hex` (see [Manual entry](../actions/manual-entry.md#input-formats)).
  The value is the key's bytes. Without `format: hex`, typed input is hex text and twice the
  required length, so the card refuses it.

```yaml
backends:
  token:
    provider: yubikey

credentials:
  card_pin:
    backend: token
    grants: user
    source: entered
  card_admin:
    backend: token
    grants: admin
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

`authentication` sets the key's PIN policy, and `presence` sets its touch policy. Both are fixed
when the key is created:

| Value | `authentication` (PIN) | `presence` (touch) |
|---|---|---|
| `never` | `NEVER` | `NEVER` |
| `per_session` | `ONCE` | refused |
| `cached` | refused | `CACHED`, 15 seconds |
| `per_use` | `ALWAYS` | `ALWAYS` |

A step using a key with `cached` or `per_use` presence tells the operator to touch the card if it
blinks. If the touch does not happen within 15 seconds, the step fails with "No touch" and can be
retried. See [Errors and retries](../writing/error-handling.md).

A field left out takes the slot's default. Specify each policy as a value, not an expression:
`rite check` refuses a value the backend cannot enforce. The `generate_key` fact records both the
requested policy and what the card reports it set. The step fails if they differ. An
`authenticate` step warns when the card's PIN or PUK is still at its factory value.

The card reports the management key's algorithm, 3DES or AES, and whether it is still the factory
key. The transcript records both, never the key. `rite check` refuses `generate_key` when no admin
`authenticate` precedes it. The
[example YubiKey key-generation ceremony](https://github.com/rite-ly/rite/blob/main/examples/piv/yubikey_key_generation.rite.yaml)
provides a complete example.

## Certificates on a PIV card

A PIV slot can hold a private key and a separate certificate. The certificate contains public-key
information, not the private key. Three certificates matter here:

- **The slot certificate** identifies the key. A CA issues it, or it is self-signed. Smart card
  software, including Windows and macOS support and PKCS#11 modules such as `ykcs11` and OpenSC,
  commonly uses it to find the key and often ignores a slot without one. Rite addresses the slot
  directly and does not need this certificate.
- **The attestation certificate** shows that the key was generated on this card and records its
  policies. The card creates it on demand and signs it with the attestation key in slot F9.
- **The F9 certificate** identifies the card's attestation key. Yubico installs it at the factory;
  it chains to the Yubico PIV root CA.

The attestation chain from the Yubico root through F9 to the slot key is evidence that the key was
generated on the card.

For firmware before 5.7.4, YubiKey PIV attestations chain to PIV Root CA Serial 263751. Later
firmware uses Attestation Root 1 and its intermediates. The
[Yubico certificate files](https://github.com/rite-ly/rite/tree/main/examples/piv/yubico) contain
the certificates as Yubico publishes them. Check the roots against Yubico's publication before a
real ceremony. A YubiKey 4 attestation issuer is not marked as a CA, so Rite refuses its chain.
