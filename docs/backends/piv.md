# PIV

The `piv` provider connects to a smart card's PIV application over PC/SC. Rite uses keys placed in
the card's slots before the ceremony. It can unlock the card with its PIN, sign, decrypt, and read
slot certificates. Only the YubiKey provider supports on-card key generation, PIN and touch
policies, and attestation. See [YubiKey](yubikey.md).

```yaml
backends:
  card:
    provider: piv
    serial: "32456360"
```

`serial` selects the card by its serial number, written as a number or a quoted string.
`rite check` rejects any other value. Without `serial`, Rite opens the first card it finds.

## Operations

| Operation | Action |
|---|---|
| Enter the PIN | `authenticate` with a credential declared `grants: [use_keys]` and `source: entered` |
| Sign with a slot key | `sign_data`, with `ECDSA-SHA256`, `ECDSA-SHA384`, `RSA-PKCS1-SHA256`, or `RSA-PSS-SHA256` |
| Decrypt a CMS container sealed to a slot key | `decrypt_data`, for an RSA, P-256, or P-384 recipient (see [Data encryption](../actions/data-encryption.md)) |
| Read a slot's certificate | `piv_read_certificate` |

A PIV card requires PIN verification before private-key operations, except for slot 9E. An
`authenticate` step prompts the credential holder for the PIN. Later steps on the same backend can
then use the unlocked card:

```yaml
backends:
  card:
    provider: piv

credentials:
  card_pin:
    backend: card
    grants: [use_keys]
    source: entered

materials:
  signing_key:
    type: backend_key
    backend: card
    id: "piv:9c"
    algorithm: ECDSA-P256
  manifest:
    type: bytes
    path: "release/manifest.txt"

steps:
  unlock:
    action: authenticate
    backend: card
    reads:
      credential: ${credential.card_pin}
  sign:
    action: sign_data
    backend: card
    reads:
      key: ${artifact.signing_key}
      data: ${artifact.manifest}
    creates: signature
```

The card never releases a key's value. Run actions that need the value, such as `wrap_key` and
`split_secret`, on OpenSSL. A `piv` backend cannot generate or import keys. `rite check` refuses
`generate_key` because Rite cannot open a session granting `manage_keys` on a standard PIV card. Generate the
key with the card vendor's tool before the ceremony, or use the `yubikey` provider. Signature
verification runs in software, not on the card. `verify_signature` may omit `backend` or name an
OpenSSL backend.

## Slots

| Slot | Name | Use in Rite |
|---|---|---|
| `9a` | Authentication | Signing |
| `9c` | Digital signature | Signing |
| `9d` | Key management | Signing, decryption |
| `9e` | Card authentication | Signing; usable without the PIN |
| `82` to `95` | Retired key management | Signing, decryption |

A PIV key has no usage attribute. Its slot determines what it can do. Decryption is allowed only
in slot 9D and the retired slots. The backend refuses decryption in 9A, 9C, and 9E. Slot 9E
requires no PIN, so anyone holding the card can use its key.

## Keys placed before the ceremony

Declare a key already in a slot as a material of type `backend_key`, as in the example above. Set
`id` to `piv:` followed by the slot, such as `piv:9d` or `piv:82`. `algorithm` is required and
checked against the card. `fingerprint`, the public key's `sha256:` fingerprint, is optional and
pins the exact key.

Rite does not read the card when the run starts. Insert it before the first step that names the key
in `reads`. That step checks the slot's public key against the declared algorithm and any pinned
fingerprint, then records a `key_bound` fact. An empty slot or a different key makes the step
fail. The operator can insert the right card and retry. A key referenced only in a `with`
expression is not bound; name it in `reads`.

## Slot certificates

A PIV slot can hold a private key and a separate certificate with its public key. A CA issues the
certificate, or it is self-signed. Windows and macOS smart card support, along with PKCS#11
modules such as `ykcs11` and OpenSC, commonly uses slot certificates to find keys. This software
may ignore a slot without a certificate. Rite addresses the slot directly and does not need the
certificate. `piv_read_certificate` reads it when a ceremony needs it.
