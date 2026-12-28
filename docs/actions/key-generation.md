# Key generation

`generate_key` creates a key in a backend, `export_public` exports a key pair's public key as a
standalone artifact, and `delete_key` deletes a key from its backend. Key pairs can sign, receive
wrapped keys, or decrypt data. AES keys can wrap other keys and encrypt data. To install an
existing key, see [Key wrapping](key-wrapping.md).

## `generate_key`

`generate_key` creates a key pair or an AES key in the step's backend.

- **Reads:** none.
- **Parameters:**
  - `algorithm`, by default `RSA-4096` (see [Algorithms](#algorithms)).
  - `policy`, which limits the key's permitted operations (see [Key policy](#key-policy)).
  - `slot`, the PIV slot the key goes into, such as `9c`. A YubiKey requires it, and no other
    backend takes it.
  - `label`, the name the key gets on a PKCS#11 token. A token requires it, and no other backend
    takes it.
- **Creates:** a key held by the backend.
- **Backends:**
  - OpenSSL supports every algorithm and refuses `slot` and `label`.
  - YubiKey supports the algorithms listed on
    [YubiKey](../backends/yubikey.md#the-management-key-in-a-ceremony). It refuses a `slot` that
    already holds a key.
  - The `piv` backend cannot generate keys (see [PIV](../backends/piv.md)).
  - A PKCS#11 token generates every algorithm it supports itself (see
    [What a token supports](../backends/overview.md#what-a-token-supports)). It refuses `slot`, a
    `label` one of its keys already has, and any access policy other than
    `authentication: per_session`. The step needs a session granting `manage_keys` first (see
    [Authentication](authentication.md)). Whether that session is the token's user or its security
    officer depends on the token.
- **Transcript:** a public `backend_operation` fact recording:
  - The algorithm, slot, and full policy, including defaults.
  - The key's ID and either the public key's fingerprint or the AES key's check value.
  - On a YubiKey, the PIN and touch policies reported by the card.
  - On a PKCS#11 token, the `label` set by the step and the attributes the token reports, as
    `token_attributes`. These include `object_id` (the `CKA_ID` in hexadecimal), whether the token
    generated the key (`local`), and what it reports about sensitivity, extractability, and
    permitted and refused usages.

```yaml
make_root_key:
  action: generate_key
  backend: openssl
  with:
    algorithm: ECDSA-P384
  creates: root_keypair
```

The generated key stays inside the backend. Later steps refer to it as `${artifact.root_keypair}`,
and the backend performs operations with it. Steps that need only its public key, such as
`wrap_key` or `encrypt_data` with a `recipient`, can read the key pair directly. The public half
needs no export.

A later ceremony names the key by its slot or label (see
[Materials](../writing/artifacts-and-credentials.md#materials)).

## `export_public`

`export_public` writes the public half of a key pair held by the backend as a public key.

- **Reads:** a key pair held by the backend, as a lone reference.
- **Parameters:** none.
- **Creates:** a public key.
- **Backends:** any backend that holds the key.
- **Transcript:** a public `backend_operation` fact recording the key artifact's name and the
  public key's fingerprint.

```yaml
export_root_public_key:
  action: export_public
  backend: openssl
  reads: ${artifact.root_keypair}
  creates: root_public_key
```

The exported public key is a standalone artifact, written to `artifacts/` when the ceremony
declares it as an output. An AES key has no public half, so `export_public` refuses one.

## `delete_key`

`delete_key` deletes a key from the backend that holds it.

- **Reads:** a key held by the backend, as a lone reference.
- **Parameters:** none.
- **Creates:** none.
- **Backends:** OpenSSL and PKCS#11. A PKCS#11 token destroys an AES key, or a private key
  and its public half.
  The step needs a session granting `manage_keys` first (see [Authentication](authentication.md)).
  Rite does not delete keys on PIV or YubiKey, and `rite check` refuses the step on them.
- **Transcript:** a public `backend_operation` fact recording:
  - The key artifact, the key's ID and algorithm, and its fingerprint or check value.
  - What the device reports it did with the key, as `outcome`.

```yaml
destroy_old_signing_key:
  action: delete_key
  backend: openssl
  reads: ${artifact.old_signing_key}
```

The key can be one a step created or one the backend held before the run, declared as a
`backend_key` material (see [Materials](../writing/artifacts-and-credentials.md#materials)).

The `outcome` is `destroyed` when the device reports that it destroyed the key. This covers the
device's own copy only. A backup made elsewhere, such as a wrapped copy or a share, is destroyed in
steps of its own. Rite records the operator's word for those, through `confirm` or `attest`.

`rite check` refuses a later step that uses the deleted key, a second `delete_key` included. A step
that reads only the key's public half, such as `${artifact.<id>.public}`, is accepted.

The step does not ask before it deletes. Precede it with a `confirm` or `attest` step when the
ceremony needs an approval on record.

## Algorithms

| `algorithm` | Kind | Use |
|---|---|---|
| `RSA-2048`, `RSA-4096` | key pair | Signing, receiving a wrapped key, decryption |
| `ECDSA-P256`, `ECDSA-P384` | key pair | Signing, receiving a wrapped key by key agreement, decryption |
| `Ed25519` | key pair | Signing |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | key pair | Post-quantum signing (FIPS 204) |
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | key pair | Post-quantum recipient of a wrapped key (FIPS 203) |
| `AES-128`, `AES-256` | symmetric key | Wrapping other keys, encrypting data |

An AES key has no public half. The transcript identifies it by its check value rather than a
fingerprint, and it cannot be used as a `recipient`. See
[Wrapping under a key-encryption key](key-wrapping.md#wrapping-under-a-key-encryption-key).

Generating an ML-KEM key on the OpenSSL backend requires OpenSSL 3.6 or later. See
[OpenSSL](../backends/openssl.md#openssl-version). On a build against OpenSSL 3.5, `rite check`
warns and `rite run` refuses before the first step.

## Key policy

`policy` declares what operations and access rules apply to the key. Every field is optional. An
omitted field takes the restrictive default:

| Field | Meaning | Default |
|---|---|---|
| `extractable` | The key may leave the backend, wrapped | `false` |
| `usages` | The operations the key may perform | `[sign]` for a key pair, `[decapsulate]` for an ML-KEM key pair, `[wrap, unwrap]` for an AES key |
| `persistent` | The key remains after the session ends | `true` |
| `sensitive` | The backend never reveals the key in plaintext | `true` |
| `wrap_with_trusted_only` | Only a trusted key may wrap the key | `false` |
| `authentication` | When the device asks for the PIN | the device's default |
| `presence` | When the device asks for a touch | the device's default |

`usages` takes `sign`, `verify`, `encrypt`, `decrypt`, `wrap`, `unwrap`, `derive`, and
`decapsulate`. To wrap a key in a later step, set `extractable: true` on that key. To use a key as
`wrapping_key`, set `usages: [wrap, unwrap]`:

```yaml
make_backup_key:
  action: generate_key
  backend: openssl
  with:
    algorithm: ECDSA-P256
    policy:
      extractable: true
      usages: [sign, verify]
  creates: backup_keypair
```

`wrap_key` refuses a key whose policy forbids wrapping, with a message naming the step to change.

To let a key pair decrypt data or unwrap a key addressed to it, set the usage its algorithm needs:

- For an EC key pair, `usages: [derive]`.
- For an RSA key pair, `usages: [unwrap]`. A NetHSM needs `usages: [sign, decrypt]` instead (see
  [What a token supports](../backends/overview.md#what-a-token-supports)).
- For an ML-KEM key pair, `decapsulate`, which is the default. Decapsulation recovers the shared
  secret that protects the data or the key. To also use the key pair as
  `wrapping_key`, set `usages: [wrap, decapsulate]`. An ML-KEM key pair accepts no other usage, and
  no other key accepts `decapsulate`.

These are PKCS#11 attributes. They state what the backend permits and differ from the X.509
`KeyUsage` extension in a certificate, which comes from `profile` and `extensions` on
[`issue_certificate`](certificates.md#issue_certificate).
`key_usage` is not a parameter of `generate_key`; `rite check` rejects it as an unknown parameter.

Enforcement depends on the backend. OpenSSL enforces `extractable` for key wrapping and `usages`
for signing, wrapping, unwrapping, and key agreement. It records `persistent`, `sensitive`, and
`wrap_with_trusted_only` in the transcript without enforcing them.

A PKCS#11 token receives the requested key attributes. Rite reads back the token's reported
`usages`, `sensitive`, and `extractable` values. If any differ from the request, Rite destroys the
key and the step fails. Rite does not read back `persistent` or `wrap_with_trusted_only`.

A PIV slot has none of these attributes. A key on a YubiKey never leaves the card, the card never
reveals it, and it stays in its slot. Its slot decides which operations it can perform.
On a YubiKey, `rite check` rejects `extractable`, `sensitive`, `persistent`,
`wrap_with_trusted_only`, and `usages`, whatever their value. Leave these fields out.

`authentication` and `presence` set a YubiKey's PIN and touch policies (see
[Access policy](../backends/yubikey.md#access-policy)). `rite check` refuses these fields on
OpenSSL because software keys have no PIN or touch. On PKCS#11, it accepts only
`authentication: per_session`: one user login covers every use of the key until the run ends. Rite
compares that value with the `CKA_ALWAYS_AUTHENTICATE` the token reports, and treats a difference as
it does for the other attributes.

Write both fields as literal values, not expressions: a key's access policy is fixed when the key is
made.
