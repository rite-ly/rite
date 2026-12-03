# Key wrapping

Key wrapping encrypts a private key so it can leave the machine that holds it, and installs it in
a backend again on the other side. These actions concern custody: who can use the key. For bytes
that are not a key, see [Data encryption](data-encryption.md).

- [`wrap_key`](#wrap_key) encrypts a key the backend holds, under a key-encryption key or to a
  recipient's public key.
- [`unwrap_key`](#unwrap_key) decrypts a wrapped key and imports it into a backend.
- [`import_key`](#import_key) installs a key from plain bytes, without decryption.

## `wrap_key`

`wrap_key` encrypts a key the backend holds, so it can be stored or sent elsewhere.

- **Reads:** `key_to_wrap`, a key held by the backend; and exactly one of `wrapping_key`, a key held
  by the same backend, or `recipient`, a public key or certificate.
- **Parameters:** `scheme`, the container, by default `CMS-AES-256-GCM`; `expect_recipient`, the
  recipient's `sha256:` fingerprint, with `recipient` only.
- **Creates:** a wrapped key.
- **Backends:** OpenSSL. A PIV card never lets a key out, so PIV and YubiKey cannot wrap.
- **Transcript:** a `backend_operation` fact, public: the scheme, the key and wrapping key by name,
  the path taken, the fingerprint or check value of the key that went in, the wrapped artifact's
  digest, and the container's algorithms read back from it. With `recipient`, a
  `wrap_recipient_recorded` fact, restricted: the recipient's fingerprint, whether the ceremony
  declared it, and the name the container gives it.

```yaml
wrap_for_restore:
  action: wrap_key
  backend: openssl
  reads:
    key_to_wrap: ${artifact.root_ca_keypair}
    wrapping_key: ${artifact.kek}
  creates: wrapped_root_ca_key
```

### Wrapping key or recipient

The input a step reads selects the path. `wrapping_key` wraps under a key the backend holds, so
the ceremony keeps the means to unwrap. `recipient` wraps to a public key held elsewhere, so only
its holder can open the result. The choice appears in the ceremony definition and transcript.

```yaml
escrow_to_custodian:
  action: wrap_key
  backend: openssl
  reads:
    key_to_wrap: ${artifact.root_ca_keypair}
    recipient: ${artifact.escrow_pubkey}
  with:
    expect_recipient: ${param.escrow_fingerprint}
  creates: wrapped_root_ca_key
```

Naming neither input, or both, is a `rite check` error because the path would be undetermined.

Both paths ask the backend for the key in DER before encrypting it, so the OpenSSL backend has the
plaintext private key in process memory. That suits software keys. A key generated inside a
hardware boundary and marked non-extractable cannot be wrapped this way; moving it requires the
vendor's own cloning or backup procedure. A key the ceremony generated is wrapped only if its
policy allows it; see [Key extractability policy](#key-extractability-policy).

### Recipient pinning

`expect_recipient` is the SHA-256 of the recipient public key's SPKI DER, written as
`sha256:<64 hex digits>` and obtained out of band. The step refuses to run if the supplied key
does not match.

Without `expect_recipient`, the transcript records whichever key was present, but nothing in the
ceremony corroborates that it belongs to the intended recipient. A key wrapped to the wrong
recipient cannot be unwrapped again, so the check has no useful retry: the step fails and the run
stops.

### Choosing a scheme

`scheme` names the container. The default, `CMS-AES-256-GCM`, suits most ceremonies.

| Scheme | Output | Use when |
|---|---|---|
| `CMS-AES-256-GCM` | CMS `AuthEnvelopedData` DER | Archived blobs or recipients that read CMS; public-key or symmetric wrapping keys; default |
| `RSA-AES-KEY-WRAP-SHA256` | raw bytes | The blob is imported by a cloud KMS or another HSM |
| `RSA-OAEP-SHA256` | raw bytes | A small payload and a recipient that accepts bare RSA-OAEP |
| `AES-128-KWP`, `AES-256-KWP` | raw bytes | A symmetric wrapping key and a recipient that requires exactly RFC 5649 bytes |
| `AES-128-KW`, `AES-256-KW` | raw bytes | A symmetric wrapping key and a recipient that requires RFC 3394 bytes |

The choice depends on where the blob is going, not on strength. The recipient key determines what
happens inside a scheme; see [What the transcript records](#what-the-transcript-records). A key
pair held by the backend is named by its fingerprint. For other recipient identifiers, see
[CMS container](data-encryption.md#cms-container).

`RSA-OAEP-SHA256` carries at most `k - 2*hLen - 2` bytes: 190 under RSA-2048 and 446 under
RSA-4096. That fits a symmetric key or an EC private key, but never an RSA private key. The step
refuses an oversized pair with a message naming the ceiling.
`RSA-AES-KEY-WRAP-SHA256` exists for that reason and has no ceiling: it puts an ephemeral AES key
under RSA-OAEP and the payload under AES-KWP, which is the shape every cloud KMS import expects.

Both RSA schemes require an RSA recipient. The wrapped key is always PKCS#8 `PrivateKeyInfo`, as
specified by PKCS#11 and accepted by KMS import.

### Wrapping under a key-encryption key

`generate_key` produces an AES key when `algorithm` names one. That key can only be a wrapping
key: it has no public half and never appears as `recipient`.

```yaml
make_kek:
  action: generate_key
  backend: openssl
  with:
    algorithm: AES-256
  creates: kek

wrap_under_kek:
  action: wrap_key
  backend: openssl
  reads:
    key_to_wrap: ${artifact.ca_key}
    wrapping_key: ${artifact.kek}
  creates: wrapped_ca_key
```

The default CMS container also accepts a symmetric key. CMS is preferred over the raw symmetric
schemes because it is the only symmetric option whose artifact carries its own algorithm
identifiers for `rite verify` to re-derive. A CMS wrap needs a 256-bit key because the
key-encryption algorithm is fixed at `id-aes256-wrap`. For the `KEKRecipientInfo` and the
`openssl cms -decrypt` command, see [CMS container](data-encryption.md#cms-container).

The raw mechanisms are for a recipient that requires exactly those bytes, such as an HSM or cloud
KMS import path:

```yaml
wrap_with_raw_scheme:
  action: wrap_key
  backend: openssl
  reads:
    key_to_wrap: ${artifact.ca_key}
    wrapping_key: ${artifact.kek}
  with:
    scheme: AES-256-KWP
  creates: wrapped_ca_key
```

The raw schemes name the KEK size because the RFC 3394 and RFC 5649 object identifiers are
per-size, and the output carries neither identifier. A ceremony that requires a 256-bit KEK says
so, and a KEK of the other size is refused. Prefer `KWP` (RFC 5649) over `KW` (RFC 3394):
`KW` accepts only a payload that is a multiple of 8 bytes and at least 16 bytes, which a PKCS#8
private key is not.

A symmetric key is recorded by a key check value rather than by a fingerprint: AES-CMAC over a
zero block, taking the leftmost 3 bytes, as `cmac-aes:763cbc`. An HSM displays this value, so the
transcript records what the room checked. A ceremony reads it back with
`${artifact.kek.kcv | hex}`.

A CMS wrap puts that value in `kekid.keyIdentifier`, naming the key for the blob.
`rite verify` matches it against the step that generated the key, without either side holding the
key.

### Post-quantum recipients

An ML-KEM-768 key can be a recipient wherever an RSA or EC key can, with no change to the step.
This matters most when the wrapped blob is archived: a blob copied off the media can be held until
a quantum computer can open it, so the recipient key has to resist attack for as long as the
archive lasts. See the [post-quantum recipient example](https://github.com/rite-ly/rite/blob/main/examples/pki/root_ca_post_quantum.rite.yaml).

Not every key type can receive a wrap. Ed25519 and ML-DSA sign and do not encapsulate, so wrapping
to one is refused with a message saying so rather than an error from inside OpenSSL.

Generating or wrapping to an ML-KEM key needs OpenSSL 3.6 or newer. CMS carries an ML-KEM
recipient in a `KEMRecipientInfo` (RFC 9629), which OpenSSL 3.5 does not implement. Where the
ceremony generates the key, `rite check` warns and `rite run` refuses before the ceremony starts
on a build against OpenSSL 3.5. Where the recipient arrives as a public key from outside, its
algorithm is unknown until the step runs, so such a build refuses it there instead. The release
binaries and container image bundle OpenSSL 3.6.

## `unwrap_key`

`unwrap_key` decrypts a wrapped key and imports it into the backend.

- **Reads:** `unwrapping_key`, a key held by the backend; `wrapped_data`, a wrapped key.
- **Parameters:** `algorithm`, the recovered key's algorithm, required for a symmetric key;
  `expect_key`, its `sha256:` fingerprint or `cmac-aes:` check value; `label`, by default
  `unwrapped-key`; `policy`, what the recovered key may do (see
  [Key extractability policy](#key-extractability-policy)).
- **Creates:** a key held by the backend.
- **Backends:** OpenSSL. PIV and YubiKey cannot import a key.
- **Transcript:** a `backend_operation` fact, public: the scheme, the unwrapping key and wrapped
  artifact by name, the wrapped artifact's digest, the label, the declared algorithm, `expect_key`,
  and policy, and the recovered key's ID, algorithm, and fingerprint or check value.

```yaml
restore_kek:
  action: unwrap_key
  backend: openssl
  reads:
    unwrapping_key: ${artifact.transport_key}
    wrapped_data: ${artifact.wrapped_kek}
  with:
    algorithm: AES-256
    expect_key: "cmac-aes:763cbc"
    label: "restored-kek"
  creates: kek
```

A wrapped key carries no description of what it is. A 32-byte secret and any other 32 bytes are
the same bytes, so the receiving ceremony declares what it restores, as it declares `policy`.
`algorithm` is optional for a key pair, which identifies itself once its DER parses. When
supplied, the algorithm is checked against the recovered key. A mismatch fails the step instead of
importing a key the ceremony did not mean to restore.

`expect_key` identifies the key as the transcript does: a `sha256:` fingerprint for a key pair or
a `cmac-aes:` check value for a symmetric key. This is usually the value recorded by the origin
ceremony's `generate_key` step.

A key wrapped outside the ceremony arrives as a material declared `wrapped_key`. `unwrap_key`
reads it like a key wrapped by a step:

```yaml
materials:
  wrapped_kek:
    type: wrapped_key
    path: "media/kek.p7m"
```

The material must be a CMS container. For the container forms `decrypt_data` opens from a file,
see
[Decrypting CMS files from other tools](data-encryption.md#decrypting-cms-files-from-other-tools).
The run refuses a file that is not a container when it loads materials, before step 1. Raw schemes,
including RSA-OAEP and AES key wrap, carry nothing a reader could identify them by, so they can be
read only from the step that wrapped them.

The declared algorithm also selects the default `policy` usages: sign and verify for a key pair,
and wrap and unwrap for a symmetric key, as at generation. `extractable` defaults to `true` either
way because the backend has just held the key in the clear. Claiming that the key is
non-extractable would be a claim the run cannot support.

## `import_key`

`import_key` installs bytes in the backend as a key of a named algorithm: `unwrap_key` without the
decryption.

- **Reads:** `key_material`, a private key file, a secret, or bytes; `passphrase`, a secret, for an
  encrypted private key.
- **Parameters:** `algorithm`, required; `expect_key`, as for `unwrap_key`; `label`, by default
  `imported-key`; `policy`, as for `unwrap_key`.
- **Creates:** a key held by the backend.
- **Backends:** OpenSSL. PIV and YubiKey cannot import a key.
- **Transcript:** a `backend_operation` fact, public: the material and passphrase artifacts by
  name, the declared algorithm, label, `expect_key`, and policy, and the imported key's ID,
  algorithm, and fingerprint or check value. Nothing about the passphrase's value.

```yaml
import_kek:
  action: import_key
  backend: openssl
  reads:
    key_material: ${artifact.kek_component}
  with:
    algorithm: AES-256
    label: "transport-kek"
    expect_key: "cmac-aes:d0cd55"
    policy:
      usages: [wrap, unwrap]
  creates: transport_kek
```

The bytes can come from a material carried into the room or an artifact an earlier step produced.
`algorithm` is required here, while `unwrap_key` lets it be omitted for a key pair: a wrapped
artifact carries a description, but plain bytes do not. `algorithm` also selects how the material
is read: as the key itself for a symmetric algorithm and as a private key for every other
algorithm. The step checks the declared algorithm against the material and fails if they disagree.

A private key is read as PEM or DER. PEM announces itself in its first line and is what `openssl`
writes by default. Its file is declared `private_key`; raw bytes of a symmetric key are declared
`secret` or `bytes`. Text is refused because it is shown and recorded. An encrypted key, in PEM or
PKCS#8 DER, is opened with the secret held under `passphrase` in `reads`, typed with `enter_secret`
or read from a file declared `secret`. See [`enter_secret`](manual-entry.md#enter_secret). Without
a passphrase the step refuses the key by name, and it also refuses a passphrase supplied for a key
that is not encrypted.

`expect_key` matters more for `import_key` than for `unwrap_key`: it is the only evidence the
ceremony has about material it did not produce, so a ceremony that knows the check value should
state it.

A public key needs none of this. It is read where it is used, from a material or any artifact
holding its bytes, and never enters a backend because nothing holds it and it is not secret.

`rite verify` distinguishes a key imported this way from one the ceremony generated. A wrap
addressed to an imported key reports `addressed to a key imported into this ceremony`. This says
the blob can be opened here, but not where the key came from. That is outside the bundle; an
attestation covers it.

## Key extractability policy

Both wrap paths ask the backend for the target key, so a key that may not leave cannot be wrapped.
The key's permitted operations are declared where it is generated:

```yaml
generate_backup_key:
  action: generate_key
  backend: openssl
  with:
    algorithm: ECDSA-P256
    policy:
      extractable: true        # required before any wrap_key step
      usages: [sign, verify]   # PKCS#11 vocabulary, not the X.509 profile
  creates: backup_keypair
```

The default policy is restrictive: a persistent, sensitive, non-extractable key that may sign and
verify. A ceremony that wraps a key it generated must set `extractable: true`. A key used as a
local `wrapping_key` needs `usages: [wrap, unwrap]`. Omitting either is refused before the wrap,
with a message naming the step to change.

These are PKCS#11 attributes: they specify what the token permits. They differ from the X.509
`KeyUsage` extension in a certificate, which comes from `profile` on `issue_certificate`.
`key_usage` is not a parameter of `generate_key`; `rite check` rejects it as an unknown
parameter.

Enforcement depends on who holds the key. A token enforces the whole policy because each field is
an attribute set on the key. The software backend has no token, so it enforces the two fields that
describe operations it performs: `extractable` gates both wrap paths, and `usages` gates signing,
wrapping, unwrapping, and key agreement. An EC recipient key needs `usages: [derive]` to open what
`wrap_key` sealed to it; an RSA recipient key needs `usages: [unwrap]`. `persistent`, `sensitive`,
and `wrap_with_trusted_only` describe a token that is not present, so the software backend records
them in the transcript but does nothing more.

`unwrap_key` and `import_key` take the same `policy` block for the key they install. Nothing in a
wrapped key says what it may do, so the receiving ceremony declares its policy. Without one, an
unwrapped key may sign, verify, and be wrapped again. A key restored to serve as a `wrapping_key`
needs `usages: [wrap, unwrap]`.

A backend that cannot honor a policy must refuse it rather than ignore it. A PIV key, for example,
is non-extractable by hardware design, so asking for `extractable: true` is an error, not a silent
downgrade.

## What the transcript records

For a CMS wrap, the ceremony does not select the algorithms. The recipient key determines which
encapsulation the scheme takes:

- An RSA recipient takes key transport under RSAES-OAEP with SHA-256.
- A P-256 or P-384 recipient takes the RFC 5753 key agreement, with the X9.63 KDF over SHA-256 or
  SHA-384 and `id-aes256-wrap`.
- An ML-KEM recipient takes the RFC 9629 `KEMRecipientInfo` path.

The RSA and EC forms are the ones `encrypt_data` writes; it does not take an ML-KEM recipient.
Because the ceremony does not choose among them, the wrap fact records what the produced artifact
says was done, read back from its DER: the `RecipientInfo` variant and every algorithm identifier
the structure names, under `wrap`.

A raw mechanism has nothing to read back. Its output is bare ciphertext with no algorithm
identifiers, so the recorded algorithms are what the backend invoked rather than values
re-derived from the output. The scheme name tells a verifier which case applies.

Three fingerprints tie the record together: the key that went in, the recipient it went to (in
its own fact), and, on unwrap, the key that came out.

## What `rite verify` checks

`rite verify` reads each wrapped artifact in a run directory and compares it with the transcript:

- The recorded algorithms against those in the DER
- The recipient named by the blob against the name in the recipient fact
- The key consumed by a wrap against a key generated in the same ceremony

A wrap whose artifact is not in the directory is reported as unchecked, not verified.

A raw-mechanism wrap is reported as `recorded`, which is neither checked nor unchecked. The first
two checks have nothing to run against, so the report states that the algorithms are as invoked
rather than re-derived. This cannot be mistaken for a checked wrap or a CMS blob that failed to
parse. The third check still applies because it compares two transcript facts and does not touch
the blob.

The bundle cannot establish that the recipient can open the result or that the recipient is who
the ceremony believed. Both are human assumptions and need human evidence: an attestation step
naming the fingerprint, and an `expect_recipient` value obtained from somewhere other than the key
itself.
