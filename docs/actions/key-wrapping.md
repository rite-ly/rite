# Key wrapping

Key wrapping encrypts a private key so it can leave the machine that holds it, then installs it in
a backend at its destination. These actions concern custody: who can use the key. For bytes that
are not a key, see [Data encryption](data-encryption.md).

- [`wrap_key`](#wrap_key) encrypts a key held by a backend, under a key-encryption key or to a
  recipient's public key.
- [`unwrap_key`](#unwrap_key) decrypts a wrapped key and imports it into a backend.
- [`import_key`](#import_key) installs a key from plain bytes, without decryption.

## `wrap_key`

`wrap_key` encrypts a key held by the backend so it can be stored or sent elsewhere.

- **Reads:** `key_to_wrap`, a key held by the backend; exactly one of:
  - `wrapping_key`, a key held by the same backend.
  - `recipient`, a public key or certificate.
- **Parameters:** `scheme`, the container, by default `CMS-AES-256-GCM`; `expect_recipient`, the
  recipient's `sha256:` fingerprint, with `recipient` only.
- **Creates:** a wrapped key.
- **Backends:** OpenSSL, and PKCS#11 with a raw scheme (see [On a PKCS#11
  token](#on-a-pkcs11-token)). PIV and YubiKey cannot wrap because the card never releases a key.
- **Transcript:**
  - A public `backend_operation` fact recording the scheme, key and wrapping key by name, the path
    taken, the input key's fingerprint or check value, the wrapped artifact's digest, and the
    container's algorithms read back from it.
  - With `recipient`, a restricted `wrap_recipient_recorded` fact recording the recipient's
    fingerprint, whether the ceremony declared it, and the name the container gives it.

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

The input a step reads selects the path. `wrapping_key` wraps the key under another key held by
the backend. The ceremony then keeps the means to unwrap it. `recipient` wraps the key to a public
key held elsewhere. Only the holder of its private key can open the result. The ceremony
definition and transcript show which path the step takes.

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

Name exactly one of these inputs. `rite check` rejects a step that names neither or both because
the path would be undetermined.

The OpenSSL backend encrypts the key's DER, so it holds the plaintext private key in process
memory. This suits software keys. A PKCS#11 token wraps inside the token, and the key never reaches
the host. Neither wraps a key made as non-extractable: moving such a key requires the vendor's own
cloning or backup procedure. A ceremony can wrap a key it generated only if the key's policy allows
it; see [Key policy](#key-policy).

### On a PKCS#11 token

Set `scheme` to a raw scheme, one whose output is raw bytes (see
[Choosing a scheme](#choosing-a-scheme)). `rite check` refuses the default, a CMS container, because
Rite could write it only with the key in plaintext on the host.

- `AES-128-KWP`, `AES-256-KWP`, `AES-128-KW`, and `AES-256-KW` wrap under an AES key held by the
  token. The `KW` schemes wrap only AES keys.
- `RSA-AES-KEY-WRAP-SHA256` and `RSA-OAEP-SHA256` wrap to an RSA key held by the token or to a
  `recipient`. On a token, `RSA-OAEP-SHA256` wraps only AES keys.

`rite check` refuses a scheme that wraps only AES keys when the step wraps a private key.

```yaml
back_up_signing_key:
  action: wrap_key
  backend: hsm
  reads:
    key_to_wrap: ${artifact.signing_key}
    wrapping_key: ${artifact.kek}
  with:
    scheme: AES-256-KWP
  creates: signing_key_backup
```

A token does not open a CMS container either. `rite check` refuses to unwrap one on a token.

The `KWP` schemes need the PKCS#11 mechanism `CKM_AES_KEY_WRAP_PAD`. Some tokens pad as RFC 5649
requires under that name, and others use an older, incompatible padding. Before it uses the mechanism,
Rite checks the token against a test vector of RFC 5649. The step fails if the output differs. Not
every token supports every raw scheme; see
[What a token supports](../backends/overview.md#what-a-token-supports).

### Recipient pinning

`expect_recipient` is the SHA-256 of the recipient public key's SPKI DER. Write it as
`sha256:<64 hex digits>` and obtain it out of band. The step refuses to run if the supplied key
does not match.

Without `expect_recipient`, the transcript records the key that was present, but the ceremony
does not corroborate that it belongs to the intended recipient. A key wrapped to the wrong
recipient cannot be unwrapped again. The check has no useful retry, so the step fails and the run
stops.

### Choosing a scheme

`scheme` names the container. The default, `CMS-AES-256-GCM`, suits most ceremonies.

| Scheme | Output | Use when |
|---|---|---|
| `CMS-AES-256-GCM` | CMS `AuthEnvelopedData` DER | Archived blobs or recipients that read CMS; public-key or symmetric wrapping keys; default |
| `RSA-AES-KEY-WRAP-SHA256` | raw bytes | The blob is imported by a cloud KMS or another HSM |
| `RSA-OAEP-SHA256` | raw bytes | A small payload and a recipient that accepts bare RSA-OAEP |
| `AES-128-KWP`, `AES-256-KWP` | raw bytes | A symmetric wrapping key and a recipient that requires exactly RFC 5649 bytes |
| `AES-128-KW`, `AES-256-KW` | raw bytes | A symmetric wrapping key and a recipient that requires exactly RFC 3394 bytes |

Choose a scheme based on where the blob is going, not on strength. The recipient key determines
what happens inside a scheme; see [What the transcript records](#what-the-transcript-records).
A key pair held by the backend is named by its fingerprint. For other recipient identifiers, see
[CMS container](data-encryption.md#cms-container).

`RSA-OAEP-SHA256` carries at most `k - 2*hLen - 2` bytes: 190 under RSA-2048 and 446 under
RSA-4096. That limit fits a symmetric key or an EC private key, but not an RSA private key. The
step refuses an oversized pair and reports the ceiling. `RSA-AES-KEY-WRAP-SHA256` has no such
ceiling. It puts an ephemeral AES key under RSA-OAEP and the payload under AES-KWP. This is the
shape every cloud KMS import expects.

Both RSA schemes require an RSA recipient. The wrapped key is always PKCS#8 `PrivateKeyInfo`, as
specified by PKCS#11 and accepted by KMS import.

### Wrapping under a key-encryption key

A key-encryption key (KEK) is an AES key held by the backend. Generate one with `generate_key`
(for example, `algorithm: AES-256`; see [Key generation](key-generation.md)), restore one with
`unwrap_key`, or install one with `import_key`. A KEK has no public half. Use it as `wrapping_key`,
not as `recipient`.

The default CMS container also accepts a symmetric key. CMS is preferred over the raw symmetric
schemes because it is the only symmetric option whose artifact carries its own algorithm
identifiers for `rite verify` to re-derive. A CMS wrap needs a 256-bit key because the
key-encryption algorithm is fixed at `id-aes256-wrap`. For the `KEKRecipientInfo` and the
`openssl cms -decrypt` command, see [CMS container](data-encryption.md#cms-container).

Use the raw mechanisms when a recipient requires exactly those bytes, such as an HSM or cloud KMS
import path:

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

The raw schemes name the KEK size because the RFC 3394 and RFC 5649 object identifiers are per-size.
The output carries neither identifier. The scheme a step names is the KEK size it requires, and the
step refuses a KEK of the other size. Prefer `KWP` (RFC 5649) over `KW` (RFC 3394). `KW` accepts
only a payload that is a multiple of 8 bytes and at least 16 bytes, which a PKCS#8 private key is
not.

The transcript identifies a symmetric key by a key check value rather than a fingerprint. The
value is AES-CMAC over a zero block, taking the leftmost 3 bytes, as `cmac-aes:763cbc`. An HSM
displays this value, so the transcript records what the room checked. Read it back in a ceremony
with `${artifact.kek.kcv | hex}`.

A CMS wrap puts that value in `kekid.keyIdentifier`, which names the key for the blob.
`rite verify` matches it against the step that generated the key, without either side holding the
key.

### Post-quantum recipients

An ML-KEM-768 key can be a recipient wherever an RSA or EC key can, with no change to the step. This
matters most when the wrapped blob is archived. Someone can copy the blob off the media and hold it
until a quantum computer can open it. The recipient key therefore has to resist attack for as long
as the archive lasts. See the [post-quantum recipient
example](https://github.com/rite-ly/rite/blob/main/examples/pki/root_ca_post_quantum.rite.yaml).

Not every key type can receive a wrap. Ed25519 and ML-DSA sign but do not encapsulate. The step
rejects either key with a message that explains why, rather than an error from inside OpenSSL.

Wrapping to an ML-KEM key requires OpenSSL 3.6 or later, even when a token holds the key. See
[OpenSSL](../backends/openssl.md#openssl-version). CMS carries an ML-KEM recipient in a
`KEMRecipientInfo` (RFC 9629), which OpenSSL 3.5 does not implement. A build against OpenSSL 3.5
refuses the wrap:

- When a step of the ceremony generates the ML-KEM key, `rite check` warns and `rite run` refuses
  before the first step.
- When the recipient is an external public key, its algorithm is unknown until the step runs. The
  step then fails.

## `unwrap_key`

`unwrap_key` decrypts a wrapped key and imports it into the backend.

- **Reads:** `unwrapping_key`, a key held by the backend; `wrapped_data`, a wrapped key.
- **Parameters:**
  - `algorithm`, the recovered key's algorithm, required for a symmetric key or an ML-KEM
    key, and on a PKCS#11 token.
  - `expect_key`, its `sha256:` fingerprint or `cmac-aes:` check value.
  - `label`, by default `unwrapped-key`. A PKCS#11 token requires it.
  - `policy`, what the recovered key may do (see [Key policy](#key-policy)).
- **Creates:** a key held by the backend.
- **Backends:** OpenSSL and PKCS#11. PIV and YubiKey cannot import a key.
- **Transcript:** a public `backend_operation` fact recording:
  - The scheme, unwrapping key and wrapped artifact by name, the wrapped artifact's digest, and the
    label.
  - The declared algorithm, `expect_key`, and policy.
  - The recovered key's ID, algorithm, and fingerprint or check value.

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

A wrapped key carries no description of what it is. A 32-byte secret and any other 32 bytes are the
same bytes. The receiving ceremony therefore declares what it restores, as well as its `policy`.

On OpenSSL, a key pair identifies itself once its DER parses. `algorithm` is therefore optional for
a key pair, except an ML-KEM one, whose default usages differ. On a PKCS#11 token, `algorithm` is
always required. When supplied, the step checks the algorithm against the recovered key. A mismatch
fails the step instead of importing a key the ceremony did not mean to restore.

A PKCS#11 token unwraps the key inside the token. It then reports the public key of an RSA key, but
usually not of another key pair. Without the public key, the transcript names the key only by its
label, and Rite cannot check `expect_key`. The step fails if `expect_key` is set.

`expect_key` is the key identity the ceremony author declares for the step to check. It is a
`sha256:` fingerprint for a key pair or a `cmac-aes:` check value for an AES key. The origin
ceremony usually records this value at `generate_key`. A mismatch fails the step.

A fingerprint identifies one key pair. A check value is 3 bytes. A computer finds another AES key
with the same check value in seconds. A check value detects a mistake, not a substitution. Here, a
substitution is another AES key chosen to have the same check value.

To detect a substituted wrapped file, compare its SHA-256 digest before `unwrap_key`:

```yaml
check_wrapped_kek:
  action: check_value
  with:
    actual: "sha256:${artifact.wrapped_kek | sha256 | hex}"
    expected: "sha256:3bc2e6bc7d3d447fe61baf0162a35cccc71c01ecf93d732d34fcfc9b3af1b10d"
    message: "Digest of the wrapped KEK"
```

The origin ceremony's `wrap_key` step records this digest as `wrapped_key_fingerprint`. Get the
expected digest from a source other than the file's supplier. Wrapping the same key again changes
the digest with every scheme except the AES key wrap schemes.

### Keys wrapped before the ceremony

A key wrapped outside the ceremony arrives as a material declared `wrapped_key`. `unwrap_key` reads
it like a key wrapped by a step:

```yaml
materials:
  wrapped_kek:
    type: wrapped_key
    scheme: CMS-AES-256-GCM
    path: "media/kek.p7m"
```

The material describes the file, and the step describes the key. `scheme` is required, and takes the
names under [Choosing a scheme](#choosing-a-scheme). The algorithm, label, policy, and `expect_key`
of the recovered key are parameters of the step. A key that a step wrapped already has its scheme.

Rite checks the file against `scheme` when it loads the materials, before step 1:

- With `CMS-AES-256-GCM`, the file must be a CMS container that names its own algorithms. For the
  container forms Rite reads, see
  [Decrypting CMS files from other tools](data-encryption.md#decrypting-cms-files-from-other-tools).
- With a raw scheme, the file says nothing about itself. Rite refuses a CMS container and a length the
  scheme cannot write. Any other wrong `scheme` makes the unwrap fail.

`rite check` refuses an unwrapping key that the scheme does not run under, such as an AES-128 key for
`AES-256-KWP`.

### Restoring a backup in a later ceremony

The key that unwraps the backup is often on the token already. Declare it as a `backend_key`
material, and set `expect_key` to the check value that the first ceremony recorded:

```yaml
materials:
  backup_kek:
    type: backend_key
    backend: hsm
    id: "backup-kek-2026"
    algorithm: AES-256
    expect_key: "cmac-aes:763cbc"
  root_ca_backup:
    type: wrapped_key
    scheme: AES-256-KWP
    path: "media/root-ca.bin"
  root_ca_cert:
    type: certificate
    path: "media/root-ca.pem"
  challenge:
    type: bytes
    path: "media/challenge.bin"
```

```yaml
restore_root_ca:
  action: unwrap_key
  backend: hsm
  reads:
    unwrapping_key: ${artifact.backup_kek}
    wrapped_data: ${artifact.root_ca_backup}
  with:
    algorithm: ECDSA-P384
    label: "root-ca-2026"
  creates: root_ca
sign_challenge:
  action: sign_data
  backend: hsm
  reads:
    key: ${artifact.root_ca}
    data: ${artifact.challenge}
  creates: challenge_signature
prove_root_ca:
  action: verify_signature
  reads:
    key: ${artifact.root_ca_cert}
    data: ${artifact.challenge}
    signature: ${artifact.challenge_signature}
```

The last two steps show that the restored key is the CA's key. They are needed for a key pair other
than RSA, because the token does not report its public key and Rite cannot check `expect_key`.

A dry run cannot rehearse these steps. The mock holds a different AES key, which does not match
`expect_key` and does not open the file.

## `import_key`

`import_key` installs bytes in the backend as a key of a named algorithm. It is `unwrap_key`
without the decryption.

- **Reads:** `key_material`, a private key file, a secret, or bytes; `passphrase`, a secret, for an
  encrypted private key.
- **Parameters:**
  - `algorithm`, required.
  - `expect_key`, as for `unwrap_key`.
  - `label`, by default `imported-key`. A PKCS#11 token requires it.
  - `policy`, as for `unwrap_key`.
- **Creates:** a key held by the backend.
- **Backends:** OpenSSL, and PKCS#11 for an AES key. PIV and YubiKey cannot import a key.
- **Transcript:** a public `backend_operation` fact recording:
  - The material and passphrase artifacts by name.
  - The declared algorithm, label, `expect_key`, and policy.
  - The imported key's ID, algorithm, and fingerprint or check value. The passphrase's value is not
    recorded.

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

The bytes can come from a material brought into the room or an artifact an earlier step produced.
`algorithm` is required here. `unwrap_key` can omit it for a key pair because a wrapped artifact
carries a description, while plain bytes do not. `algorithm` also selects how the step reads the
material: as the key itself for a symmetric algorithm and as a private key for every other
algorithm. The step checks the declared algorithm against the material and fails if they disagree.

A private key is read as PEM or DER. PEM announces itself in its first line, and OpenSSL writes
PEM by default. Declare its file as `private_key`. Declare raw bytes of a symmetric key as `secret`
or `bytes`. The step rejects text because it is shown and recorded. To open an encrypted key in
PEM or PKCS#8 DER, provide the secret under `passphrase` in `reads`. Enter the secret with
`enter_secret` or read it from a file declared `secret`. See
[`enter_secret`](manual-entry.md#enter_secret). Without a passphrase, the step rejects the key by
name. The step also rejects a passphrase supplied for a key that is not encrypted.

`expect_key` matters more for `import_key` than for `unwrap_key`. Plain bytes provide no other
evidence of which key they contain. State the check value when the ceremony knows it. For a
symmetric key, a check value detects a mistake, not a substitution. Whoever carries an unwrapped key
can read it and replace it.

A public key needs none of this. Read it where it is used, from a material or any artifact holding
its bytes. A public key never enters a backend because nothing holds it and it is not secret.

`rite verify` distinguishes a key imported this way from one the ceremony generated. A wrap
addressed to an imported key reports `addressed to a key imported into this ceremony`. This says
the blob can be opened here, but not where the key came from. That information is outside the
bundle; an attestation covers it.

## Key policy

Both wrapping paths, `wrapping_key` and `recipient`, export the target key from the backend. A
non-extractable key cannot be wrapped. Set `extractable: true` on a generated key. Set
`usages: [wrap, unwrap]` on a local `wrapping_key`. If either requirement is unmet, `wrap_key`
fails before wrapping and names the step whose policy must change. See
[Key generation](key-generation.md#key-policy) for the policy fields and backend enforcement.

`unwrap_key` and `import_key` take the same `policy` block for the key they install, except for
`authentication` and `presence`. A wrapped key and plain key bytes carry no policy information.
Declare the key's policy in the receiving ceremony. The algorithm selects the default `usages`,
as it does for `generate_key`: `sign` for a key pair, `decapsulate` for an ML-KEM key pair, and
`wrap` and `unwrap` for an AES key.
On OpenSSL, `extractable` defaults to `true` because the backend has just held the key in plaintext.
The run cannot support a claim that the key is non-extractable. On a PKCS#11 token, `extractable`
defaults to `false`, as it does for `generate_key`. Set it to `true` to wrap the key again.

## What the transcript records

For a CMS wrap, the ceremony does not select the algorithms. The recipient key determines which
encapsulation the scheme takes:

- An RSA recipient takes key transport under RSAES-OAEP with SHA-256.
- A P-256 or P-384 recipient takes the RFC 5753 key agreement, with the X9.63 KDF over SHA-256 or
  SHA-384 and `id-aes256-wrap`.
- An ML-KEM recipient takes the RFC 9629 `KEMRecipientInfo` path.

The RSA and EC forms are the ones `encrypt_data` writes. That action does not take an ML-KEM
recipient. The ceremony does not choose among these forms, so the wrap fact records what the
produced artifact says was done, read back from its DER: the `RecipientInfo` variant and every
algorithm identifier the structure names, under `wrap`.

A raw mechanism has nothing to read back. Its output is bare ciphertext with no algorithm
identifiers. The recorded algorithms are therefore what the backend invoked, not values
re-derived from the output. The scheme name tells a verifier which case applies.

Three fingerprints tie the record together: the key that went in, the recipient it went to (in
its own fact), and, on unwrap, the key that came out.

## What `rite verify` checks

`rite verify` reads each wrapped artifact in a run directory and compares it with the transcript:

- The recorded algorithms against those in the DER.
- The recipient named by the blob against the name in the recipient fact.
- The key consumed by a wrap against a key generated in the same ceremony.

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
