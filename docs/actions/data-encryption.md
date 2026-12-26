# Data encryption

`encrypt_data` encrypts bytes for storage on media without dedicated protection.
`decrypt_data` decrypts them again. Neither action handles key custody; see
[Key wrapping](key-wrapping.md).

The two action families write the same container, but their claims differ. Wrapping says a key
left a backend under protection, and the transcript's custody language follows from that.
Encrypted data says only that the bytes are unreadable without the key they are addressed to.

## `encrypt_data`

`encrypt_data` encrypts bytes to a key held by the backend or to a recipient's public key.

- **Reads:** `data`, any artifact that resolves to bytes, or one share; exactly one of:
  - `encryption_key`, a 256-bit symmetric key held by the backend.
  - `recipient`, a public key or certificate.
- **Parameters:** `scheme`, the container, whose only value and default is `CMS-AES-256-GCM`;
  `expect_recipient`, the recipient's `sha256:` fingerprint, with `recipient` only.
- **Creates:** encrypted data.
- **Backends:** OpenSSL and PKCS#11. To encrypt under `encryption_key`, a PKCS#11 token needs the
  `CKM_AES_KEY_WRAP` mechanism (see
  [What a token supports](../backends/overview.md#what-a-token-supports)). When the step encrypts to
  a `recipient`, the token only supplies random bytes.
- **Transcript:**
  - A public `backend_operation` fact recording the scheme, the data artifact by name (and which
    share, for a share), the encryption key by name and check value, the encrypted artifact's
    digest, and the container's algorithms read back from it.
  - With `recipient`, a restricted `wrap_recipient_recorded` fact, as for `wrap_key`.

```yaml
seal_runbook:
  action: encrypt_data
  backend: openssl
  reads:
    data: ${artifact.runbook}
    encryption_key: ${artifact.archive_key}
  creates: sealed_runbook
```

`data` can be a material brought into the room, a document an earlier step produced, or the
output of another decrypt. `scheme` takes one value. Write it in a ceremony only when the choice
should be visible in the printed script.

`encrypt_data` does not accept an ML-KEM `recipient`. Instead, generate an AES-256 key with
`extractable: true` on the OpenSSL backend and encrypt the data with it as `encryption_key`. Then
wrap that key to the ML-KEM key with [`wrap_key`](key-wrapping.md#wrap_key).

### Envelope encryption

`encryption_key` never touches the content. The backend creates a fresh content-encryption key
for each message and a copy of that key that only the named key can open. It encrypts the content
under the fresh key and puts the copy in the container.

These devices offer envelope encryption. Direct encryption is limited: a cloud KMS caps it at a
few kilobytes by design, a TPM takes a kilobyte per call over a slow bus, and a smart card is
slower still for bulk data. Each offers envelope encryption, so a ceremony written for a software
backend runs unchanged when the key moves to a device.

Create the key with `generate_key` or install one with `import_key`:

```yaml
generate_archive_key:
  action: generate_key
  backend: openssl
  with:
    algorithm: AES-256
    policy:
      usages: [wrap, unwrap]
  creates: archive_key
```

The `wrap` and `unwrap` usages are required because protecting a content-encryption key is a
wrap. The step rejects a key without them by name.

For a symmetric key, write the check value on the envelope:

```yaml
read_back_archive_key:
  action: oral_readback
  reads:
    value: ${artifact.archive_key.kcv}
  with:
    format: hex
```

For symmetric-key check values, see
[Wrapping under a key-encryption key](key-wrapping.md#wrapping-under-a-key-encryption-key).

### Encrypting to a public key

Use `recipient` in place of `encryption_key` to address content to a public key whose private
half is held elsewhere, as with `wrap_key`:

```yaml
seal_runbook_for_custodian:
  action: encrypt_data
  backend: openssl
  reads:
    data: ${artifact.runbook}
    recipient: ${artifact.custodian_public_key}
  with:
    expect_recipient: "sha256:3b9c..."
  creates: sealed_runbook
```

`encrypt_data` takes an RSA-2048, RSA-4096, P-256, or P-384 key. Supply a key or certificate
produced by an earlier step, or DER or PEM bytes in a material. An EC key's point must be
uncompressed. The step's backend supplies the random bytes for the content-encryption key and,
for an EC recipient, the ephemeral private key. No key held by the backend is involved.

- An RSA key protects the content-encryption key with RSAES-OAEP over SHA-256.
- An EC key protects it with ECDH, the X9.63 KDF, and AES key wrap. The step creates a fresh
  ephemeral key pair on the recipient's curve for this container. The KDF derives a 256-bit
  wrapping key from the agreed secret, and AES key wrap protects the content-encryption key.

If the ceremony holds the recipient's private key and decrypts the container, an EC key needs the
`derive` usage and an RSA key needs `unwrap`.

`expect_recipient` is the recipient's `sha256:` fingerprint. Write it into the definition before
the ceremony. The step compares the received key with it and refuses to run on a mismatch.
Content sealed to the wrong key is readable by that key's holder, not by anyone the ceremony
intended. Without `expect_recipient`, the transcript records whichever key arrived.

The holder decrypts the result with `decrypt_data` and the private key in a backend, or with
`openssl cms -decrypt -inkey`. Nothing in the ceremony shows that the holder can decrypt it.

## `decrypt_data`

`decrypt_data` decrypts a CMS container with a key held by the backend.

- **Reads:** `encrypted_data`, encrypted data or bytes holding a container sealed elsewhere;
  `decryption_key`, a key held by the backend.
- **Parameters:** none.
- **Creates:** a secret, the decrypted data.
- **Backends:** OpenSSL and PKCS#11; PIV and YubiKey for a public-key recipient. For the container
  forms each one opens, see
  [Decrypting CMS files from other tools](#decrypting-cms-files-from-other-tools).
- **Transcript:** a public `backend_operation` fact recording:
  - The scheme.
  - The encrypted artifact by name and digest.
  - The decryption key by name and check value or fingerprint.

```yaml
open_sealed_runbook:
  action: decrypt_data
  backend: openssl
  reads:
    encrypted_data: ${artifact.sealed_runbook}
    decryption_key: ${artifact.archive_key}
  creates: recovered_runbook
```

`decrypt_data` declares no parameters for the container. The artifact identifies the container
and how the content was encrypted. Restating either could disagree with the bytes to decrypt.

For a symmetric key, `decrypt_data` compares the container's check value with the key's before
decrypting. A wrong key therefore fails by name, rather than as an authentication error that does
not explain why.

An encrypted artifact is its own kind. `decrypt_data` can read it, but `unwrap_key` cannot. The
reverse also holds. The bytes have the same shape, but the claims differ. The artifact kind keeps
them apart, and `rite check` refuses the wrong pairing before the run. A material makes the claim
with its `type`. `decrypt_data` reads a material declared `encrypted_data` or `bytes` as a
container sealed elsewhere. `unwrap_key` reads a material declared `wrapped_key`. When the run
loads materials, it reads a file declared `encrypted_data` or `wrapped_key` as a container and
refuses a file that is not a container before step 1. A file declared `bytes` is read by the step.

### Decrypted data

`decrypt_data` produces a byte artifact that a step reads like a material. A step can hash it,
compare it, sign it, or pass it to `import_key`. `import_key` can turn a key archived as content
back into a key.

The artifact is held as decrypted data. The run wipes its bytes from memory when it drops them.
A step that reads the artifact borrows rather than copies its bytes, and nothing prints them. The
content was encrypted because it is secret. The tool cannot distinguish a runbook from a private
key, so it treats every decrypted artifact the same way.

The definition determines where the bytes go next. Declare the artifact under `output` to write
it in the clear to the run directory, beside the transcript. One reason to do this is to restore
a signing key archived as encrypted content for an appliance that imports keys only from a file.
An expression exposes whatever the author specifies: `${artifact.restored_key | sha256 | hex}`
puts a digest in a `check_value` step, while `${artifact.restored_key | base64}` would put the key
itself wherever that step records its inputs, including the transcript. Rite does not second-guess
either choice.

### Decrypting CMS files from other tools

`decrypt_data` also decrypts a CMS file brought into the room as a material. For example, someone
can seal a document with `openssl cms` to a key the ceremony holds.

```yaml
materials:
  sealed_document:
    type: encrypted_data
    path: "media/document.p7m"
    description: "Document sealed to the custodian's key."
steps:
  open_sealed_document:
    action: decrypt_data
    backend: openssl
    reads:
      encrypted_data: ${artifact.sealed_document}
      decryption_key: ${artifact.custodian_key}
    creates: document
```

The file must be an `AuthEnvelopedData` container with AES-256-GCM content and one recipient, in
one of four forms:

- a `KEKRecipientInfo` under `id-aes256-wrap`, for a 256-bit key held by the backend and named by
  its check value
- a `KeyTransRecipientInfo` under RSAES-OAEP with SHA-256 for the digest and MGF1, for an
  RSA-2048 or RSA-4096 key held by the backend with the `unwrap` usage
- a `KeyAgreeRecipientInfo` under ECDH with the X9.63 KDF and `id-aes256-wrap`, for a P-256 or
  P-384 key held by the backend with the `derive` usage
- a `KEMRecipientInfo` under ML-KEM, HKDF with SHA-256 and `id-aes256-wrap`, for an ML-KEM key held
  by a PKCS#11 token with the `decapsulate` usage

The `openssl` backend decrypts the first three forms. It opens a key sealed to an ML-KEM key with
[`unwrap_key`](key-wrapping.md#unwrap_key), and does not decrypt data sealed to one.

A PKCS#11 token decrypts each form it has the mechanism for: `CKM_AES_KEY_WRAP`,
`CKM_RSA_PKCS_OAEP` with SHA-256, `CKM_ECDH1_DERIVE`, or `CKM_ML_KEM`. On a token that has no
`unwrap` usage for RSA keys, such as a NetHSM, the RSA key needs `decrypt` instead.

A PIV card (`piv` or `yubikey`) decrypts
`KeyTransRecipientInfo` and `KeyAgreeRecipientInfo` with a key in slot 9D or a retired
key-management slot (`82`..`95`), declared as a held key in the ceremony. An RSA key on a card is
RSA-2048, or RSA-4096 on a YubiKey with firmware 5.7 or later. A card holds no symmetric key, so
it cannot decrypt `KEKRecipientInfo`. See [PIV](../backends/piv.md).

A public-key recipient is named by subject key identifier. Rite matches it against the names the
key goes by: the SPKI fingerprint, which is its SHA-256; the SHA-1 of RFC 5280 method 1, which
most certificates and Rite use; or the truncated SHA-256 of RFC 7093 method 1, which some issuers,
including Let's Encrypt, write. `decrypt_data` decrypts a container that names the recipient by
its SPKI fingerprint. An issuer may choose an identifier derived by none of these methods, but it
names no key Rite can check. The container is then refused.

The `openssl` command line writes a `KeyTransRecipientInfo` that Rite decrypts for an RSA
certificate when told to use OAEP and name the recipient by key identifier. It also writes a
`KeyAgreeRecipientInfo` for an EC certificate when told which digest algorithm the KDF uses. Both
name the recipient by the certificate's subject key identifier:

```sh
openssl cms -encrypt -binary -aes-256-gcm -keyid -outform DER \
  -recip custodian.crt \
  -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256 \
  -in document.pdf -out document.p7m

openssl cms -encrypt -binary -aes-256-gcm -keyid -outform DER \
  -recip custodian-p256.crt -keyopt ecdh_kdf_md:sha256 \
  -in document.pdf -out document.p7m
```

Use `ecdh_kdf_md:sha384` for a P-384 certificate.

Without those options, OpenSSL writes forms that `decrypt_data` refuses by name:

- RSA key transport under PKCS#1 v1.5 is the default without `-keyopt`. Its padding check is what
  Bleichenbacher's attack queries, so Rite does not decrypt it.
- EC key agreement whose KDF hashes with SHA-1 is the default without `-keyopt ecdh_kdf_md`.
- A recipient named by issuer and serial number is the default without `-keyid`. That names a
  certificate, while the ceremony holds a key.
- `EnvelopedData` with CBC content is the default without `-aes-256-gcm`. Its content is not
  authenticated.

## CMS container

`encrypt_data` and a `wrap_key` step with the default scheme write a CMS `AuthEnvelopedData`
(RFC 5083) with AES-256-GCM content and one recipient:

- for `encryption_key`, a `KEKRecipientInfo` (RFC 5652 §6.2.3) places the content-encryption key
  under `id-aes256-wrap`. `openssl cms -decrypt -secretkey <hex> -secretkeyid <kcv>` decrypts it
- for an RSA `recipient`, a `KeyTransRecipientInfo` (RFC 5652 §6.2.1) places the
  content-encryption key under RSAES-OAEP with SHA-256 for the digest and MGF1.
  `openssl cms -decrypt -inkey <key>` decrypts it
- for an EC `recipient`, a `KeyAgreeRecipientInfo` (RFC 5652 §6.2.2) uses
  `dhSinglePass-stdDH-sha256kdf-scheme` for P-256 or `dhSinglePass-stdDH-sha384kdf-scheme` for
  P-384 (RFC 5753), with `id-aes256-wrap` and the ephemeral public key in the container.
  `openssl cms -decrypt -inkey <key>` decrypts it

Each is a standard structure, so the archive can be decrypted with OpenSSL without a Rite binary.

The recipient identifier names the key, so the blob identifies which key decrypts it without
anyone holding a key. A symmetric key is named by its check value. A public key in a certificate
is named by the certificate's subject key identifier, so the holder's tools can find it:
`openssl cms -decrypt -recip <cert>` and mail clients compare the identifier with the certificate
they hold. A public key supplied alone as `${artifact.cert.public}`, or in a certificate without
an identifier, is named as OpenSSL names a key in a certificate it makes: the SHA-1 of the key's
bits (RFC 5280 method 1), which most issuers also use. `-recip` finds it with such a certificate,
but not with one whose issuer chose another method; `-inkey` without `-recip` decrypts either.
The recipient fact records the name under `named_by`, along with its source: `certificate` and
that certificate's SHA-256, or `rfc5280`. `rite verify` matches the container against this fact.

## What the transcript records

The `wrap_recipient_recorded` fact for a `recipient` is recorded before encryption. It is
restricted, so a disclosure can show how the content was encrypted while withholding its
recipient.

The transcript records neither a digest nor the length of the content, in either direction.
Content is encrypted because it is secret, and an auditor cannot judge how hard it is to search
for a secret from its digest.

## What `rite verify` checks

An encrypted artifact appears beside wraps under `Containers` and is checked on the same terms:

```text
Containers:
  seal_runbook: ok (artifact matches the recorded algorithms, addressed to a
  key generated in this ceremony)
```

`rite verify` checks:

- The recorded algorithms against those in the DER.
- The key named by the blob against a key generated or imported in this ceremony, or, for
  `recipient`, against the name in the recipient fact.

The report says when the definition named the recipient.

An artifact missing from the run directory is reported as unchecked, not verified. The bundle
cannot establish that the content is what the ceremony intended to encrypt. A recovery drill in
the room covers that: decrypt the archive and compare the result. An attestation naming the drill
records that it happened in front of someone.
