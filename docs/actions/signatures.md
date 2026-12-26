# Signatures

`sign_data` and `verify_signature` create and check detached signatures over file bytes.

## `sign_data`

`sign_data` signs bytes with a key held by a backend.

- **Reads:** `key`, a key held by the backend; `data`, any file's bytes.
- **Parameters:**
  - `algorithm`, the signature algorithm. Defaults to `RSA-PKCS1-SHA256` for an RSA key,
    `ECDSA-SHA256` for P-256, `ECDSA-SHA384` for P-384, and the key's algorithm for Ed25519 and
    ML-DSA.
  - `message`, shown to the operator when the step starts.
- **Creates:** a signature (optional).
- **Backends:**
  - OpenSSL supports every algorithm.
  - PIV and YubiKey support `ECDSA-SHA256`, `ECDSA-SHA384`, `RSA-PKCS1-SHA256`, and `RSA-PSS-SHA256`
    only. The card needs its PIN first, except for slot 9E. See [PIV](../backends/piv.md).
  - A PKCS#11 token supports every algorithm for which it has a mechanism. It needs a user login
    first. Rite sends the entire input in one call, and the token may refuse an input that exceeds
    its limit.
- **Transcript:** a public `backend_operation` fact recording:
  - The key and data artifacts by name, the key's algorithm, and the signature algorithm.
  - The signature's length and digest.

```yaml
sign_manifest:
  action: sign_data
  backend: openssl
  reads:
    key: ${artifact.signing_keypair}
    data: ${artifact.manifest}
  creates: manifest_signature
```

Without `creates`, the transcript records the signature's digest, and Rite keeps no artifact.

`algorithm` accepts `RSA-PKCS1-SHA256`, `RSA-PSS-SHA256`, `ECDSA-SHA256`, `ECDSA-SHA384`, `Ed25519`,
`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. An RSA key can use either RSA algorithm. Every other key
has one signature algorithm. For example, `ECDSA-SHA384` requires a P-384 key. ML-KEM and AES keys
cannot sign. Rite refuses a mismatched algorithm before signing anything. `rite check` refuses
an ML-KEM or AES key when the file gives the key's algorithm.

RSA-PSS uses SHA-256, MGF1 with SHA-256, and a 32-byte salt. ECDSA signatures are written in DER
encoding.

A `data` input accepts any file's bytes, but not an artifact of kind `certificates`.

A `piv` backend uses keys placed in slots before the ceremony. See [Keys placed before the
ceremony](../backends/piv.md#keys-placed-before-the-ceremony).

## `verify_signature`

`verify_signature` checks a signature over bytes with a public key.

- **Reads:**
  - `key`, a key pair held by a backend, a public key, a certificate, or bytes, text, or a secret
    that parses as a DER or PEM public key.
  - `data`, any file's bytes.
  - `signature`, a signature or bytes.
- **Parameters:**
  - `algorithm`, the signature algorithm, with the same defaults as for `sign_data`.
  - `message`, shown to the operator when the step starts.
- **Creates:** none.
- **Backends:** optional. Without `backend`, the check runs in software. Only OpenSSL can run it
  when `backend` is named.
- **Transcript:** a public `backend_operation` fact recording:
  - The key, data, and signature artifacts by name, the algorithm, and `verified: true`.
  - The public key's fingerprint and the signature's digest.

```yaml
check_manifest_signature:
  action: verify_signature
  reads:
    key: ${artifact.signing_keypair}
    data: ${artifact.manifest}
    signature: ${artifact.manifest_signature}
```

An ECDSA signature can use DER encoding, as Rite and OpenSSL write it, or the fixed-width `r || s`
encoding used by JOSE, Web Crypto, and PKCS#11 tools. Here, `r || s` means the two values r and s
concatenated. The encoding is 64 bytes for P-256 and 96 bytes for P-384. The transcript records
the digest of the signature bytes as supplied.

For an RSA-PSS signature, set `algorithm: RSA-PSS-SHA256`; an RSA key does not identify which RSA
scheme signed. RSA-PSS verification reads the salt length from the signature, so it can verify
signatures made with a salt longer than 32 bytes.

A certificate can be used as `key`; Rite checks the signature against its public key. A nonmatching
signature fails the step and names the signature, data, and key.
