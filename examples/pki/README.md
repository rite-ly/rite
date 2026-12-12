# PKI Ceremonies

Examples for generating offline certificate-authority keys, issuing root
certificates, and protecting private-key backups.

## Ceremonies

### `root_ca_software.rite.yaml`: TLS root and subordinate CA

The root key uses RSA-4096. The subordinate CA key uses ECDSA P-384. The
ceremony issues a self-signed root with `cabf_tls_root` and a subordinate
certificate beneath it with `cabf_tls_sub_ca`. The subordinate certificate has
an OV policy with a CPS URI, a CRL distribution point, an AIA `caIssuers` URI,
and a DNS name constraint. Both private keys are wrapped to the transport
public key. Two witnesses and the crypto officer attest at the end. The
transport private key is required to recover both wrapped keys. `rite check`
refuses a sub-CA step without `certificate_policies`. [The certificate
docs](../../docs/actions/certificates.md) list the profile checks.

### `root_ca_post_quantum.rite.yaml`: Post-quantum root and subordinate CA

Uses ML-DSA-87 for both CA keys and ML-KEM-768 for the transport key. ML-KEM
requires a binary built against OpenSSL 3.6 or newer. Released binaries and the
container image include a current OpenSSL.

The ceremony issues root and subordinate certificates under the RFC 5280
`root_ca` and `sub_ca` profiles. The root permits one level of subordinate CAs.
The subordinate certificate has a private policy under
`1.3.6.1.4.1.32473`, with a CPS URI, a CRL distribution point, an AIA
`caIssuers` URI, and a critical DN name constraint for `O=Example Org,C=CH`.
The enterprise number `1.3.6.1.4.1.32473` is reserved for documentation by
RFC 5612. The subordinate certificate has no `extendedKeyUsage`. The
CA/Browser Forum profiles do not apply because the TLS Baseline Requirements
allow only RSA and ECDSA keys.

A root issued today with a 20-year validity is still a trust anchor when a
cryptographically relevant quantum computer becomes plausible. A root key
cannot be rotated without redistributing the trust anchor everywhere it is
pinned. That lifetime is the reason to choose a lattice signature now.
ML-DSA-87 is the NIST category 5 parameter set required by CNSA 2.0.
`generate_key` also accepts `ML-DSA-65` and `ML-DSA-44`. The certificate is
around 10 KB against 2 KB for RSA-4096, which does not matter for a root that
issues a handful of certificates.

The transport key has a longer horizon than the signature. A signature has to
hold only while it is trusted, but a copy of the wrapped backup can be kept
until something can open it (harvest now, decrypt later). Both private keys
are wrapped to ML-KEM rather than RSA.

Check the OpenSSL linked into a system build with:

```sh
openssl version
```

### Planned examples

- `intermediate_ca.rite.yaml`: Issue a certificate under the root key
  recovered from the software ceremony's backup.
- `root_ca_hsm.rite.yaml`: Generate a root key in a PKCS#11 HSM. The key is
  never exported, so the ceremony has no wrap step; backup uses the vendor's
  cloning or backup procedure, outside PKCS#11.

## Test keys

```
test_keys/transport_public.pem        RSA-4096 transport key, software ceremony
test_keys/transport_private.pem       opens its wrapped backup
test_keys/kem_transport_public.pem    ML-KEM-768 transport key, post-quantum ceremony
test_keys/kem_transport_private.pem   opens its wrapped backup
```

These keys are for the examples only. **Never use them in a real ceremony.**
Generate your own:

```sh
openssl genrsa -out transport_private.pem 4096
openssl rsa -in transport_private.pem -pubout -out transport_public.pem

openssl genpkey -algorithm ML-KEM-768 -out kem_transport_private.pem
openssl pkey -in kem_transport_private.pem -pubout -out kem_transport_public.pem
```

ML-KEM key generation requires OpenSSL 3.5 or newer.

## Run the software ceremony

```sh
rite check  examples/pki/root_ca_software.rite.yaml
rite script examples/pki/root_ca_software.rite.yaml
rite run    examples/pki/root_ca_software.rite.yaml
```

Replace the filename with `root_ca_post_quantum.rite.yaml` for the
post-quantum example. After a run, set `RUN_DIR` to the output directory
printed by `rite run`, then verify the wrapped backup with its matching test
private key:

```sh
RUN_DIR=/path/to/run-output
openssl cms -decrypt -inform DER \
  -in "$RUN_DIR/artifacts/wrapped_root_ca_key.p7c" \
  -inkey examples/pki/test_keys/transport_private.pem | \
  openssl pkey -inform DER -check -noout
```

For the post-quantum example, use `kem_transport_private.pem` instead. OpenSSL
reads the recipient type from the container and selects the matching key
operation.
