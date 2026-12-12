# Certificates

## `issue_certificate`

`issue_certificate` signs an X.509 v3 certificate for the key in a CSR.

- **Reads:**
  - `signing_key`, the issuing key held by the backend.
  - `csr`, a PKCS#10 CSR in DER or PEM, bytes, or the artifact created by `generate_csr`.
  - `issuer_cert`, the issuer's certificate (optional).
- **Parameters:**
  - `profile`, the certificate profile. Defaults to `end_entity`. `intermediate_ca` is an alias for
    `sub_ca`.
  - `validity_days`, the number of days from `not_before`. RFC 5280 counts `notAfter` inside the
    validity period, so the certificate ends one second before the last day is over. Defaults to
    3650 when `not_after` is not set. It cannot be used with `not_after`.
  - `not_before`, the start time in `YYYY-MM-DDTHH:MM:SSZ` form. Defaults to the time of signing.
    It can be at most one day before signing.
  - `not_after`, the end time in `YYYY-MM-DDTHH:MM:SSZ` form. `9999-12-31T23:59:59Z` is the
    RFC 5280 value for no well-defined expiration.
  - `outlive_issuer`, set to `true` to allow the certificate to end after its issuer certificate.
    This requires `reads.issuer_cert`.
  - `issuer_cn`, the issuer's common name when no issuer certificate is read. Rite takes this
    value as written, so a comma is part of the name. This parameter cannot be used with
    `issuer_cert`.
  - `extensions`, entries that replace the profile's entry of the same name. Other profile
    entries stay in place.
- **Creates:** a certificate (optional).
- **Backends:** the backend holding `signing_key` signs the certificate.
- **Transcript:** a public `backend_operation` fact recording:
  - The profile, its `standard`, the validity as given (or `validity_days`), and
    `outlive_issuer` when set.
  - The extensions given in the step and any `csr_extensions_dropped` value.
  - What the signed certificate says.

See [Transcript format](../evidence/transcript-format.md).

```yaml
issue_tls_ca:
  action: issue_certificate
  backend: openssl
  reads:
    signing_key: ${artifact.root_key}
    csr: ${artifact.tls_ca_csr}
    issuer_cert: ${artifact.root_cert}
  with:
    profile: cabf_tls_sub_ca
    validity_days: 3650
    extensions:
      certificate_policies:
        - oid: 2.23.140.1.2.2
      crl_distribution_points:
        - http://crl.example.com/root.crl
      authority_info_access:
        ca_issuers:
          - http://pki.example.com/root.crt
  creates: tls_ca_cert
```

Without `creates`, the transcript still records what the certificate says, and Rite keeps no
artifact.

`generate_csr` creates a CSR for this action.

### Choosing a profile

Pick an RFC 5280 profile for a private PKI. Pick a CA/Browser Forum profile for a CA that a browser
root program will audit against the TLS Baseline Requirements.

| Profile | For | Writes by default | Standard |
|---|---|---|---|
| `root_ca` | A self-signed CA | `basicConstraints` cA; `keyUsage` keyCertSign and cRLSign | RFC 5280 |
| `sub_ca` | A CA under another CA; requires `issuer_cert` | cA with pathLen 0; keyCertSign and cRLSign | RFC 5280 |
| `tls_server` | A TLS server | Not a CA; digitalSignature, plus keyEncipherment for an RSA key; EKU serverAuth; subjectAltName copied from the CSR | RFC 5280 |
| `code_signing` | Code signing | Not a CA; digitalSignature; EKU codeSigning | RFC 5280 |
| `end_entity` | Any other leaf | Not a CA; no other extensions | RFC 5280 |
| `cabf_tls_root` | A publicly trusted TLS root (CA/Browser Forum TLS Baseline Requirements 7.1.2.1) | As `root_ca` | TLS BR 2.2.8 |
| `cabf_tls_sub_ca` | A TLS subordinate CA under such a root (TLS BR 7.1.2.6); requires `issuer_cert` | As `sub_ca`, plus EKU serverAuth; requires `certificate_policies` and `crl_distribution_points` in the step | TLS BR 2.2.8 |

Every profile writes a `subjectKeyIdentifier` using the RFC 5280 method 1, SHA-1 of the key.
Every profile writes an `authorityKeyIdentifier` from the issuer certificate's SKI, or from the
certificate's own SKI when self-signed. Rite does not write an AKI when `issuer_cn` is set. An
issuer can choose any key identifier, so only its certificate gives the right value. Read
`issuer_cert` for a certificate that needs an AKI.

A CA key that also signs OCSP responses adds `digital_signature` to `key_usage`.

### Extensions

Set extensions under `with.extensions`. An extension entry replaces the profile's entry with the
same name.

- `basic_constraints` takes `{ ca: true|false, path_len: N }`. It is critical. `path_len` is
  only valid for a CA.
- `key_usage` takes a list of `digital_signature`, `non_repudiation`, `key_encipherment`,
  `data_encipherment`, `key_agreement`, `key_cert_sign`, `crl_sign`, `encipher_only`, or
  `decipher_only`. It is critical. `encipher_only` and `decipher_only` require `key_agreement`.
- `extended_key_usage` takes `server_auth`, `client_auth`, `code_signing`, `email_protection`,
  `time_stamping`, `ocsp_signing`, or a dotted OID. It is not critical.
- `certificate_policies` takes a list of `{ oid, cps_uri?, explicit_text? }`. `explicit_text`
  must be 1 to 200 characters and is written as a UTF8String. It is not critical.
- `crl_distribution_points` takes a list of URIs, with one distribution point per URI. It is not
  critical.
- `authority_info_access` takes `{ ca_issuers: [URI], ocsp: [URI] }`. At least one list must be
  present. It is not critical.
- `name_constraints` takes `{ permitted: [...], excluded: [...], critical: true }`. It is only
  for a CA certificate. Criticality defaults to true. Only the cabf profiles accept
  `critical: false`. Names use `DNS:example.com`, `IP:192.0.2.0/24`, `email:example.com`,
  `URI:.example.com`, or `DN:O=Example,C=CH`. An `IP:` range must start at its network
  address, so Rite refuses `IP:192.0.2.1/24`.
- `subject_alt_name` takes `from_csr` or a list of `DNS:`, `IP:`, `email:`, or `URI:` names.
  It is critical when the subject is empty. `from_csr` refuses the step if the CSR requests no
  names.
- `ocsp_no_check` takes `true` for an OCSP responder's certificate. It is not critical.

A URI must have a scheme and contain printable ASCII.

Rite copies requested CSR extensions only through `subject_alt_name: from_csr`. Rite leaves out
other extensions requested by the CSR, or replaces them with the profile's or the step's. Rite
logs each requested extension the certificate does not carry with the requested value as a
warning, and records it in `csr_extensions_dropped`.

### Validity

`not_after` must be after `not_before` and after the time of signing. It must not be later than
the issuer certificate's `notAfter` unless `outlive_issuer` is `true`. Rite requires `issuer_cert`
when `outlive_issuer` is set. Rite refuses the step before the key signs if the certificate would
outlive its issuer without that setting.

### Checks before signing

If a check fails, Rite refuses the step before it draws the serial number and before the key
signs. `rite check` runs the checks for values written in the file. It leaves values from
`${...}` to the run.

RFC 5280 checks include the following:

- `keyCertSign` requires `cA`.
- A CA profile requires `cA` and `keyCertSign`.
- A leaf profile refuses `cA`.
- `tls_server` requires `serverAuth` and a subjectAltName.
- `code_signing` requires `codeSigning`.
- Root profiles refuse `issuer_cert` and `issuer_cn`.
- Sub-CA profiles require `issuer_cert`.
- The issuer certificate must be a CA whose keyUsage allows `keyCertSign`. A v1 or v2 issuer
  certificate has no extensions, and Rite accepts it as a CA.
- `name_constraints` requires `cA`, and must be critical outside the cabf profiles.
- A CSR with an empty subject requires `subject_alt_name`. Rite checks this at run time.
- `signing_key` must be the issuer certificate's key, or the CSR's key for a self-signed
  certificate. Before signing, Rite compares the keys when the backend exports the key's public
  half, and the key algorithms when it does not. After signing, Rite verifies the signature
  against the issuer's key, so a backend that does not export the public half is checked too. A certificate that does not verify fails the
  step, and the transcript records the operation with its `signature_error`. Rite skips both
  checks when the issuer certificate holds a compressed EC key.

For `cabf_tls_root` and `cabf_tls_sub_ca`, Rite checks the TLS Baseline Requirements' MUST and
MUST NOT rules. It leaves SHOULD requirements to the CA.

- `key_usage` must contain `keyCertSign` and `cRLSign`. It may also contain `digitalSignature`,
  but no other usage (7.1.2.10.7).
- `certificate_policies` must contain exactly one reserved TLS policy, or `anyPolicy` alone.
  The reserved OIDs are `2.23.140.1.1` for EV, `2.23.140.1.2.1` for DV,
  `2.23.140.1.2.2` for OV, and `2.23.140.1.2.3` for IV. Policies cannot use `explicit_text`.
  A CPS URI must use HTTP or HTTPS (7.1.2.10.5). A sub-CA requires this extension
  (7.1.2.6.1). A root may omit it.
- AIA locations must be HTTP URLs (7.1.2.10.3).
- A root must not have `extendedKeyUsage` (7.1.2.1.2). Its validity must be 2922 to 9132 days
  (7.1.2.1.1).
- A sub-CA must have `crl_distribution_points` with HTTP URLs (7.1.2.11.2).
- A sub-CA's EKU must include `serverAuth`. It must not include `codeSigning`,
  `emailProtection`, `timeStamping`, `OCSPSigning`, `anyExtendedKeyUsage`, or the precertificate
  signing OID (7.1.2.10.6). It may include `clientAuth`.
- The subject key, and the issuer key for a sub-CA, must be RSA of at least 2048 bits with a
  bit length divisible by 8, or ECDSA P-256, P-384, or P-521 (6.1.5). Rite checks this at run
  time.
- The subject must contain `countryName`, `organizationName`, and `commonName`. It must not
  contain `organizationalUnitName` (7.1.2.10.2). Rite checks this at run time.
- For both CA/Browser Forum profiles, `not_before` must not be after the time of signing
  (7.1.2.10.1). Rite checks this at run time.

Rite does not check subject attribute values, the meaning of policies, name constraint contents,
or SCT lists. The CA remains responsible for the other Baseline Requirements.
