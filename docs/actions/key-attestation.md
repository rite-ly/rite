# Key attestation

`attest_key` asks a device to attest that it generated a key, and `verify_attestation` checks that
attestation in software. The attestation gives a verifier evidence that the key was generated on the
device and never left it. It also reports the key's PIN and touch policies. The actions are usually
paired: attest the key on the device, then verify the attestation, as in the
[example YubiKey key-generation
ceremony](https://github.com/rite-ly/rite/blob/main/examples/piv/yubikey_key_generation.rite.yaml).

## `attest_key`

`attest_key` asks the device holding a key for a signed statement that it generated the key.

- **Reads:** `key`, a key held by the backend.
- **Parameters:** `message`, shown to the operator when the step starts.
- **Creates:** an attestation (optional).
- **Backends:** YubiKey; in a dry run, the mock that stands in for it. The step's backend must hold
  the key. `rite check` refuses a provider that does not attest keys.
- **Transcript:** a public `backend_operation` fact recording the key artifact by name, its key ID,
  the attestation format, and the SHA-256 digest of each certificate in the attestation, leaf
  first.

```yaml
attest_signing_key:
  action: attest_key
  backend: token
  reads:
    key: ${artifact.signing_key}
  creates: signing_key_attestation
```

The step takes the key artifact, not a slot. `attest_key` needs no PIN. See [YubiKey
attestation](../backends/yubikey.md#attestation) for the device-side certificates and firmware
roots.

Before storing the attestation, the step checks that the attested public key matches `key`. It does
not check the certificate chain; `verify_attestation` does.

Without `creates`, Rite keeps no attestation artifact, and the transcript still records the step's
fact.

## `verify_attestation`

`verify_attestation` checks the certificate chain against the roots the ceremony supplies, checks
the attested key, and checks any required claims.

- **Reads:**
  - `attestation`, an attestation.
  - `key`, a key held by a backend, a public key, a certificate, or bytes, text, or a secret that
    parses as a public key.
  - `roots`, a certificate or certificates artifact.
  - `intermediates`, a certificate or certificates artifact (optional).
- **Parameters:**
  - `message`, shown to the operator when the step starts.
  - `require` (optional), the claims the attestation must make:
    - `authentication` (optional), the PIN policy, as a list of accepted values: `never`,
      `per_session`, `cached`, or `per_use` (see
      [Access policy](../backends/yubikey.md#access-policy)).
    - `presence` (optional), the touch policy, as a list of accepted values: `never`,
      `per_session`, `cached`, or `per_use`.
    - `serial` (optional), the device's serial number, a whole number.
- **Creates:** none.
- **Backends:** none. `rite check` warns when the step names a backend.
- **Transcript:** a public `key_attested` fact recording:
  - The attestation artifact's name and format, the SHA-256 digest of the attestation in PEM, and
    the attested key's fingerprint.
  - The SHA-256 digest of each certificate in the built chain, leaf first, and of each root
    offered.
  - The chain-check time, verifier library and version, and the kind of anchor the chain reached,
    `trusted` or `rehearsal`.
  - Each claim stated by the attestation: origin, authentication and presence policies, firmware
    version, form factor, and certifications such as FIPS.
  - For authentication and presence requirements, the accepted values, observed value, and whether
    each requirement was met. For `serial`, the record contains only the claim and whether it was
    met.

```yaml
check_attestation:
  action: verify_attestation
  reads:
    attestation: ${artifact.signing_key_attestation}
    key: ${artifact.signing_key}
    roots: ${artifact.yubico_roots}
    intermediates: ${artifact.yubico_intermediates}
  with:
    require:
      authentication: [per_use]
      presence: [cached]
```

The chain starts at the attestation certificate and continues through the device's certificate
(on a YubiKey, the F9 certificate) and any `intermediates`, and ends at one of the `roots`. Only
the `roots` are trust anchors; `intermediates` only help build the chain. Rite checks each
certificate's validity at the time the step runs. It then checks the attested key against `key` and
checks each requirement. If any check fails, the step fails.

Without `require`, Rite checks only the chain and the key. A missing claim fails its requirement.
For authentication and presence, an unmet requirement reports the stated and accepted values, for
example, `presence is cached, and the step accepts per_use`. For `serial`, Rite compares the claim
but never records or shows the serial number, because it identifies the device. The `key_attested`
fact is recorded even when a requirement fails.

In a dry run, the mock attests under a rehearsal root. Rite trusts that root in addition to the
ceremony's roots. When the chain ends at the rehearsal root, Rite records the anchor as `rehearsal`,
and an unmet requirement does not fail the step. A real run refuses a chain to the rehearsal root,
even when `roots` contains it, because the root's private key is public.
