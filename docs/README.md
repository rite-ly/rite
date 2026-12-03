# Rite

Rite is a DSL and runtime for cryptographic key ceremonies: generating a root CA key,
backing up a key on paper shares, wrapping a key for import into an HSM or a cloud KMS. A
ceremony is a human protocol with machine assistance. People perform it, and Rite guides
them, records what happens, and verifies what it can.

## How it works

One YAML file defines the ceremony: its roles, its inputs, and its steps, each step a
person's action, a check, or a cryptographic operation. The same definition drives every
phase:

| Phase | Command |
|---|---|
| Check the definition before the day | `rite check` |
| Print the protocol the participants follow and fill in | `rite script` |
| Rehearse with mock backends | `rite run --dry-run` |
| Run the ceremony, step by step, in the terminal | `rite run` |
| Check the transcript's integrity | `rite verify` |
| Package the evidence, or a disclosure of it | `rite bundle` |
| Write a report for auditors | `rite report` |

## What the record holds

- **The transcript is the product.** A run writes an append-only, hash-chained transcript of
  every step, check, statement and artifact digest. At the end, the participants write its
  fingerprint on paper. `rite verify` proves the transcript is internally consistent; the
  fingerprint on paper ties it to the run they witnessed. See
  [Transcripts](evidence/transcript-format.md).
- **What is checked, and what is only stated, stay apart.** A digest Rite computed and a
  statement a person made are different facts in the transcript, and a rehearsal's
  transcript says it is one.
- **Secrets are never recorded.** No secret value, typed or generated, enters the
  transcript, not even as a digest; a symmetric key records a 3-byte check value, a key
  pair its public-key fingerprint. Every other fact carries a confidentiality level, and a
  disclosure for a wider audience withholds the facts above its level and still verifies
  to the same fingerprint. See [Bundles and disclosures](evidence/evidence-bundles.md).
- **Failures are part of the record.** Each failure is classified, a retry is the
  operator's decision, and every attempt is recorded. See
  [Errors and retries](writing/error-handling.md).
- **Standard formats.** Certificates are X.509, and wrapped keys and encrypted content are
  CMS by default, so they open with OpenSSL, without Rite. The transcript format is published for
  independent verifiers.

## Where to start

- [Getting started](getting-started.md) runs an example ceremony, from installation to the
  verified transcript, with no hardware.
- [Install Rite](install/install.md) lists the builds, and which support PIV and YubiKey.
- [Expressions and conventions](writing/dsl-conventions.md) is the reference for writing a
  definition; the [example ceremonies](https://github.com/rite-ly/rite/tree/main/examples)
  show complete ones.

These pages describe the `main` branch, which can be ahead of the latest release. The
source is on [GitHub](https://github.com/rite-ly/rite).
