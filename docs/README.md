# Rite

Rite is a DSL and runtime for cryptographic key ceremonies. Examples include generating a root CA
key, backing up a key on paper shares, and wrapping a key for import into an HSM or cloud KMS. A
ceremony is a human protocol with machine assistance. People perform it, and Rite guides them,
records what happens, and verifies what it can.

## How it works

One YAML file defines the ceremony's roles, inputs, and steps. Each step is a person's action, a
check, or a cryptographic operation. The same definition drives every phase:

| Phase | Command |
|---|---|
| Check the definition before the day | `rite check` |
| Print the script participants follow and fill in | `rite script` |
| Rehearse with mock backends | `rite run --dry-run` |
| Run the ceremony step by step in the terminal | `rite run` |
| Check the transcript's integrity | `rite verify` |
| Package the evidence or a disclosure of it | `rite bundle` |
| Write a report for auditors | `rite report` |

## What the record holds

- **Transcript:** A run writes an append-only, hash-chained transcript of each step, check,
  statement, and artifact digest. At the end of the ceremony, participants write its fingerprint
  on paper. `rite verify` proves that the transcript is internally consistent. The fingerprint
  on paper ties the transcript to the run the participants witnessed. See
  [Transcripts](evidence/transcript-format.md).
- **Checked and stated facts:** A digest Rite computes and a statement a person makes are distinct
  facts. A dry run's transcript identifies it as a dry run.
- **Secrets:** The transcript contains no secret value, whether typed or generated. It does not
  contain a secret's digest either. For a symmetric key, the transcript records a 3-byte check
  value. For a key pair, it records the public-key fingerprint. A disclosure withholds facts above
  its confidentiality level and still verifies to the same fingerprint. See
  [Evidence bundles](evidence/evidence-bundles.md).
- **Failures:** Each failure is classified as transient or fatal. The transcript records every
  attempt. The operator decides whether to retry a transient failure. Fatal failures are never
  retried. See [Errors and retries](writing/error-handling.md) for details.
- **Standard formats:** Certificates use X.509. By default, wrapped keys and encrypted content
  use CMS, which OpenSSL can open without Rite. The transcript format is published for independent
  verifiers.

## Where to start

- [Getting started](getting-started.md) runs an example ceremony from installation through
  transcript verification, with no hardware.
- [Install Rite](install/install.md) lists the available builds and which support PIV and YubiKey.
- [Expressions and conventions](writing/dsl-conventions.md) is the reference for writing a
  definition. See the [complete ceremony definitions](https://github.com/rite-ly/rite/tree/main/examples).

These pages describe the `main` branch, which can be ahead of the latest release. The source is on
[GitHub](https://github.com/rite-ly/rite).
