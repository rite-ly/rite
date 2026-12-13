# Rite

A DSL and runtime for describing, executing, and reviewing cryptographic key ceremonies.

> **Beta** — Breaking changes between 0.x versions.

**Documentation:** [docs.ritely.io](https://docs.ritely.io/)

<p align="center"><img src="docs/demo/demo.gif" alt="Executing a ceremony with rite run" width="700"></p>
<p align="center"><sub>Guided execution with <code>rite run</code>, one phase of the <a href="#lifecycle">ceremony lifecycle</a>.</sub></p>

## The problem

Cryptography makes forgery mathematically hard. 
HSMs make key extraction physically hard.
Neither answers the questions that determine whether a sensitive operation was actually performed correctly: Who authorized this? Who was present? Was every step followed?

These questions require human attestation, role separation, and an auditable record: a _ceremony_.
The industry has learned to take them seriously, but still lacks simple, reusable ways to describe, execute, and review them.

*[Security Ceremonies: Why Secure Systems Are More Than Math →](https://ritely.io/blog/security_ceremonies/)*

## Lifecycle

A ceremony unfolds in phases. The same YAML drives all of them:

1. **Author** — write the ceremony as YAML. Editor extensions provide diagnostics, completion, and inline navigation.
2. **Validate** — `rite check` catches missing references, undefined roles, schema errors, and step parameters no action can act on.
3. **Prepare** — `rite script` produces the printed protocol participants follow and complete by hand during the ceremony, archived alongside the digital transcript.
4. **Execute** — `rite run` walks operators and witnesses through the steps, recording every action in an append-only transcript.
5. **Audit** — `rite verify` confirms transcript integrity; `rite bundle create` packages the run with its definition as an evidence bundle; `rite bundle disclose` derives a publishable part of it; `rite report` produces a human-readable audit document for stakeholders.

## Example

```yaml
version: "0.3"
name: "Root CA Key Generation"

backends:
  openssl:
    provider: openssl

output:
  root_ca_public_key:
    type: public_key
    description: "Root CA public key for trust anchor distribution"

roles:
  crypto_officer:
    person: "Alice Smith"
  witness:
    person: "Bob Jones"

sections:
  keygen:
    role: ${role.crypto_officer}
    steps:
      generate_root_ca:
        action: generate_key
        backend: openssl
        with:
          algorithm: RSA-4096
        creates: root_ca_keypair
      export_public_key:
        action: export_public
        backend: openssl
        reads: ${artifact.root_ca_keypair}
        creates: root_ca_public_key
      attest_completion:
        action: attest
        role: ${role.witness}
        with:
          statement: "I witnessed the key generation and public key export."
```

Run it:

```sh
rite check  ceremony.rite.yaml   # validate
rite script ceremony.rite.yaml   # generate script, and sheets for values written by hand
rite run    ceremony.rite.yaml   # execute
```

Running a ceremony produces a timestamped output directory:

```
root-ca-key-generation-20260511T201639
├── artifacts
│   └── root_ca_public_key.pem
└── transcript.jsonl
```

Artifacts are written as they are produced. 
The transcript records every step, role, attestation, and artifact hash in an append-only JSONL file.

```sh
rite verify root-ca-key-generation-20260511T201639   # verify integrity
rite report root-ca-key-generation-20260511T201639   # generate audit report
```

To keep the evidence, package the run with the ceremony it ran from. `rite bundle create` checks the
definition against the digest the transcript records, and each artifact against its own:

```sh
rite bundle create root-ca-key-generation-20260511T201639 --definition ceremony.rite.yaml -o root-ca-bundle
rite verify root-ca-bundle
```

To publish part of it, derive a disclosure. Every fact recorded above the level is withheld but
stays committed, so the disclosure verifies to the same fingerprint as the complete record:

```sh
rite bundle disclose root-ca-bundle --level public -o root-ca-public
rite verify root-ca-public
```

[Evidence bundles](https://docs.ritely.io/evidence/evidence-bundles.html) covers bundles and disclosures, and
[the transcript format](https://docs.ritely.io/evidence/transcript-format.html) specifies the transcript for anyone writing
their own verifier.

## Installation

Every option, with its requirements, is in [Install Rite](https://docs.ritely.io/install/install.html).

Install with Homebrew:

```sh
brew tap rite-ly/tap
brew install rite
```

Or download a binary from the [release files](https://github.com/rite-ly/rite/releases/latest):

- `rite-<version>-linux-<arch>.tar.gz`: static musl binary, runs on any Linux distribution, with software keys only.
- `rite-<version>-linux-<arch>-glibc.tar.gz`: glibc binary with YubiKey and PIV support. Requires glibc 2.36 or later, the PC/SC library (`libpcsclite1` on Debian and Ubuntu, `pcsc-lite-libs` on Fedora), and `pcscd` running.

Run with Docker:

```sh
docker run --rm -it --init \
  -v "$PWD:/workspace" \
  ghcr.io/rite-ly/rite check ceremony.rite.yaml
```

Run a ceremony from a USB drive with Rite Live, a read-only system that runs only Rite on the ceremony machine: add the ceremony definition to the Live system from the [release files](https://github.com/rite-ly/rite/releases/latest), write the image to a USB drive, and boot the machine from it ([Rite Live](https://github.com/rite-ly/rite/blob/main/docs/development/img.md)):

```sh
docker run --rm -v "$PWD:/work" ghcr.io/rite-ly/rite-img:<version> build-img \
  --system rite-live-<version>-amd64.img.xz \
  --definition ceremony.rite.yaml --output ceremony.img
```

Install from crates.io:

```sh
cargo install rite
```

### Editor support

Install the official IDE extensions:

- [VS Code](https://marketplace.visualstudio.com/items?itemName=rite-ly.rite) (Visual Studio Marketplace)
- [IntelliJ IDEA and other JetBrains IDEs](https://plugins.jetbrains.com/plugin/31139-rite-language) (JetBrains Marketplace)

Both bundle the `rite-ls` language server. For other LSP-aware editors, run `rite-ls` directly from the binaries attached to each release ([Editors](https://docs.ritely.io/install/editors.html)).

## Features

- [x] **Ceremony definition and validation** ([structure](https://docs.ritely.io/writing/ceremony-structure.html), [JSON Schemas](https://docs.ritely.io/schema/index.html))
  - [x] YAML definitions for roles, steps, materials, credentials, and outputs
  - [x] `rite check` validates the full definition against its schema and rejects unknown fields and providers
- [x] **Guided execution** ([errors and retries](https://docs.ritely.io/writing/error-handling.html))
  - [x] Interactive TUI; errors are classified and recorded, with operator-driven retries
    - [ ] Resume a ceremony after interruption
    - [ ] Run teardown steps on abort or failure
  - [x] Manual entry: values and secrets typed at the keyboard, including BIP-39 phrases ([manual entry](https://docs.ritely.io/actions/manual-entry.html))
- [x] **Cryptographic operations**
  - [x] Generate RSA-2048/4096, ECDSA-P256/P384, Ed25519, ML-DSA-44/65/87, ML-KEM-512/768/1024, and AES-128/256 keys ([key generation](https://docs.ritely.io/actions/key-generation.html))
  - [x] Sign and verify data ([signatures](https://docs.ritely.io/actions/signatures.html))
  - [x] Wrap, unwrap, and import keys ([key wrapping](https://docs.ritely.io/actions/key-wrapping.html)): CMS, AES-KW, RSA-OAEP, RSA-AES-KEY-WRAP for cloud KMS import, ECDH, and ML-KEM recipients
  - [x] Encrypt and decrypt data with CMS recipients ([data encryption](https://docs.ritely.io/actions/data-encryption.html))
  - [x] Create CSRs and issue certificates ([certificates](https://docs.ritely.io/actions/certificates.html)) with `root_ca`, `sub_ca`, `tls_server`, and CA/Browser Forum TLS profiles; check profile and issuer consistency and validity against the issuer's `notAfter` before signing, then verify the issued certificate against the issuer's key
- [x] **Backends** ([overview](https://docs.ritely.io/backends/overview.html))
  - [x] OpenSSL software backend ([OpenSSL](https://docs.ritely.io/backends/openssl.html))
  - [x] YubiKey: generate keys on-card after management-key authentication, sign with RSA or ECDSA, use ECDH, and set and read back PIN and touch policies ([YubiKey](https://docs.ritely.io/backends/yubikey.html))
    - [ ] Write operations: key import and PIN, PUK, and management-key changes
  - [x] Generic PIV cards: use existing keys to sign and decrypt, and read slot certificates ([PIV](https://docs.ritely.io/backends/piv.html))
  - [x] Authenticate with declared PIN and management-key credentials ([authentication](https://docs.ritely.io/actions/authentication.html))
  - [x] Attest YubiKey keys on-device and verify attestations against named roots ([key attestation](https://docs.ritely.io/actions/key-attestation.html))
  - [ ] TPM 2.0
  - [ ] PKCS#11 (work in progress, not released)
  - [ ] Plugin system for out-of-process backends
- [x] **Secret sharing** ([secret sharing](https://docs.ritely.io/actions/secret-sharing.html))
  - [x] Shamir split and combine for secrets and backend-held keys
  - [x] Show shares on paper as worksheets or BIP-39 phrases, type them back, or encrypt each share to its custodian's key
- [x] **Evidence and verification** ([transcripts](https://docs.ritely.io/evidence/transcript-format.html))
  - [x] Append-only transcripts and `rite verify`
  - [x] Records the platform (OS, container, VM, or Rite Live) and network state for each run
  - [x] Evidence bundles (`rite bundle create`) and verifiable partial disclosures (`rite bundle disclose`) ([evidence bundles](https://docs.ritely.io/evidence/evidence-bundles.html))
  - [x] Random values come from a seed recorded in the transcript; participants can add their own entropy, and `rite verify` re-derives each value. Keys come from the backends.
  - [ ] Hardware-attested execution with TPM quotes
  - [ ] RFC 3161 timestamps
- [x] **Scripts and reports**
  - [x] Generate printed ceremony scripts, worksheets for handwritten values, and audit reports with `rite script` and `rite report`
  - [x] Themeable output via template engine (not yet user-configurable)
- [x] **IDE support** ([editors](https://docs.ritely.io/install/editors.html))
  - [x] VS Code and IntelliJ extensions with diagnostics, completion, hover, navigation, references, and symbols
  - [x] Initial semantic highlighting for expressions and reference categories, and inlay hints for step labels
  - [x] Live script preview in VS Code follows unsaved edits
  - [ ] Code lens for `check`, dry-run, and run
  - [ ] Code actions for common diagnostics
- [x] **Isolation and deployment**
  - [x] Docker image for containerised execution ([Docker](https://docs.ritely.io/install/docker.html))
  - [x] Rite Live runs ceremonies from USB ([Rite Live](https://github.com/rite-ly/rite/blob/main/docs/development/img.md))
    - [x] Release images include build attestations; `rite-img` adds the ceremony as a reproducible layer
    - [x] Participants can check the written drive against a published hash; dm-verity checks every block the system reads
    - [x] Includes YubiKey PIV support, a toolbox terminal, and an output partition readable by Linux, macOS, and Windows
    - [ ] Secure Boot signing

## Design

Ceremonies are human protocols with machine assistance: operators, witnesses, and physical steps are part of the protocol, not peripheral to it.

- **Evidence over execution** — the transcript is the product; guided execution is how you produce it
- **Error modes are first-class** — retries, aborts, and deviations are explicit
- **Trust boundaries must be explicit** — the tool distinguishes machine-verifiable facts from human attestations
- **One structure, many outputs** — a ceremony definition should produce guided execution, printable checklists, and verification artifacts

## License

Licensing is split per crate. 
The `rite-sdk`, `rite-model`, and `rite-resolver` crates are dual-licensed under `Apache-2.0 OR MIT`, so backend authors and third-party tooling can integrate with Rite without GPL obligations. 
The runtime, stdlib, OpenSSL backend, CLI, and language server are licensed under `GPL-3.0-only`.
