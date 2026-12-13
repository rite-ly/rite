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

- [x] **Ceremony DSL** — roles, steps, materials, outputs
- [x] **Guided execution** — `rite run`
  - [x] Interactive TUI
  - [x] Error handling (taxonomy, operator-driven retry)
    - [ ] Ceremony resumption after interruption
    - [ ] Teardown act on abort or failure
- [x] **Cryptographic backends**
  - [x] OpenSSL: RSA, ECDSA-P256/P384, Ed25519, signing, wrapping, PKI
    - [x] Key wrapping: CMS AuthEnvelopedData, RSA-OAEP, RSA-AES-KEY-WRAP (cloud KMS import)
    - [x] Post-quantum: ML-DSA-44/65/87 signatures and certificates
    - [x] Post-quantum: ML-KEM-512/768/1024 key encapsulation for wrapping (needs OpenSSL 3.6+)
  - [x] Hardware backends
    - [x] YubiKey PIV: key generation, signing, certificate read, on-device attestation
      - [ ] Write operations (key import, PIN/PUK and management-key changes)
    - [ ] TPM 2.0
    - [ ] PKCS#11
  - [ ] Plugin system for out-of-process backends
- [x] **Secret sharing** — Shamir split and combine, shares written on paper and typed back ([secret sharing](https://docs.ritely.io/actions/secret-sharing.html))
- [x] **Manual entry** — values and secrets typed at the keyboard, BIP-39 phrases included ([manual entry](https://docs.ritely.io/actions/manual-entry.html))
- [x] **Evidence and verification**
  - [x] Transcript generation and `rite verify`
  - [x] Evidence bundles (`rite bundle create`) and verifiable partial disclosure (`rite bundle disclose`)
  - [x] Verifiable randomness
  - [ ] Hardware-attested execution (TPM PCR measurements and signed quotes)
  - [ ] RFC3161 trusted timestamps
- [x] **Output formats**
  - [x] Script and report generation (`rite script`, `rite report`)
  - [x] Printed worksheets for values written by hand
  - [x] Themeable output via template engine (not yet user-configurable)
- [x] **IDE support** — VS Code, IntelliJ
  - [x] Language server: diagnostics, completion, hover, go-to-definition, references, symbols
  - [x] Semantic-token highlighting (initial: expressions and reference categories)
  - [x] Inlay hints (initial: step labels)
  - [ ] Code lens for in-editor `check` / dry-run / run
  - [ ] Live script preview pane
  - [ ] Code actions for common diagnostics
- [x] **Isolation and deployment**
  - [x] Docker image for containerised execution
  - [x] Rite Live: run a ceremony from a USB drive, on a read-only system that runs only Rite ([Rite Live](https://github.com/rite-ly/rite/blob/main/docs/development/img.md))
    - [x] A Live system with each release, with build attestations; `rite-img` adds the ceremony as its own layer, reproducibly
    - [x] Participants check the written drive against a published hash, and dm-verity checks every block the system reads
    - [x] YubiKey PIV, and a toolbox in a second terminal (`openssl`, `ykman`, `pkcs11-tool`, `qrencode`, ...)
    - [x] Outputs on a partition that Linux, macOS and Windows read
    - [ ] Live system identity and network state recorded in the transcript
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
