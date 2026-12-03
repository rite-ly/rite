# Getting started

This guide takes you through a complete key ceremony end to end: install `rite`,
run a real ceremony, and verify its transcript. It uses only the OpenSSL backend,
so no hardware is required to follow along.

## Install

With Homebrew:

```sh
brew tap rite-ly/tap
brew install rite
rite version
```

[Install Rite](install/install.md) covers the release files, Docker, Cargo, and which
builds support PIV and YubiKey.

## Get a ceremony

Download the example ceremony used in the demo. It generates an offline root
signing key, issues its self-signed certificate, and records a witness
attestation.

```sh
curl -O https://raw.githubusercontent.com/rite-ly/rite/main/examples/showcase/demo.rite.yaml
```

The file is plain YAML. Roles, sections, steps, and attestations are all
readable at a glance, and every run-specific value is declared explicitly.

## Validate

Before running anything, check that the ceremony is well formed. `rite check`
catches missing references, undefined roles, and schema errors.

```sh
rite check demo.rite.yaml
```

## Prepare the printed script

`rite script` produces a printable HTML protocol that participants complete by
hand during the ceremony, archived alongside the digital transcript.

```sh
rite script demo.rite.yaml   # writes demo.html
```

[View a rendered sample script](demo/demo-script.html)

## Execute

`rite run` walks the operator and witness through each step in an interactive
terminal, recording every action in an append-only transcript.

```sh
rite run demo.rite.yaml
```

Advance through the steps as prompted. The runtime generates the keypair, builds
the certificate signing request, issues the certificate, and collects the
attestations from each role. On completion it prints the transcript fingerprint
and writes a timestamped output directory:

```
demo-root-signing-key-ceremony-20260705T142200
├── artifacts
│   ├── root_cert.pem
│   └── root_public_key.pem
└── transcript.jsonl
```

Artifacts are written as they are produced. The transcript records every step,
role, attestation, and artifact hash.

## Verify

This is what separates a ceremony from a checklist. `rite verify` confirms the
transcript is internally consistent and has not been altered since the ceremony
ran.

```sh
rite verify demo-root-signing-key-ceremony-*
```

> [!NOTE]
> The transcript is an append-only JSONL file. `rite verify` recomputes every
> recorded hash and checks the chain, then prints the transcript fingerprint.
> Compare it with the fingerprint the participants wrote on paper at the end of
> the ceremony: if they match, the transcript has not been edited since.

Want to try it without running the ceremony yourself? Download the
[sample transcript](demo/demo-bundle/transcript.jsonl) from a completed run and
verify it: `rite verify transcript.jsonl`.

Package the run as an evidence bundle, with the ceremony definition it ran
from, and derive a public disclosure that withholds everything above the
`public` level. Both verify to the same fingerprint:

```sh
rite bundle create demo-root-signing-key-ceremony-* --definition demo.rite.yaml -o demo-bundle
rite bundle disclose demo-bundle --level public -o demo-public
rite verify demo-public
```

Generate a human-readable audit document for stakeholders:

```sh
rite report demo-root-signing-key-ceremony-*   # writes report.html
```

[View a rendered sample report](demo/demo-report.html)

## Next steps

- See the [CLI reference](reference/cli.md) for every command and its options.
- Explore more ceremonies in the [`examples/`](https://github.com/rite-ly/rite/tree/main/examples)
  directory, including an air-gapped offline backup and a dice-based entropy ceremony.
- Read [Security Ceremonies: Why Secure Systems Are More Than Math](https://ritely.io/blog/security_ceremonies/)
  for the reasoning behind the model.
- Author your own ceremony with editor support from the VS Code and IntelliJ extensions.
