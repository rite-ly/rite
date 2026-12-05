# Getting started

Install `rite`, run an example key ceremony, and verify its transcript. The ceremony uses only
the OpenSSL backend and requires no hardware.

## Install

Install Rite with Homebrew:

```sh
brew tap rite-ly/tap
brew install rite
rite version
```

[Install Rite](install/install.md) covers release files, Docker, Cargo, and which builds support
PIV and YubiKey.

## Get a ceremony

Download the example ceremony definition. It generates an offline root signing key, issues its
self-signed certificate, and records a witness attestation.

```sh
curl -O https://raw.githubusercontent.com/rite-ly/rite/main/examples/showcase/demo.rite.yaml
```

The file is plain YAML. It declares its roles, sections, steps, attestations, and run-specific
values.

## Validate

Run `rite check` before the ceremony. The command reports missing references, undefined roles,
and schema errors.

```sh
rite check demo.rite.yaml
```

## Prepare the printed script

`rite script` produces a printable HTML protocol for participants to complete by hand during the
ceremony. The printed script is archived alongside the digital transcript. The command writes
`demo.html`.

```sh
rite script demo.rite.yaml
```

See [a rendered sample script](demo/demo-script.html).

## Run the ceremony

`rite run` guides the operator and witness through each step in an interactive terminal. It records
every step in an append-only transcript.

```sh
rite run demo.rite.yaml
```

Follow the prompts to advance through the steps. The runtime generates the key pair, builds the
certificate signing request, issues the certificate, and collects attestations from each role.
When the ceremony completes, Rite prints the transcript fingerprint and writes a timestamped
output directory:

```text
demo-root-signing-key-ceremony-20260705T142200
├── artifacts
│   ├── root_cert.pem
│   └── root_public_key.pem
└── transcript.jsonl
```

Rite writes artifacts as it produces them. The transcript records each step, role, attestation,
and artifact digest.

## Verify the transcript

`rite verify` checks that the transcript is internally consistent.

```sh
rite verify demo-root-signing-key-ceremony-*
```

> [!NOTE]
> The transcript is an append-only JSONL file. `rite verify` recomputes each recorded digest,
> checks the chain, and prints the transcript fingerprint. Compare the fingerprint with the one
> participants wrote on paper at the end of the ceremony. Matching fingerprints show that the
> transcript has not been edited since. See
> [What `rite verify` proves](evidence/transcript-format.md#what-rite-verify-proves).

To verify a sample transcript without running the ceremony, download the
[sample transcript](demo/demo-bundle/transcript.jsonl) from a completed run. Then run
`rite verify transcript.jsonl`.

Package the run as an evidence bundle with the ceremony definition it used. Then derive a public
disclosure that withholds everything above the `public` level. See
[Evidence bundles](evidence/evidence-bundles.md). The bundle and disclosure verify to the same
fingerprint:

```sh
rite bundle create demo-root-signing-key-ceremony-* --definition demo.rite.yaml -o demo-bundle
rite bundle disclose demo-bundle --level public -o demo-public
rite verify demo-public
```

Generate a human-readable audit document for stakeholders. The command writes `report.html`.

```sh
rite report demo-root-signing-key-ceremony-*
```

See [a rendered sample report](demo/demo-report.html).

## Next steps

- [CLI](reference/cli.md) describes each command, and [CLI help](reference/cli-help.md) lists every
  option.
- Explore more [example ceremonies](https://github.com/rite-ly/rite/tree/main/examples), including
  an air-gapped offline backup and a dice-based entropy ceremony.
- Read [Security Ceremonies: Why Secure Systems Are More Than Math](https://ritely.io/blog/security_ceremonies/)
  for the reasoning behind the model.
- Write a ceremony definition with editor support from [Editors](install/editors.md) for VS Code
  and JetBrains.
