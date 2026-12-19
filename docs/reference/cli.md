# CLI

`rite` is a single command with subcommands for the ceremony lifecycle: validating a definition,
preparing a printed script, running the ceremony, and verifying, packaging, and reporting on the
result.

- [`rite check`](#rite-check): validate a ceremony definition
- [`rite script`](#rite-script): generate a printable HTML protocol
- [`rite run`](#rite-run): run a ceremony interactively
- [`rite verify`](#rite-verify): verify a transcript's integrity
- [`rite bundle create`](#rite-bundle-create): package a run as an evidence bundle
- [`rite bundle disclose`](#rite-bundle-disclose): derive a disclosure from a bundle
- [`rite report`](#rite-report): generate an HTML post-ceremony report

[Getting started](../getting-started.md) walks through these commands on a real ceremony. The
[CLI help](cli-help.md) lists every command's flags.

## Environment variables

The `--param`, `--role`, and `--material` inputs accepted by `rite check`, `rite run`, and
`rite script` can also come from the environment. This is useful in CI or when a value should not
appear in shell history:

- `RITE_PARAM_<NAME>` sets parameter `<NAME>`.
- `RITE_ROLE_<ROLE_ID>` assigns a person to `<ROLE_ID>`.
- `RITE_MATERIAL_<NAME>` provides material `<NAME>` as a path or identifier.

A command-line flag takes precedence over the matching environment variable. The name after the
prefix is case-insensitive. For example, `RITE_ROLE_CRYPTO_OFFICER` and
`RITE_ROLE_crypto_officer` are equivalent.

`rite run` also reads `RITE_BACKEND_MODULE_<NAME>`, the module path of PKCS#11 backend `<NAME>`.
`--backend-module` takes precedence over it. As with the other variables, the name after the prefix
is case-insensitive. For example, `RITE_BACKEND_MODULE_ROOT_CA` names the module of backend
`root_ca`. See
[PKCS#11 tokens](../backends/overview.md#pkcs11-tokens).

```sh
export RITE_ROLE_CRYPTO_OFFICER="Alice Rivera"
rite run ceremony.rite.yaml
```

## `rite check`

`rite check` validates a ceremony definition without running it. It reports diagnostics for
missing references, undefined roles, schema errors, and unsupported actions. On success, it
reports a summary.

`rite check` takes the path of a ceremony definition:

```sh
rite check ceremony.rite.yaml
```

It also accepts a role and a parameter at validation time:

```sh
rite check ceremony.rite.yaml \
  --role crypto_officer="Alice Rivera" \
  --param org="Example Corp"
```

## `rite script`

`rite script` generates a self-contained, printable HTML protocol called the printed script.
Participants complete it by hand during the ceremony. Before writing the script, the command fills
the parameter and role tables with values supplied through `--param`, `--role`, the environment,
or defaults, and substitutes resolved `${param.<name>}` references in step descriptions, prompts,
attestation statements, and action parameters. Expressions that depend on the run (such as
`${artifact.<id>}`) stay visible as expressions. When a step shows a value to write down, the
command also writes a worksheet for that value in `ceremony.worksheets.html`.

The command writes `ceremony.html` next to the ceremony definition:

```sh
rite script ceremony.rite.yaml
```

The command accepts an organization name, logo, accent color, and output path:

```sh
rite script ceremony.rite.yaml \
  --brand-name "Example Corp" \
  --logo ./assets/logo.png \
  --accent "#1f3a5f" \
  -o protocol.html
```

## `rite run`

`rite run` runs a ceremony interactively and records every step in an append-only transcript. It
writes a timestamped output directory containing an `artifacts/` directory and `transcript.jsonl`.
It also prints the transcript fingerprint.

The terminal UI is auto-detected for an interactive run:

```sh
rite run ceremony.rite.yaml
```

The `-o` flag sets the output directory:

```sh
rite run ceremony.rite.yaml -o ./ceremonies
```

For non-interactive runs in CI, `--frontend headless` answers prompts that do not require a person:

```sh
rite run ceremony.rite.yaml --frontend headless
```

## `rite verify`

`rite verify` checks the transcript's integrity, including its append-only hash chain and
re-derived entropy. For a run directory or bundle, it also checks artifact digests. For details
about what verification establishes and how bundle verification works, see
[Transcripts](../evidence/transcript-format.md) and
[Evidence bundles](../evidence/evidence-bundles.md).

`rite verify` accepts a run directory:

```sh
rite verify ./root-signing-key-ceremony-20260101T120000
```

`rite verify` also accepts a standalone transcript file:

```sh
rite verify transcript.jsonl
```

The `--allow-truncated` flag accepts a transcript from an interrupted run that has no terminal fact:

```sh
rite verify ./root-signing-key-ceremony-20260101T120000 --allow-truncated
```

`rite verify` also accepts an evidence bundle or disclosure:

```sh
rite verify ./root-ca-bundle
```

## `rite bundle create`

`rite bundle create` packages a run as an evidence bundle. For bundle contents and verification,
see [Evidence bundles](../evidence/evidence-bundles.md).

The command accepts a run directory, a ceremony definition, and an output path:

```sh
rite bundle create ./root-signing-key-ceremony-20260101T120000 \
  --definition ceremony.rite.yaml \
  -o ./root-ca-bundle
```

The `--without-definition` flag leaves the definition out:

```sh
rite bundle create ./root-signing-key-ceremony-20260101T120000 \
  --without-definition \
  -o ./root-ca-bundle
```

## `rite bundle disclose`

`rite bundle disclose` derives a disclosure from a bundle. See
[Evidence bundles](../evidence/evidence-bundles.md) for disclosure contents and behavior.

```sh
rite bundle disclose ./root-ca-bundle --level public -o ./root-ca-public
```

See the [sample public disclosure report](../demo/demo-disclosure-report.html).

## `rite report`

`rite report` generates a self-contained, human-readable HTML report from a transcript. The report
is suitable for stakeholders and auditors. Unlike `rite verify`, it does not re-check integrity.

The command writes `report.html` next to the transcript:

```sh
rite report ./root-signing-key-ceremony-20260101T120000
```

A report can also be generated from a bundle or disclosure. A disclosure's report shows only what
the disclosure holds and identifies the withheld facts:

```sh
rite report ./root-ca-public
```

`--brand-name` and `-o` brand the report and set its output path:

```sh
rite report ./root-signing-key-ceremony-20260101T120000 \
  --brand-name "Example Corp" \
  -o report.html
```
