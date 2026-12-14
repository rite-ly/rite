# CLI help

The full `--help` output for every `rite` command, reproduced verbatim. For
explanations and examples, see the [CLI](cli.md) page.

## Exit codes

```text
0  Success
1  A negative result or bad input (invalid ceremony, failed verification)
2  A usage error, or an unexpected internal fault
```

## `rite check`

```text
Validate a ceremony definition without running it

Resolves the ceremony and reports diagnostics (missing references, undefined roles, schema errors, actions unsupported by this build), or a summary of what it contains.

Usage: rite check [OPTIONS] <FILE>

Arguments:
  <FILE>
          Path to the ceremony YAML file

Options:
      --stdin
          Read the ceremony from stdin instead of FILE

          FILE still names it: diagnostics point at it and material paths resolve against its directory. For an editor that checks a buffer it has not saved.

      --param <NAME=VALUE>
          Set a ceremony parameter

      --role <ROLE_ID=PERSON>
          Assign a person to a role

      --material <NAME=PATH_OR_ID>
          Provide a material source

          Use `NAME=@PATH` for a file on disk, or `NAME=IDENTIFIER` for a pre-provisioned material.

  -h, --help
          Print help (see a summary with '-h')

Environment variables:
  RITE_PARAM_<NAME>     Set a ceremony parameter (like --param)
  RITE_ROLE_<ROLE_ID>   Assign a person to a role (like --role)
  RITE_MATERIAL_<NAME>  Provide a material source (like --material)

The name after the prefix is case-insensitive (RITE_ROLE_CRYPTO_OFFICER and
RITE_ROLE_crypto_officer are equivalent).
A command-line flag takes precedence over the matching variable.
```

## `rite script`

```text
Render a ceremony as a printable protocol

Produces a self-contained HTML document that participants follow and complete by hand during the ceremony. When a step shows a value to write down, also produces the worksheets: one page per such step, with the encoding's fixed parts printed and a box for every character.

Usage: rite script [OPTIONS] <FILE>

Arguments:
  <FILE>
          Path to the ceremony YAML file

Options:
      --stdin
          Read the ceremony from stdin instead of FILE

          FILE still names it: diagnostics point at it, material paths resolve against its directory, and the default script path sits beside it. The worksheets are written only when `--worksheets` names a path. For an editor that renders a buffer it has not saved.

  -o, --output <OUTPUT>
          Output path (`-` for stdout)

          Defaults to the ceremony file name with the document extension, next to the source.

      --worksheets <PATH>
          Output path of the worksheets, written when a step shows a value to write down

          One page per such step, printed once and kept with the value. Defaults to the script's path with `.worksheets.html`, or, when the script goes to stdout, the ceremony file's.

      --theme <THEME>
          Document theme

          Possible values:
          - formal: Formal serif "ceremony protocol" look

          [default: formal]

      --brand-name <NAME>
          Organization name in the header

      --logo <PATH>
          Logo image for the header

      --accent <COLOR>
          Accent color (hex, e.g. `#1f3a5f`)

      --param <NAME=VALUE>
          Set a ceremony parameter

      --role <ROLE_ID=PERSON>
          Assign a person to a role

      --material <NAME=PATH_OR_ID>
          Provide a material source

          Use `NAME=@PATH` for a file on disk, or `NAME=IDENTIFIER` for a pre-provisioned material.

  -h, --help
          Print help (see a summary with '-h')

Environment variables:
  RITE_PARAM_<NAME>     Set a ceremony parameter (like --param)
  RITE_ROLE_<ROLE_ID>   Assign a person to a role (like --role)
  RITE_MATERIAL_<NAME>  Provide a material source (like --material)

The name after the prefix is case-insensitive (RITE_ROLE_CRYPTO_OFFICER and
RITE_ROLE_crypto_officer are equivalent).
A command-line flag takes precedence over the matching variable.
```

## `rite run`

```text
Run a ceremony and record its transcript

Walks the operator and witnesses through each step, performs the machine-verifiable actions, and writes a timestamped output directory with the artifacts and an append-only transcript.

Usage: rite run [OPTIONS] <FILE>

Arguments:
  <FILE>
          Path to the ceremony YAML file

Options:
      --param <NAME=VALUE>
          Set a ceremony parameter

      --role <ROLE_ID=PERSON>
          Assign a person to a role

      --material <NAME=PATH_OR_ID>
          Provide a material source

          Use `NAME=@PATH` for a file on disk, or `NAME=IDENTIFIER` for a pre-provisioned material.

      --no-prompt
          Do not prompt for missing parameters

      --dry-run
          Rehearse with mock backends instead of using configured backends

  -o, --output <OUTPUT>
          Parent directory for run output (default: current directory)

      --no-transcript
          Keep the transcript in memory instead of writing it to disk

      --frontend <FRONTEND>
          Interface for the ceremony (selected automatically when omitted)

          Rite uses `tui` when stdout is a terminal and this build includes the `tui` feature; otherwise it uses `console`.

          Possible values:
          - tui:      Interactive terminal interface; selected by default when stdout is a terminal
          - console:  Plain-text interface that reads from stdin and writes to stdout
          - headless: Automatically answer supported prompts; intended for CI and smoke tests

      --backend-module <NAME=PATH>
          Load a PKCS#11 backend's module from PATH

          The module is the vendor's library, and where it is installed depends on the machine. This takes precedence over a default `module` in the ceremony. `RITE_BACKEND_MODULE_<NAME>` sets it too, with the backend name in capitals and `-` written `_`; the flag wins.

  -h, --help
          Print help (see a summary with '-h')

Environment variables:
  RITE_PARAM_<NAME>     Set a ceremony parameter (like --param)
  RITE_ROLE_<ROLE_ID>   Assign a person to a role (like --role)
  RITE_MATERIAL_<NAME>  Provide a material source (like --material)

The name after the prefix is case-insensitive (RITE_ROLE_CRYPTO_OFFICER and
RITE_ROLE_crypto_officer are equivalent).
A command-line flag takes precedence over the matching variable.
```

## `rite verify`

```text
Verify a ceremony transcript's integrity

Re-checks the append-only hash chain, re-derives the recorded entropy, checks that each issued certificate carries the serial drawn for it, and, for a run directory or a bundle, re-hashes the artifacts against their recorded digests and reads each wrapped key back to confirm it was produced the way the transcript says. For a bundle, it also checks the index and the ceremony definition, and for a disclosure, that exactly the facts above its level are withheld. Verification shows internal consistency only: compare the printed fingerprint with the one the operators wrote down to tie the transcript to the ceremony they witnessed.

Usage: rite verify [OPTIONS] <FILE>

Arguments:
  <FILE>
          Transcript file, run output directory, or evidence bundle

Options:
      --allow-truncated
          Accept a transcript with no terminal fact (an interrupted run)

          By default a truncated transcript fails verification: cutting it at a line boundary leaves the hash chain intact, so truncation must be opted into.

  -h, --help
          Print help (see a summary with '-h')
```

## `rite bundle create`

```text
Package a run as an evidence bundle

Copies the transcript, the ceremony definition it ran from, and the artifacts it records into a bundle directory with an index. Every file is checked against the transcript on the way in; opened content is never bundled.

Usage: rite bundle create [OPTIONS] --output <DIR> <RUN_DIR>

Arguments:
  <RUN_DIR>
          Run output directory produced by `rite run`

Options:
      --definition <FILE>
          Ceremony YAML the run was resolved from

          Checked against the template digest the transcript records. A file that does not match is refused, so the bundle always holds the definition that actually ran.

      --without-definition
          Leave the ceremony definition out of the bundle

  -o, --output <DIR>
          Bundle directory to create; it must not exist

      --allow-truncated
          Accept a transcript with no terminal fact (an interrupted run)

  -h, --help
          Print help (see a summary with '-h')
```

## `rite bundle disclose`

```text
Derive a disclosure from an evidence bundle

Withholds every fact recorded above a level, keeping its commitment, so the disclosed transcript verifies to the same fingerprint as the complete one. Carries only the artifacts whose facts it discloses, and never the ceremony definition.

Usage: rite bundle disclose --level <LEVEL> --output <DIR> <BUNDLE>

Arguments:
  <BUNDLE>
          Complete bundle produced by `rite bundle create`

Options:
      --level <LEVEL>
          Widest audience to disclose to: a level name (`public`, `restricted`, `confidential`) or its number

          Every fact recorded at this level or below is disclosed; every fact above it is withheld, keeping its commitment.

  -o, --output <DIR>
          Disclosure directory to create; it must not exist

  -h, --help
          Print help (see a summary with '-h')
```

## `rite report`

```text
Render a post-ceremony report from a transcript

Produces a self-contained HTML report of a completed run, for stakeholders and auditors.

Usage: rite report [OPTIONS] <TRANSCRIPT>

Arguments:
  <TRANSCRIPT>
          Transcript file, run output directory, or evidence bundle

          Accepts a `transcript.jsonl` file, or a directory that contains one: the output directory of `rite run`, a bundle from `rite bundle create`, or a disclosure from `rite bundle disclose`.

Options:
  -o, --output <OUTPUT>
          Output path (`-` for stdout)

          Defaults to `report.html` next to the transcript.

      --theme <THEME>
          Document theme

          Possible values:
          - formal: Formal serif "ceremony protocol" look

          [default: formal]

      --brand-name <NAME>
          Organization name in the header

      --logo <PATH>
          Logo image for the header

      --accent <COLOR>
          Accent color (hex, e.g. `#1f3a5f`)

  -h, --help
          Print help (see a summary with '-h')
```

## `rite completions`

```text
Print a shell completion script

Usage: rite completions <SHELL>

Arguments:
  <SHELL>  Shell to generate completions for [possible values: bash, elvish, fish, powershell, zsh]

Options:
  -h, --help  Print help
```

## `rite version`

```text
Print version and build information

Usage: rite version [OPTIONS]

Options:
      --verbose  Print build and environment details
  -h, --help     Print help
```
