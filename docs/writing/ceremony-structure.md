# Ceremony structure

A ceremony definition is a YAML document, usually named `*.rite.yaml`. Its top-level fields declare
the ceremony, its inputs, and its ordered sections of steps.

```yaml
version: "0.3"
name: "Root key ceremony"

output:
  root_public_key:
    type: public_key

roles:
  crypto_officer:
    name: "Crypto Officer"

backends:
  openssl:
    provider: openssl

sections:
  keygen:
    role: ${role.crypto_officer}
    steps:
      generate_root_key:
        action: generate_key
        backend: openssl
        with:
          algorithm: ECDSA-P384
        creates: root_keypair
      export_public_key:
        action: export_public
        backend: openssl
        reads: ${artifact.root_keypair}
        creates: root_public_key
```

## Top-level fields

`version`, `name`, `roles`, and `sections` are required. The format version is `"0.3"`. `rite check`
rejects unknown top-level fields.

| Field | Required | Holds | Details |
|---|---|---|---|
| `version` | yes | Definition format version | |
| `name` | yes | Ceremony name | |
| `description` | | Ceremony description | |
| `roles` | yes | Roles taking part | [Roles](#roles) |
| `parameters` | | Values supplied for a run | [Parameters](#parameters) |
| `backends` | | Backend configurations | [Overview and configuration](../backends/overview.md) |
| `credentials` | | Credentials associated with backends | [Materials, artifacts, and credentials](artifacts-and-credentials.md#credentials) |
| `materials` | | Files, physical items, and backend-held keys | [Materials, artifacts, and credentials](artifacts-and-credentials.md) |
| `prerequisites` | | Conditions printed as a checklist before the ceremony | |
| `acts` | | Groups of sections in the script and report | [Sections and steps](#sections-and-steps) |
| `sections` | yes | Ordered sections of steps | [Sections and steps](#sections-and-steps) |
| `output` | | Artifacts to write to the run's `artifacts/` directory | [Outputs](artifacts-and-credentials.md#outputs) |
| `after` | | Duties printed as a checklist after the run | |

## Roles

Declare each role under `roles`, keyed by its ID. Set `name` for the display name and `person` for
the assigned person. If `name` is omitted, Rite derives it from the role ID. Reference a role as
`${role.<id>}`.

## Sections and steps

A section can have a `name`, `description`, a default `role`, and a `steps` mapping. Each step has
an ID and an `action`. The `action` names what the step does.

A step can also set these fields:

- `role` assigns the step to a role. It defaults to the section's role.
- `backend` names a backend declared under `backends`.
- `reads` supplies the action's inputs, using the input names that action expects.
- `with` supplies parameters for the action.
- `creates` names the artifact produced by the step.
- `description` describes the step in the script and on screen.
- `preconditions` lists conditions a person confirms before the step runs.
- `retry` defaults to prompting the operator to retry or abort after a transient failure. See
  [Errors and retries](error-handling.md) for the retry rules.
- `silent: true` continues to the next step without pausing.

The action determines which inputs and parameters a step accepts. See the relevant action page for
their details. Reference parameters, roles, artifacts, and credentials with their respective
`${...}` namespaces. See [Expressions and conventions](dsl-conventions.md) for expression syntax and
quoting.

Rite runs sections and steps in the order they are written. Acts do not change that order. Declare
`acts` as a list of entries with an `id`, and optionally a `name` and `description`. Set a section's
`act` to the ID of its act to group that section in the script and report.

## Parameters

Declare each parameter under `parameters` with a `type`. The supported types are `string`, `date`,
`integer`, and `boolean`. A date uses `YYYY-MM-DD` format. Set `default` to use a value when none is
supplied. A parameter without a default is required. Reference a parameter as `${param.<name>}`.

Rite records a `parameter_bound` fact for each value used in a run. The [CLI](../reference/cli.md)
describes how to supply parameter values.
