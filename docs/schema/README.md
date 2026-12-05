# JSON Schemas

JSON Schemas (draft 2020-12) describe the files `rite` reads and writes. Other tools can use them
to check those files without Rust:

- [`ceremony.schema.json`](ceremony.schema.json): a ceremony definition, `*.rite.yaml`
- [`transcript.schema.json`](transcript.schema.json): one line of `transcript.jsonl` (the first
  line is the header; the remaining lines are complete or withheld facts)
- [`bundle.schema.json`](bundle.schema.json): the `bundle.json` index of an evidence bundle

For what the files mean and how the chain is computed, see
[Transcripts](../evidence/transcript-format.md) and
[Evidence bundles](../evidence/evidence-bundles.md).

Each schema describes one format version. The version is pinned in the header's `rite_transcript`
and `vocabulary`, and in the index's `rite_bundle`. Integers are bounded to `±(2^53 - 1)`, the
range the transcript's canonical form writes.

## Versions and URLs

Before 1.0, all three version numbers are 0. The formats change between releases without a new
number. See [Transcripts](../evidence/transcript-format.md#versions). Each release publishes its
schemas at release-specific URLs. Those URLs are the schemas' `$id` values:

```text
https://ritely.io/schemas/<version>/ceremony.schema.json
https://ritely.io/schemas/<version>/transcript.schema.json
https://ritely.io/schemas/<version>/bundle.schema.json
```

A published schema never changes. A transcript is therefore checked against the schema of the
release that wrote it. `rite` writes that URL as `$schema` at the top of `bundle.json`, where
editors use it to validate the index. `rite` also writes the URL on the first line of
`transcript.jsonl`, outside the committed header. Editors do not apply a schema to each line of a
JSON Lines file, so the transcript URL is for tools that read it.

A schema checks the shape of a file, not its integrity. It does not recompute a line's `leaf` or
`chain`, check that a fact is in canonical form, check that each level is declared in the header,
or check a disclosure against its threshold. `rite verify` checks those.

The transcript schema lists the fact types in its vocabulary and refuses any other type. A reader
of the transcript format accepts a fact type from a newer vocabulary and counts it as unknown. A
tool that wants the same behavior checks the header's `vocabulary` before validating the facts.

## The ceremony definition

`ceremony.schema.json` is the schema `rite check` applies to a definition. It checks each step's
`with` block against that action's parameters. A key the schema does not name is an error at every
level. Each action also specifies what its step requires, including a `backend` where needed and
the `reads` inputs it takes.

Any value under `with` may instead be an expression, a string containing `${`. Its value is known
only when the step runs, so `rite run` checks it then. `rite check` checks more than the schema. It
checks that references resolve, that each artifact is produced before it is read, and that rules
across several `with` values hold, such as a threshold no larger than the number of shares.

Each action and field named in the schema has a description for ceremony authors. Some field
values, such as a duty's `type`, also have descriptions. Where `rite check` supplies the wording
of a rule, the schema provides the same wording as `errorMessage` and `patternErrorMessage`.
Editors built on VS Code's JSON Schema support show those messages in place of their own.

The [editor extensions](../install/editors.md) run `rite-ls`. It validates definitions against the
same schema and applies all additional validation performed by `rite check`. An editor with an
extension does not need a schema mapping.
