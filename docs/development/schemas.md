# Regenerating the JSON Schemas

The JSON Schemas in [`docs/schema/`](../schema/) are generated from code; what they describe
is in [its README](../schema/).

The schemas are generated from the Rust types that read and write the files, by the tests of `rite-model`, and a test
fails when the committed files differ.

The transcript and bundle descriptions are not the Rust doc comments. They are written for readers of the files, as a
`schemars(description = "...")` attribute on each type, variant and field, so editing the code's documentation never
changes a schema. An item without one falls back to its doc comment, so a new fact or field needs one.

After a change to those types or descriptions:

```sh
RITE_UPDATE_SCHEMA=1 cargo test -p rite-model schema
```

The ceremony schema is generated from the types the definition is read into and the parameters of each action, by the
tests of `rite-resolver`. Its descriptions are the doc comments of those types, their fields and the `ActionType`
variants, so those are written for ceremony authors and notes for contributors go in `//` comments. A test fails when a
field has no description or one holds Rust syntax.

```sh
RITE_UPDATE_SCHEMA=1 cargo test -p rite-resolver schema
```
