# Evidence bundles

A run leaves a directory containing the transcript and artifacts the ceremony wrote. An evidence
bundle packages that record with the ceremony definition used for the run. Keep or share a bundle.
A disclosure is a bundle that withholds part of the record for a wider audience.

A bundle and every disclosure made from it verify to the same transcript fingerprint, written on
paper at the end of the ceremony.

## Creating a bundle

```sh
rite bundle create root-ca-20260926T101500 --definition root-ca.rite.yaml -o root-ca-bundle
```

`rite bundle create` copies the transcript, definition, and artifacts into a new directory. It
checks each file as it copies it:

- The transcript must verify, withhold nothing, and end with `ceremony_completed` or
  `ceremony_failed`. The `--allow-truncated` flag accepts an interrupted run.
- The definition must match the digest recorded by `ceremony_started`. The
  `--without-definition` flag leaves it out on purpose.
- Each artifact must match the digest recorded by its `artifact_written` fact.

Opened content, including decrypted data and recovered secrets, is never bundled. An artifact
missing from the run directory is left out. The command's output names both. If a check fails,
the command removes the partial bundle. Only the file owner can read the files it writes.

## Layout

```text
root-ca-bundle/
  bundle.json                    the index
  transcript.jsonl
  definition/ceremony.rite.yaml
  artifacts/root_cert.pem
  artifacts/root_public_key.pem
```

A bundle is a directory. To send one, archive it with any tool and verify the extracted
directory.

`bundle.json` lists each file with its role and names the transcript fingerprint:

```json
{
  "$schema": "https://ritely.io/schemas/<version>/bundle.schema.json",
  "rite_bundle": 0,
  "kind": "complete",
  "fingerprint": "sha256:...",
  "files": [
    { "path": "transcript.jsonl", "role": "transcript" },
    { "path": "definition/ceremony.rite.yaml", "role": "definition" },
    { "path": "artifacts/root_cert.pem", "role": "artifact", "name": "root_cert" }
  ]
}
```

The index holds no digests. The transcript already records a digest for every file the index
lists, so the index needs no protection of its own. `rite verify` checks the index against the
files and transcript.

## Disclosures

```sh
rite bundle disclose root-ca-bundle --level public -o root-ca-public
```

For confidentiality levels and withheld-line commitments, see
[Transcripts](transcript-format.md#confidentiality-levels). `rite bundle disclose` keeps facts at
or below the specified level, given by name or number, and withholds the rest. The disclosure
verifies to the same fingerprint as the complete bundle.

A disclosure carries an artifact only when the fact that recorded it is disclosed. It never
carries the ceremony definition because the definition can name people and parameter values. Its
index says `"kind": "disclosure"` and gives the `threshold`.

## Verifying a bundle or disclosure

```sh
rite verify root-ca-bundle
rite verify root-ca-public
```

For a bundle, `rite verify` checks the transcript as it does for a run. It then checks the index:
the fingerprint it names, every file it lists, the definition against its digest, and each artifact
against its digest. A file the index does not list is named but not checked.

For a disclosure, `rite verify` also checks the threshold. Verification fails if a line at or
below the threshold is withheld, if a line above it is disclosed, or if the bundle holds the
definition.

Compare the printed fingerprint with the one written on paper. See
[What `rite verify` proves](transcript-format.md#what-rite-verify-proves).
