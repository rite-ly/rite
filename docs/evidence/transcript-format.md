# Transcripts

`rite run` records each ceremony in `transcript.jsonl`. The file contains one JSON object per
line. The header comes first, followed by one line per fact in the order the facts occur. The
file is append-only. Rite writes and syncs each line to storage before the run continues. A crash
or power loss therefore leaves every line recorded up to that point.

The last `chain` value is the transcript fingerprint. Participants write it on paper at the end
of the ceremony. Anyone can recompute it from the file later. The [JSON Schemas](../schema/)
describe the same lines field by field.

## The header line

```json
{"$schema":"https://ritely.io/schemas/<version>/transcript.schema.json","header":{"dry_run":false,"levels":{"confidential":30,"public":10,"restricted":20},"producer":"rite <version>","rite_transcript":0,"run_id":"0ac4d127ee9b2b05447c9d241c3b5b0c","vocabulary":0},"chain":"sha256:..."}
```

| Member | Meaning |
|---|---|
| `header.rite_transcript` | Format version: the line layout and chain rule. A reader refuses an unknown version before reading anything else. |
| `header.vocabulary` | Version of the fact vocabulary |
| `header.producer` | The program and release that wrote the file, for information only |
| `header.run_id` | 16 random bytes as hex, to distinguish runs before the fingerprint exists |
| `header.dry_run` | Whether the run was a dry run. A dry run uses a fixed, publicly known entropy seed, so its transcript is not evidence of a real ceremony. |
| `header.levels` | Every confidentiality level used by the transcript, by name |
| `chain` | `node_0`, the commitment to the header |
| `$schema` | The JSON Schema of the release that wrote the file, for editors and other tools. The chain does not commit to it, and a reader ignores it. |

## Fact lines

```text
{"at":"2026-09-26T10:40:29.057123Z","level":10,"leaf":"sha256:...","chain":"sha256:...","salt":"<32 hex digits>","fact":{"type":"step_started",...}}
```

| Member | Meaning |
|---|---|
| `at` | When the fact was recorded: RFC 3339, UTC, microseconds. The exact string on the line is committed. |
| `level` | The fact's confidentiality level, an integer named in the header |
| `leaf` | The commitment to the fact under its salt |
| `chain` | The chain value after this line |
| `salt` | 16 random bytes as 32 lowercase hex digits |
| `fact` | The fact, an object whose `type` names its kind |

A withheld line in a disclosure contains only `at`, `level`, `leaf`, and `chain`. These values
are enough to compute the chain. A transcript with withheld lines therefore has the same
fingerprint as the complete transcript.

A line's own members may appear in any order. A reader finds each member by name. The contents of
`header` and `fact` have [one accepted form](#the-commitment-chain). A line has either both `salt`
and `fact` or neither.

## The commitment chain

```text
node_0      = SHA-256(0x02 ‖ JCS(header))
leaf_i      = SHA-256(0x00 ‖ salt_i ‖ JCS(fact_i))
node_i      = SHA-256(0x01 ‖ node_{i-1} ‖ len(at_i) ‖ at_i ‖ level_i ‖ leaf_i)
fingerprint = node_n
```

- `JCS` is the RFC 8785 canonical form of the JSON value: members sorted by their UTF-16 code
  units, with no whitespace. No object repeats a member name.
- `header` and `fact` are written on the line in this form. A reader refuses a line that writes
  them any other way, even when the parsed value matches its commitment. Many JSON parsers keep
  only one of two members with the same name, so without this rule a line could show text that the
  chain does not cover.
- The only numbers in facts are integers within `±(2^53 - 1)`. No other numbers are allowed.
  `rite check` refuses any other number in a ceremony before it runs.
- `salt_i` is the 16 decoded bytes, not the hex text.
- `at_i` is the UTF-8 string on the line. `len(at_i)` and `level_i` are 8-byte big-endian unsigned
  integers.
- Each hash input starts with its own byte (`0x00` for a leaf, `0x01` for a node, `0x02` for the
  header). A leaf, node, or header therefore cannot hash the same input as another.
- A verifier can recompute `leaf` and `chain`. The transcript stores them so the verifier can
  identify the first line where its result differs. A `leaf` mismatch means the fact or its
  canonical form differs. A `chain` mismatch with a matching `leaf` means the time, level, or an
  earlier line differs. Someone who forges a transcript recomputes these values too, so they do
  not detect forgery.
- The `chain` of the last line is the fingerprint. No other file is needed to know it.

Test vectors are in `rite_model::commitment` (the module example and `construction_vectors`).

Each fact gets a new salt from the operating system's random source. The salt hides a withheld
fact. Without the salt, anyone with the leaf could test guesses of the fact against it. The salt
never comes from the ceremony's entropy source because that source is public so `rite verify` can
re-derive it. See [Randomness](randomness.md).

## Confidentiality levels

A level is an integer. Higher numbers mean a narrower audience. Every transcript has three built-in
levels at fixed values:

| Level | Value | Audience |
|---|---:|---|
| `public` | 10 | anyone |
| `restricted` | 20 | auditors, under agreement |
| `confidential` | 30 | the organization that ran the ceremony |

The header's `levels` table names every level used by the transcript. The built-in levels must
appear at their specified values. No two names can share a value. A reader refuses a line at a
level the header does not name.

The chain includes each line's level, so a disclosure cannot move a fact to another level. Each
fact type has a default level:

| Level | Facts |
|---|---|
| `public` | `ceremony_started`, `role_declared`, `act_started`, `step_started`, `key_bound`, `key_attested`, `backend_operation`, `attestation_recorded`, `step_completed`, `ceremony_completed`, `ceremony_failed`, and the entropy facts needed by `rite verify` to re-derive the entropy |
| `restricted` | `parameter_bound`, `material_loaded`, `backend_bound`, `prompt_answered`, `value_read_back`, `wrap_recipient_recorded`, `step_attempt_failed`, `deviation_recorded`, `platform_recorded`, `network_state_recorded` |
| `confidential` | `role_assigned`, `material_digest`, `machine_info_recorded` |

`artifact_written` takes its level from the artifact's kind. Certificates, attestations, public
keys, CSRs, and signatures are public. Wrapped keys, ciphertext, and other content are restricted.
A secret, as opened content or a private key, is confidential and recorded without a digest.

`material_digest` is confidential, except for certificates, an attestation, a public key, or a
CSR. The file is parsed as what it declares when it loads, so its digest is public. A material of
a secret kind, such as a secret or private key, has no digest.

A secret value, including a private key, PIN, passphrase, opened plaintext, share, or value shown
for writing down, is never recorded at any level.

## Facts

Each fact records one kind of information. Values that may go to different audiences, such as a
material's name and the digest of its content, are separate facts. Fact types include:

- The ceremony lifecycle facts are `ceremony_started` (with the digest of the ceremony
  definition), `ceremony_completed`, and `ceremony_failed`.
- `platform_recorded` records where the run happened, as reported by the running system: OS,
  architecture, a Rite Live system, a detected container or virtual machine, and Secure Boot. It
  is recorded once, immediately after `ceremony_started`. A `null` container or virtual machine
  means no marker was found; it does not prove that none exists.
- `network_state_recorded` records each network interface's kind, state, carrier, whether it has
  an address, and traffic counters, along with default routes and radios. It is recorded at the
  opening, once the ceremony starts, and at the closing, before `ceremony_completed` or
  `ceremony_failed`. The opening and closing counters bracket the run's traffic. A run that ends
  before the opening measurement records neither. Counters are decimal strings because they can
  exceed the integer range above. Hardware and network addresses are not recorded.
- `role_declared` records each role's ID and name.
- `role_assigned`, `parameter_bound`, `material_loaded`, and `material_digest` record the run's
  inputs, one fact each.
- `backend_bound` records a backend's identity the first time the backend is used.
- `key_bound` records a key a backend already holds, defined by a `backend_key` material, in the
  first step that reads it. Before recording, the runtime checks that the key has the declared
  algorithm and, when `expect_key` is set, that its fingerprint or check value matches. A check
  value detects a mistake, not a substitution; see
  [`unwrap_key`](../actions/key-wrapping.md#unwrap_key). The fact records the key's name, backend,
  ID, algorithm, fingerprint or check value, and whether the key was pinned. An AES key whose
  backend computes no check value is recorded without one. The fact names the key, never the
  device, so it is public; the device is recorded by `backend_bound`. A key that does not match
  fails the step's attempt, which the operator can retry with the right device.
- `key_attested` records the attestation format and digest, attested key fingerprint, built chain
  and offered roots, check time and verifier, trust anchor, claims read from the attestation, and
  results of any requirements. `trusted` means the chain reached a ceremony-named root;
  `rehearsal` means it reached the mock root used in a dry run. The serial is not recorded.
- `act_started`, `step_started`, `step_attempt_failed`, and `step_completed` record step progress.
- `prompt_answered` records the prompt and the answer unless it is a secret.
- `value_read_back` records an `oral_readback`: the artifact read from, if any, the digest of the
  whole input, the hash applied, if any, the format, the number of symbols, the symbols read
  aloud, the number of readings, and whether the confirmer verified them.
- `backend_operation` records the operation kind, the backend used by the step, and what went in
  and came out. For `issue_certificate`, what came out is read back from the signed certificate:
  its fingerprint, subject, issuer, serial, validity, public key fingerprint, and every extension
  with its criticality. An extension Rite does not decode is recorded as DER.
- `attestation_recorded` records an attestation; `machine_info_recorded` records machine
  information; `wrap_recipient_recorded` records the wrap recipient.
- `entropy_seeded`, `entropy_contributed`, and `entropy_drawn` record entropy events.
- `artifact_written` records the file name under `artifacts/`, the kind its output declares, and
  its digest unless the kind is secret.
- `deviation_recorded` records a deviation.

The schema lists every field. Digests are written as `sha256:` followed by 64 lowercase hex
digits.

## What a disclosure shows

A withheld line keeps its time and level. A reader of a disclosure can therefore see how many
facts were withheld at each level and when they were recorded. For example, four confidential
lines at the start of a run are four people assigned to roles. The time between two lines shows
how long an answer took. A withheld line's step is known from its position: it sits between that
step's public `step_started` and `step_completed` facts.

A disclosure shows when the ceremony took place. Public artifacts usually show it too, since a
certificate's validity starts when it was issued.

## Versions

Before 1.0, `rite_transcript` and `vocabulary` are 0. The format can change between releases
without a new number. `producer` names the release that wrote a transcript. Verify a transcript
with the release named by `producer`. `rite verify` prints a warning when another release wrote
the transcript. At 1.0, the numbers become 1 and the format stops changing.

When a reader does not know a fact's type, it still checks the fact against its leaf. It counts
the fact instead of reading it. `rite verify` reports the count with its result.

## What `rite verify` proves

`rite verify` accepts a run directory, a transcript file, or an evidence bundle. It checks:

- The header and that every line's `leaf` and `chain` recompute, up to the fingerprint it prints.
- The header and every disclosed fact are written in canonical form, so the text on the line is
  what the chain commits to.
- Every drawn entropy value re-derives from the recorded seed and contributions, and each issued
  certificate carries the serial drawn for it (see [Randomness](randomness.md)).
- Each artifact present against its recorded digest, and each wrapped key against what the
  transcript says produced it.
- For a bundle, the index, the definition against the digest recorded by `ceremony_started`, and,
  for a disclosure, that every line at or below its threshold is disclosed and every line above it
  is withheld.

These checks show that the transcript is consistent with itself and with the files beside it.
They do not show that it is the transcript written during the ceremony. Someone who rewrites the
whole file can recompute every value. To establish that, compare the fingerprint printed by
`rite verify` with the one participants wrote on paper at the end of the ceremony.
