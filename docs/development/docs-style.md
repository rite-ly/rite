# Writing the user documentation

The user documentation is the mdBook in `docs/`, published at <https://docs.ritely.io/>. Every
page follows these rules, so the book reads as one text. `docs/reference/cli-help.md` is exempt: a
test of the `rite` crate generates it from the command definitions and fails when it is stale;
`RITE_UPDATE_DOCS=1 cargo test -p rite cli_help_page` writes it.

## Prose

- Plain, factual, present tense. State what is true now, not what changed, what was tried, or
  what may come; no "currently", "today", "for now". A guarantee is stated as one: "A published
  schema never changes".
- One fact, one page. Explain a fact on the page that owns it; elsewhere give one sentence and a
  link. Owners of facts several pages need:
  - confidentiality levels, withheld facts, and what `rite verify` proves:
    [Transcripts](../evidence/transcript-format.md);
  - the kinds of randomness, their sources, and which ones `rite verify` re-derives:
    [Randomness](../evidence/randomness.md);
  - bundle layout and disclosure: [Evidence bundles](../evidence/evidence-bundles.md);
  - the `paper32` format and row-by-row entry: [Secret sharing](../actions/secret-sharing.md);
  - typing values, the `bip39` format included: [Manual entry](../actions/manual-entry.md);
  - the CMS container, recipients, and opened content in memory:
    [Data encryption](../actions/data-encryption.md); wrapping schemes:
    [Key wrapping](../actions/key-wrapping.md); key algorithms and the key policy:
    [Key generation](../actions/key-generation.md);
  - the OpenSSL versions a build needs: [OpenSSL](../backends/openssl.md);
  - providers, what each supports, and `backend_bound`:
    [Overview and configuration](../backends/overview.md); PIV slots and keys placed before the
    ceremony: [PIV](../backends/piv.md).
  [CLI](../reference/cli.md) and [Getting started](../getting-started.md) point to these pages.
- No argument or marketing: no rhetorical questions, no selling ("readable at a glance"), no
  closing flourish. A page is reference material, not a case being made.
- No ornate phrasing: no aphorisms, inversions, or dramatic images. "The share holds the secret
  in another form", not "the secret under another name".
- No bold sentences. Bold is for a term label at the start of a list item, and for exact UI
  controls (**Retry**, **Abort**).
- No em dashes: a comma, parentheses, a colon, or two sentences.
- American spelling (`behavior`, `color`, `organization`), and the serial comma.

## Reader and voice

- The readers are technical people with solid security experience, not necessarily
  cryptographers. Name things with the field's standard term, above all in titles and headings:
  "Manual entry", "Key wrapping", "Data encryption", "Reconstructing the secret"; not a
  description of what happens ("Typed entry", "Wrapping and restoring", "Putting the secret
  back"). A term the reader may not know is explained once, where it first appears.
- No "you", "your", or "we". The reader of each section is known: the ceremony author for
  Writing ceremonies, Actions, and Backends; the operator for Install, Running a ceremony, and
  preparing a device; the auditor or verifier author for Evidence. Where a page changes reader,
  the section says so by its heading ("Preparing a card").
- Descriptive third person for behavior, naming the actor: "`rite check` refuses an unknown
  namespace", "The operator chooses whether to retry".
- The imperative for guidance to the ceremony author on Writing ceremonies, Actions, and Backends
  pages: "Declare backends under `backends`", "Set `extractable: true`". No "you", "your", or
  "we". Descriptions of Rite's behavior stay in the third person.
- The imperative for a procedure the reader performs: "Extract the archive and put `rite` on the
  `PATH`." Reference pages ([CLI](../reference/cli.md), [JSON Schemas](../schema/)) stay
  descriptive: "`rite check` validates a definition without running it."
- Active voice; the passive only when the actor does not matter.

## Pages and headings

- A page's `#` title is its sidebar entry in `SUMMARY.md`, word for word.
- The page opens with one to three sentences: what the subject is and when it applies. An action
  page names its actions in the first sentence. No "This page describes", no `Scope:` line.
- Headings in sentence case: capital on the first word, proper nouns (Rite, YubiKey, OpenSSL),
  and acronyms only.
- A heading is a noun phrase ("Confidentiality levels"), a gerund ("Choosing a scheme"), or the
  reader's question as a phrase ("What the transcript records"). No full sentences, no questions
  with a question mark, no colon labels.
- Imperative headings only for the steps of a procedure ("Verify a download"). A command's section
  in the CLI reference is headed by the command in inline code ("`rite check`").
- `##` sections are what the sidebar outline shows; a `###` subsection does not appear there.
- Action pages follow [Action pages](#action-pages). What applies to a whole family rather than to
  one action goes under the same headings on every page: "What the transcript records" and "What
  `rite verify` checks". The Evidence pages own the general guarantee ("What `rite verify`
  proves").

## Terms

One term per concept, matching the CLI, the DSL, and the transcript:

| Term | Meaning | Not |
|---|---|---|
| ceremony definition, definition | the YAML document; `*.rite.yaml` for the file | ceremony file, definition file, template |
| run (noun and verb) | one time a definition is run | execute |
| step, action | a step is an entry in the definition; an action is what it runs | one for the other |
| ceremony author | the person writing the definition | |
| operator | the person driving `rite` at the terminal | officer, unless it is a role in the example |
| participant; role holder | anyone taking part in the ceremony; the person assigned a role, where the assignment matters | |
| material, artifact, output | a material is supplied before the run; an artifact is any value a step reads or creates (`${artifact.<id>}`); an output is an artifact written to `artifacts/` | synonyms |
| transcript, fact; record | `transcript.jsonl`; one recorded event in it; the evidence as a whole | record for a single fact |
| dry run, rehearsal | `--dry-run`; the practice it serves | one for the other |
| printed script, worksheet | the protocol `rite script` writes; the page for a value written by hand | protocol, sheet (before "worksheet" is introduced) |
| evidence bundle, bundle; disclosure | `rite bundle create`; `rite bundle disclose` | disclosed bundle |
| digest, fingerprint, check value | SHA-256 of a file or artifact; of the transcript chain or a public key; the 3-byte value of a symmetric key | hash (noun), except "hash chain" |
| key pair | in prose; `keypair` only as a value or an ID | |
| directory | | folder |
| Rite, `rite` | the product; the command | |

## Code in prose

- Inline code for action names, fields, values, fact types, commands, flags, environment
  variables, file names, and paths: `wrap_key`, `reads`, `paper32`, `rite verify`,
  `--allow-truncated`, `transcript.jsonl`.
- A field named in prose has no trailing colon: `reads`, not `reads:`. The colon stays when it is
  part of a token (`sha256:`, `cmac-aes:`) or in a pair that shows a value (`format: hex`).
- A word is in inline code when it is the literal token, in plain text when it is the idea: "the
  `public` level", but "a public disclosure".
- Standards, algorithms, and products in plain text: OpenSSL, X.509, PKCS#8, AES-256-GCM, SHA-256,
  BIP-39, PIV. Inline code only for a literal DSL value (`algorithm: AES-256`), an OID
  (`id-aes256-wrap`), or an ASN.1 type (`AuthEnvelopedData`).
- A command keeps its `rite` (`rite verify`); a bare subcommand only in a short list that already
  names `rite`.
- `ID` in prose; `id` only as a literal field. `retriable`, as `retriability`.

## Code blocks

- Every block has a language: `sh`, `yaml`, `json`, `text` (trees, output, URL lists).
- Commands have no `$` prompt and no trailing comment; the sentence before says what the command
  writes.
- Placeholders are lowercase in angle brackets: `<version>` for a Rite release, `<arch>`, `<id>`,
  `<n>`. Uppercase only inside an environment variable name: `RITE_PARAM_<NAME>`.
- Elisions are three ASCII dots, `...`. A `json` block stays valid JSON; a schematic one is
  `text`.
- YAML examples follow [Expressions and conventions](../writing/dsl-conventions.md): references
  unquoted (`role: ${role.operator}`); prose, paths, slots, fingerprints, and check values
  double-quoted; roles always as `${role.<id>}`. Step IDs are `snake_case` without articles
  (`split_seed`, not `split_the_seed`).
- A snippet of steps starts at column 0, without `steps:` and without the `backends` block. A
  snippet that also shows a top-level key (`materials`, `credentials`, `backends`) shows the whole
  structure down to the step, with no orphaned `with`, and declares every backend its steps use.
  Software examples name their backend `openssl` (`openssl: { provider: openssl }`).

## Action pages

An Actions page covers one family of actions. It opens with what the family is for, then has one
`##` section per action, so the sidebar outline lists the actions. Every action section has the
same parts, in this order:

1. One sentence: what the action does.
2. A list of fixed entries, each present even when it says "none":
   - **Reads:** each `reads` input, with the kind of artifact it takes;
   - **Parameters:** each `with` field, with its values and its default;
   - **Creates:** the artifact `creates` names, and its kind;
   - **Backends:** the providers that run it, and what each does not support;
   - **Transcript:** the facts the step records, and their level.

   Keep short entries on one line. When an entry has three or more items, use nested bullets. Put
   the confidentiality level before the fact type and describe its contents with "recording":
   "**Transcript:** a public `backend_operation` fact recording the key and data artifacts."

3. A minimal example, valid for `rite check` once placed in a definition.
4. The rules a reader needs beyond the entries, in prose.

A family page that runs long opens with a list of its actions, each linked to its section with one
phrase. A requirement that applies to one value, such as an OpenSSL version or a backend, stays
next to that value.

For example, the section for `sign_data` on Signatures:

````markdown
## `sign_data`

`sign_data` signs bytes with a key a backend holds.

- **Reads:** `key`, a key held by the backend; `data`, any file's bytes.
- **Parameters:** `algorithm`, the signature algorithm, by default the key's own (`RSA-PKCS1-SHA256`
  for an RSA key, `ECDSA-SHA256` for P-256, `ECDSA-SHA384` for P-384, and the key's algorithm for
  Ed25519 and ML-DSA); `message`, shown to the operator when the step starts.
- **Creates:** a signature.
- **Backends:** OpenSSL; PIV and YubiKey for `ECDSA-SHA256`, `ECDSA-SHA384`, `RSA-PKCS1-SHA256`,
  and `RSA-PSS-SHA256` only (see [PIV](../backends/piv.md)).
- **Transcript:** a public `backend_operation` fact recording:
  - The key and data artifacts, the key's algorithm, and the signature algorithm.
  - The signature's length and fingerprint.

```yaml
sign_manifest:
  action: sign_data
  backend: openssl
  reads:
    key: ${artifact.signing_keypair}
    data: ${artifact.manifest}
  creates: manifest_signature
```

An `algorithm` the key cannot perform is refused before anything is signed: `RSA-PSS-SHA256` for
an RSA key is accepted, `ECDSA-SHA384` for a P-256 key is not.
````

## Tables and lists

- A table compares three or more items on fixed attributes; cells are short, without a final
  period when they are fragments. A cell holds a word or a short phrase, not a file name or a
  command: those go in a table or list of their own.
- Within one list, every item has the same form: full sentences with periods, or fragments
  without. No semicolons between items.

## Notes

`> [!NOTE]` and `> [!WARNING]` render in mdBook and on GitHub. Use one only for what a reader must
not miss at that point; a plain paragraph is the default.

## Links

- Relative `.md` links inside the book; a README is linked as its directory (`../schema/`). Full
  GitHub URLs only for files outside the book: `examples/`, `docs/development/`, releases.
- Link text is the target page's title or a plain phrase, never a file name and never "here".
- Links sit inside sentences, not alone on a line as buttons.

## Numbers

- Digits for technical quantities, limits, and counts tied to a format (`3 bytes`, `28
  characters`, `15 seconds`); words for small general counts (`two paths`). Hyphenate a compound
  modifier: `3-byte check value`.
- Units spelled out in prose: bytes, bits, seconds.

## Source

- Wrap prose at 100 columns. Tables, code blocks, and a line whose overflow is one link are
  exempt.
- A new page is added to `SUMMARY.md` at its place, replacing its draft entry.
