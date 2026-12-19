# Expressions and conventions

A ceremony definition names parameters, roles, artifacts, and credentials with `${...}`
references. Quote each YAML string according to what it holds.

## References

A `${...}` expression names a value through one of four namespaces:

| Namespace | Names | Example |
|---|---|---|
| `param` | A `parameters` declaration | `${param.out_dir}` |
| `role` | A `roles` declaration | `${role.crypto_officer}` |
| `artifact` | A `materials` declaration or a step's `creates` value | `${artifact.root_csr}` |
| `credential` | A `credentials` declaration | `${credential.card_pin}` |

Reference a material as `${artifact.<id>}`. There is no `material` namespace. During a run,
materials and step outputs are both artifacts. A step that reads one does not distinguish between
them.

Add a third segment to reference a property, as in `${artifact.keypair.public}`. Available
properties depend on what the artifact holds.

A credential reference takes no property. When a field names a credential, such as the
`credential` input of an `authenticate` step or a credential's `protected_by` source, use the
reference on its own. In text, such as a step's message, it resolves to the credential's title or
ID, never its value.

### IDs

Every ID a definition declares starts with an ASCII letter or `_`. The rest is ASCII letters,
digits, and `_`. This applies to the keys of `backends`, `roles`, `sections`, `steps`,
`parameters`, `materials`, `credentials`, `output`, and `after`, to an act's `id`, and to a step's
`creates`. It also applies where a definition names an ID bare: a section's `act` and a duty's
`role`. A reference reads names in this form, so `rite check` refuses any other ID.

A definition holds no control character other than tab and line feed. It also holds no
bidirectional embedding, override, or isolate, even in a comment, since these show text in another
order than it is read. `rite check` refuses both. Right-to-left text may still use the
left-to-right, right-to-left, and Arabic letter marks.

### Where expressions are read

| Field | Holds | What happens to it |
|---|---|---|
| Step `with` values | Any expression | Evaluated when the step runs (see below) |
| Step `description` | Any expression | Resolved `${param.<name>}` filled in `rite script` (see below) |
| `role`, `reads` | One reference | Resolved by `rite check` |
| `creates`, `act` | One ID, bare | Checked by `rite check` |
| A credential's `protected_by` | One reference | Resolved by `rite check` |
| Everything else | Prose | Rendered as written, never parsed |

A named `reads` input holds one reference, or a list of references when the action accepts as
many as the ceremony supplies. For example, `combine_shares` takes its `shares` as a list. The
action determines the input shape, and `rite check` reports a mismatch.

Before `rite script` writes the printed script, it fills the parameter and role tables with
values supplied through `--param`, `--role`, the environment, or defaults. Resolved
`${param.<name>}` references are also substituted in step descriptions, prompts, attestation
statements, and action parameters; unresolved expressions such as `${artifact.<id>}` stay as
written so reviewers can see what will be resolved at runtime.

Prose fields include ceremony, section, and act descriptions; role names; `preconditions` and
`prerequisites`; material titles and paths; and parameter, output, and duty descriptions.

In a field that holds an expression or reference, `${` opens an expression. A `${...}` expression
with an unknown namespace or any other parse error causes `rite check` to fail. Such fields
cannot hold a literal `${`.

## Quoting

Strings fall into three categories, each with its own style:

| Content | Style | Example |
|---|---|---|
| Pure expression `${...}` | Unquoted | `role: ${role.crypto_officer}` |
| Identifier-like literal | Unquoted | `action: confirm`, `backend: openssl`, `algorithm: RSA-4096` |
| Human prose | Quoted, or `\|` block for multiple lines | `name: "Crypto Officer"` |

Quote prose. Leave references and identifier-like literals unquoted.

An identifier-like literal is a short, fixed value, such as an action name, backend name,
algorithm name, or declared identifier.

### When to quote

Quote a value regardless of category when:

- YAML syntax requires it: the value contains special characters, parses as a number, boolean, or
  date, or has surrounding whitespace.
- The value is a path, URI, fingerprint, or other free-form literal that could contain those
  characters, even when this instance does not.

```yaml
path: "test_keys/transport_public.pem"   # path, always quoted
default: "2026-03-28"                    # would parse as a date
subject: "CN=Root CA,O=Example Org"      # contains a comma
```

### Mixed expressions

An expression inside a larger string is not a pure expression:

```yaml
path: "${param.out_dir}/root_ca.pem"  # mixed: quoted
key:  ${artifact.root_ca_keypair}     # pure: unquoted
```

### Multi-line prose

Use the `|` block scalar for multi-line prose:

```yaml
description: |
  Generate the offline root CA key pair on an air-gapped machine.
  The private key is wrapped with a transport public key.
```
