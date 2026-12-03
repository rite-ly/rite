# Expressions and conventions

A ceremony definition names parameters, roles, artifacts, and credentials with `${...}`
references, and quotes each YAML string according to what it holds.

## References

A `${...}` expression names a value through one of four namespaces:

| Namespace | Names | Example |
|---|---|---|
| `param` | A `parameters` declaration | `${param.out_dir}` |
| `role` | A `roles` declaration | `${role.crypto_officer}` |
| `artifact` | A `materials` declaration or a step's `creates` value | `${artifact.root_csr}` |
| `credential` | A `credentials` declaration | `${credential.card_pin}` |

A material is read as `${artifact.<id>}`. There is no `material` namespace. Materials and step
outputs are both artifacts once the ceremony runs, and a step that reads one does not distinguish
between them.

A reference takes a property with a third segment, as in `${artifact.keypair.public}`. The
available properties depend on what the artifact holds.

A credential reference takes no property. When a field names a credential, such as the `credential`
input of an `authenticate` step or a credential's `protected_by` source, the reference stands
alone. In text, such as a step's message, it resolves to the credential's title or ID, never its
value.

### Where expressions are read

| Field | Holds | What happens to it |
|---|---|---|
| Step `with` values | Any expression | Evaluated when the step runs |
| Step `description` | Any expression | Printed as written by `rite script` |
| `role`, `reads`, `creates`, `act` | One reference | Resolved by `rite check` |
| A credential's `protected_by` | One reference | Resolved by `rite check` |
| Everything else | Prose | Rendered as written, never parsed |

A named `reads` input holds one reference, or a list of references when the action accepts as many
as the ceremony supplies. For example, `combine_shares` takes its `shares` as a list. The action
determines the input shape, and `rite check` reports a mismatch.

Before `rite script` writes the printed script, it fills the parameter and role tables with the
values supplied through `--param`, `--role`, the environment, or defaults. Step descriptions are
printed as written, so `${param.region}` in a description stays as written.

Prose fields include ceremony, section, and act descriptions; role names; `preconditions` and
`prerequisites`; material titles and paths; and parameter, output, and duty descriptions.

In a field that holds an expression or reference, `${` opens an expression. A `${...}` expression
with an unknown namespace or any other parse error causes `rite check` to fail. Those fields cannot
hold a literal `${`.

## Quoting

Strings fall into three categories with three styles:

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
