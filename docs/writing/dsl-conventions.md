# Expressions and conventions

Scope: `.rite.yaml` ceremony files.

## References

A `${...}` expression names a value through one of four namespaces:

| Namespace    | Names                                                  | Example                  |
|--------------|--------------------------------------------------------|--------------------------|
| `param`      | a `parameters` declaration                             | `${param.out_dir}`       |
| `role`       | a `roles` declaration                                  | `${role.crypto_officer}` |
| `artifact`   | a `materials` declaration, or a step's `creates` value | `${artifact.root_csr}`   |
| `credential` | a `credentials` declaration                            | `${credential.card_pin}` |

A material is read as `${artifact.<id>}`. There is no `material` namespace:
materials and step outputs are both artifacts once the ceremony runs, and a
step that reads one does not care which it got.

A reference takes a property with a third segment, as in
`${artifact.keypair.public}`. What properties exist depends on what the
artifact holds.

A credential reference takes no property. Where a field names a credential,
such as the `credential` input of an `authenticate` step or a credential's
`protected_by` source, it stands alone. In text, such as a step's message, it
reads as the credential's title, or its ID: never its value.

### Where expressions are read

| Field                             | Holds          | What happens to it                  |
|-----------------------------------|----------------|-------------------------------------|
| step `with` values                | any expression | evaluated when the step runs        |
| step `description`                | any expression | printed as written by `rite script` |
| `role`, `reads`, `creates`, `act` | one reference  | resolved by `rite check`            |
| a credential's `protected_by`     | one reference  | resolved by `rite check`            |
| everything else                   | prose          | rendered as written, never parsed   |

A named `reads:` input holds one reference, or a list of them where the
action takes as many as the ceremony gives it, as `combine_shares` takes its
`shares:`. Which shape an input takes is the action's, and `rite check`
reports the other.

`rite script` renders a blank protocol before parameters have values, so a
`description` prints `${param.region}` rather than the value the run uses.

Prose covers ceremony, section and act descriptions, role names,
`preconditions`, `prerequisites`, material titles and paths, and parameter,
output and duty descriptions.

Wherever a field holds an expression or a reference, `${` opens one: a `${...}`
that names an unknown namespace, or does not parse for any other reason, is a
`rite check` error. Those fields cannot hold a literal `${`.

## Quoting

Strings fall into three categories with three styles:

| Content                  | Style                                 | Example                                                      |
|--------------------------|---------------------------------------|--------------------------------------------------------------|
| Pure expression `${...}` | unquoted                              | `role: ${role.crypto_officer}`                               |
| Identifier-like literal  | unquoted                              | `action: confirm`, `backend: openssl`, `algorithm: RSA-4096` |
| Human prose              | quoted (or `\|` block for multi-line) | `name: "Crypto Officer"`                                     |

Read as: **quotes mean words, no quotes mean references.**

An identifier-like literal is a short, fixed value: an action name,
backend name, algorithm name, or declared identifier.

### When to quote anyway

Quote regardless of category when:

- YAML syntax requires it (the value contains special characters,
  parses as a number/boolean/date, or has surrounding whitespace).
- The value is a path, URI, fingerprint, or other free-form literal
  that could contain such characters even when this instance does not.

```yaml
path: "test_keys/transport_public.pem"   # path, always quoted
default: "2026-03-28"                    # would parse as a date
subject: "CN=Root CA,O=Example Org"      # contains a comma
```

### Mixed expressions stay quoted

An expression inside a larger string is not a pure expression:

```yaml
path: "${param.out_dir}/root_ca.pem"  # mixed: quoted
key:  ${artifact.root_ca_keypair}     # pure: unquoted
```

### Multi-line prose

Use the `|` block scalar:

```yaml
description: |
  Generate the offline root CA keypair on an air-gapped machine.
  The private key is wrapped with a transport public key.
```
