# Manual entry

`enter_value` and `enter_secret` turn a typed value into an artifact. Use `enter_value` for values
the ceremony records, such as a device serial number or an address shown on a screen. Use
`enter_secret` for values the ceremony must not record, such as a passphrase or PIN.

Both actions use one implementation under two names. Their names show which steps take a secret.
A reviewer can identify those steps without opening each block. `rite script` marks every
`enter_secret` step as secret entry. No flag can be omitted in a way that puts a passphrase in the
transcript.

## `enter_value`

`enter_value` asks for a value that the transcript records.

- **Reads:** none.
- **Parameters:**
  - `message`, required, the prompt.
  - `format`, by default `text` (see [Input formats](#input-formats)).
  - `length`, or `min_length` and `max_length`, in the format's unit.
- **Creates:** text, or bytes for an encoding.
- **Backends:** none.
- **Transcript:** a restricted `prompt_answered` fact recording the message, the rule, and the
  value as typed.

```yaml
read_serial:
  action: enter_value
  role: ${role.operator}
  with:
    message: "Serial number printed on the token"
    format: alphanumeric
    length: 12
  creates: token_serial
```

A later step reads the artifact like any other artifact. For example,
`${artifact.token_serial}` can appear in a message, in a `check_value` beside a parameter, or as a
`reads` input. The prompt fact carries the value because typing it is evidence. A step without
`creates` still records what was typed.

## `enter_secret`

`enter_secret` asks for a secret with echo off and records only that it was entered.

- **Reads:** none.
- **Parameters:** as for `enter_value`; `paper32` and `bip39` are accepted only here.
- **Creates:** a secret; `creates` is required.
- **Backends:** none.
- **Transcript:** a restricted `prompt_answered` fact recording the message, the rule, and that a
  secret was entered. Nothing derived from the value is recorded, not even a digest.

```yaml
unlock_escrow_key:
  action: enter_secret
  role: ${role.custodian}
  with:
    message: "Passphrase for the escrow key"
  creates: escrow_passphrase
```

Rite holds the bytes in memory and wipes them when the run drops them. A digest of a low-entropy
secret would give anyone holding the transcript a guessing oracle, so the transcript records no
digest. Without `creates`, Rite would request the secret and then discard it.

Pass a secret to a later step through `reads`, not through `with`. Rite evaluates a `with` value
into the step's parameters. That creates a copy that nothing wipes and that a step may record.
A `reads` input borrows an artifact from the store by name. `import_key` reads a secret as
`passphrase`. This lets a private key that arrives encrypted on sealed media be imported in the
room where its passphrase holder stands, with no decrypted copy on any disk:

```yaml
install_escrow_key:
  action: import_key
  backend: openssl
  reads:
    key_material: ${artifact.escrow_key}
    passphrase: ${artifact.escrow_passphrase}
  with:
    algorithm: RSA-4096
  creates: escrow_keypair
```

The import records the name of the passphrase artifact and nothing about its value. It accepts a
passphrase only from a secret, so it refuses text and bytes. It also refuses a passphrase for an
unencrypted key. The transcript records that a passphrase was supplied, so the passphrase must
have been used.

A passphrase can also be material declared `type: secret`. Rite holds its bytes like those of a
typed secret and records no digest of them. As with `openssl -passin file:`, one line break at the
end of the file is not part of the passphrase. A file written by `echo` or an editor therefore
works. The file protects the key only if it travels separately. A file on a medium brought by a
second custodian separates custody of the key from custody of what opens it. A file on the same
medium as the key adds nothing. Typing the passphrase at `enter_secret` leaves no copy on disk and
remains the default.

The definition controls whether a secret artifact is written to the run directory or exposed by
an expression. See [Decrypted data](data-encryption.md#decrypted-data).

## Input formats

Both actions take a `format` and a length. This lets the prompt state the rule before typing and
refuse a value with the wrong shape at the keyboard.

| `format` | The value is | The artifact is |
|---|---|---|
| `text` (default) | anything typed | the text |
| `digits` | `0` to `9` | the text |
| `alphanumeric` | ASCII letters and digits | the text |
| `hex` | bytes, 2 digits per byte, either case | the decoded bytes |
| `base64` | bytes, standard base64 with padding | the decoded bytes |
| `paper32` | bytes as rows from a worksheet; `enter_secret` only | the decoded bytes |
| `bip39` | a wallet's recovery phrase, one word per row; `enter_secret` only | the entropy |
| `{ pattern: "..." }` | whatever the regular expression accepts, in full | the text |

Each format has one canonical representation, which is what the step keeps. For text formats, it
is the text as typed. For an encoding, it is the bytes. The input string is transport, and Rite
drops its grouping and case. A key component typed as `DE AD BE EF` and one typed as `deadbeef`
make the same artifact. An `enter_value` prompt fact retains what was typed because it is evidence.
The artifact is what the ceremony uses. A pattern is anchored at both ends, so `[0-9]+` accepts
`1234` but not `abc1234`.

`length`, or `min_length` and `max_length`, bounds the value in the format's own unit. The unit is
characters for text, bytes for an encoding, and words for `bip39`. For example, `format: hex`
with `length: 32` requests a 32-byte key, regardless of its grouping.

```yaml
enter_component:
  action: enter_secret
  role: ${role.custodian}
  with:
    message: "Your component of the transport key"
    format: hex
    length: 32
  creates: kek_component
```

`length` and the bounds are exclusive. A pattern takes no length, because describing a value twice
would leave the author to guess how the rules combine. `rite check` reports either combination,
a format outside the vocabulary, and a pattern that does not compile.

Without a format or length bounds, the prompt asks only for a non-empty value. A refusal at the
prompt names the rule, never the typed value. This prevents a secret that misses its required
shape from appearing in the refusal message.

The prompt includes the rule and the transcript records it. For example, the transcript says that
a 6-digit secret was entered. The definition states the same rule.

`paper32` is the encoding `reveal` shows and `rite script` prints on a worksheet. With
`enter_secret` and `format: paper32`, entry uses the same row-by-row checks, parity recovery, and
`length` rules as `enter_share`. It does not check for a share header. See
[Secret sharing](secret-sharing.md#enter_share) for those entry rules. Use `paper32` only with
`enter_secret`: a value on a worksheet is a secret, and `enter_value` would put it in the
transcript.

## BIP-39 recovery phrases

`bip39` is a hardware wallet's recovery phrase. Type one word at a time, in the order the wallet
shows the words:

```yaml
type_phrase:
  action: enter_secret
  role: ${role.officer}
  with:
    message: "The recovery phrase shown on the wallet"
    format: bip39
    length: 24
  creates: phrase
```

Rite checks each word against the BIP-39 English list as it is typed, in either case. The first
4 letters are enough because the list keeps them unique and metal backup plates carry only those.
Rite requests a word again if it is not in the list. It identifies the word by its position and
never repeats it. The last word carries a checksum of the others. Rite refuses the phrase after
entry if a word is wrong or two words are swapped. `length` counts words: 12, 15, 18, 21, or 24.
`rite check` refuses any other length.

The artifact is the entropy encoded by the words: 32 bytes for 24 words, as for every other
encoding. A split of it is 2 rows of 32 characters per share in `paper32`, while the words would
take 10. `reveal` with `format: bip39` turns the entropy back into words. A phrase typed in, split,
and recovered can therefore be typed into a device again. See [`reveal`](secret-sharing.md#recovery-phrases).

The word list is English only. A wallet derives its keys from the words, not from the entropy, so
the same entropy in another language's list is a different wallet. Hardware wallets use English.
Another language would need its own format at both ends, not a setting that could differ between
the step that takes the phrase and the one that gives it back.

The phrase alone is the wallet only when the wallet has no passphrase. A passphrase, sometimes
called a 25th word, is not in the words or the entropy. A ceremony that needs it takes it with its
own `enter_secret`.

## Dry runs

A dry run has no person at the keyboard. The headless driver answers an unconstrained prompt with
a fixed placeholder. It answers a formatted prompt with a placeholder in that format at its
shortest length. A rehearsal can therefore pass through a PIN or passphrase step like any other.
A pattern cannot be answered generically. A step with a pattern fails fast in a dry run rather
than being refused and requested again without end.

Only in a dry run, a `paper32` secret gets a placeholder in the same way. `enter_share` gets no
placeholder because no made-up value is a share. A dry run therefore stops at that step.

The placeholder is never the real passphrase, so an `import_key` step that needs one fails in a
dry run.

## Wrong values

A rule catches a slip in shape, not in substance. A wrong passphrase passes `enter_secret` and
fails at `import_key` three steps later. Retrying the import reads the same artifact. The operator
must abort and start a new run.
