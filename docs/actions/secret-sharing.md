# Secret sharing

Secret sharing divides a secret into shares, a chosen number of which can reconstruct it. For
example, any two of three custodians can recover a wallet's recovery phrase; one alone learns
nothing.

- [`split_secret`](#split_secret) divides a secret or a symmetric key into shares.
- [`reveal`](#reveal) shows a share, or any secret, for its custodian to write down.
- [`enter_share`](#enter_share) takes a share back from its worksheet.
- [`combine_shares`](#combine_shares) reconstructs the secret from the shares that come back.

## `split_secret`

`split_secret` divides a secret into shares and checks that every set of `threshold` shares
reconstructs it.

- **Reads:** exactly one of `secret`, any artifact that resolves to bytes, or `key`, a symmetric
  key held by the backend.
- **Parameters:** `threshold`, the number of shares needed to reconstruct the secret; `shares`, the
  number created; `scheme`, by default and only `rite-sss/v1`.
- **Creates:** shares.
- **Backends:** OpenSSL, which supplies the randomness.
- **Transcript:** a `backend_operation` fact, public: the scheme, threshold, and share count, the
  artifact split by name, the key's check value for `key`, and the number of combinations checked.
  For `key`, an earlier `backend_operation` fact records the export.

```yaml
split_seed:
  action: split_secret
  backend: openssl
  reads:
    secret: ${artifact.seed}
  with:
    threshold: 2
    shares: 3
  creates: shares
```

`secret` can be a material brought into the room or a secret typed into an earlier step.
`threshold` and `shares` both range from 2 to 100, and the number of shares must be at least the
threshold.

The step creates one artifact holding every share. A later step reads one share at a time, named
`share_1` through `share_<n>`, as `${artifact.shares.share_2}` in its `reads` input. `rite check`
refuses `${artifact.shares}` where one share is expected, catching the mistake before the first
share leaves the room. A share must not appear in `with`, a `description`, or a message: an
expression makes a copy the run does not wipe, and a message is recorded in the transcript. A step
that shows or combines a share borrows it and gives it back.

Shares are never written to a file. A file holding every share is the secret in another form. One
share at a time leaves the machine, on a worksheet through `reveal` or sealed to one custodian's
public key through `encrypt_data`.

### Split validation

Before the step completes, every combination of `threshold` shares is combined and compared with
the secret. A share that leaves the room has been shown to work with every other share.

The check limits the split to 100,000 combinations. A shape with more combinations, such as
9-of-20, is refused. Accepted examples include 2-of-100, 3-of-85, 4-of-40, 5-of-26, and 8-of-16.
`rite check` does not count combinations; a dry run does. A dry run identifies whether a split
exceeds the limit.

A split needs randomness from the step's backend, which is why `split_secret` names one. A biased
draw would leak the secret, so the backend supplies randomness as it does for a generated key.
Rite implements the arithmetic in one file intended to be read in full. See
[Cryptographic dependencies](https://github.com/rite-ly/rite/blob/main/docs/development/cryptographic-dependencies.md)
for why this is the one primitive not taken from a provider.

### Splitting a key

The `key` input splits a symmetric key held by the backend. The example generates a key with an
exportable policy and splits it. A later recovery can import it with `import_key`:

```yaml
make_kek:
  action: generate_key
  backend: openssl
  with:
    algorithm: AES-256
    policy:
      sensitive: false
      extractable: true
  creates: kek

split_kek:
  action: split_secret
  backend: openssl
  reads:
    key: ${artifact.kek}
  with:
    threshold: 3
    shares: 5
  creates: shares
```

The `key` input shows that the key leaves its backend in this step. The split reads its value and
does not pass it on: later steps can name only the shares, not the key's value. The `key` input
names a whole key; its check value, `${artifact.kek.kcv}`, is bytes and can be split with the
`secret` input instead.

The key's policy determines whether its value may leave. The default keeps it inside and refuses
the split. Both `sensitive: false` and `extractable: true` are required. Set them in the step that
generates, imports, or unwraps the key; see
[Key extractability policy](key-wrapping.md#key-extractability-policy). A backend that never lets
a key's value out, such as a PIV card, cannot be used for this input. See
[PIV and YubiKey](../backends/yubikey.md).

The transcript records the export as soon as the value leaves the backend. If the split later
fails, the transcript still shows the export. The export and split facts both carry the key's
check value, computed by the backend over the bytes it handed over and compared with the value
recorded for the key. The shares are tied to the key, and the key to whatever it encrypted.

## `reveal`

`reveal` shows a value once, for its custodian to write down on a worksheet.

- **Reads:** `value`, one share or any artifact that resolves to bytes.
- **Parameters:** `message`, required, the window's title and the worksheet's heading; `note`,
  shown with the value and printed beneath the heading; `format`, `paper32` by default, `hex`, or
  `bip39`; `length`, the value's size in bytes, or in words for `bip39`.
- **Creates:** nothing.
- **Backends:** none.
- **Transcript:** a `prompt_answered` fact, restricted: the message, the note, and the
  acknowledgment. Never the value.

```yaml
reveal_share_1:
  action: reveal
  role: ${role.custodian_1}
  reads:
    value: ${artifact.shares.share_1}
  with:
    message: "Share 1, for the first custodian's envelope"
    length: 35
```

The window first says the value is coming, with the step's `note`, and shows it when the custodian
presses Enter. Pressing Enter again asks whether every row is written down and checked, since the
value is not shown again. Only a yes closes the window and removes the value from the screen. In a
plain console, the value stays in the terminal and the custodian is told to clear it. `message`
identifies the value and says what to do with it.

A value is shown in rows of characters, with 28 data characters and 4 parity characters per row;
the last row is shorter. The alphabet contains digits and letters except `I`, `L`, `O`, and `U`,
in either case. When a value is typed back, `O` reads as `0`, `I` or `L` as `1`, and `U` as a
character that could not be read. A 32-byte secret takes 2 rows of 32 characters. The encoding is
called `paper32`; for row correction and recovery of unreadable characters during entry, see
[`enter_share`](#enter_share). The `format: hex` value shows the bytes as 2 characters per byte
instead.

With `length`, the worksheet has exactly the right number of rows, and `reveal` refuses a value of
another size before showing it. Without `length`, the worksheet has 5 rows to use as needed, or
24 rows for a phrase.

A dry run walks through a `reveal` step. A real run without a screen, under `--frontend headless`,
stops at that step because no one is there to write. A secret is not printed to a log.

### Worksheets

`rite script` prints a worksheet for every `reveal` step, one page per step, in a separate
document named `<name>.worksheets.html` beside the printed script. The worksheet is printed once
and kept with the value while the script is copied for everyone in the room. It has rows of boxes
in groups of 4, parity cells shaded at the end of each row, the encoding named in small print, and
the step's `note` beneath the heading. A phrase's worksheet has 8 boxes per word, the longest word
in the list.

### Recovery phrases

`reveal` with `format: bip39` shows a secret as a wallet's recovery phrase, with one numbered word
per row in the order a wallet asks for the words. It is for what `enter_secret` with
`format: bip39` took in: entropy of 16 to 32 bytes in steps of 4, most often recovered from shares:

```yaml
show_phrase:
  action: reveal
  reads:
    value: ${artifact.recovered}
  with:
    message: "Type these words into the spare device, in order"
    format: bip39
    length: 24
```

A share is refused, as is a value of any other length. Nothing records which format a secret was
typed in, so the step names the format. A phrase recovered and shown as `paper32` by mistake
appears as rows of characters, not words. For the `bip39` format itself, see
[BIP-39 recovery phrases](manual-entry.md#bip-39-recovery-phrases).

## `enter_share`

`enter_share` takes a share from its worksheet, one row at a time.

- **Reads:** none.
- **Parameters:** `message`, required, identifies the worksheet; `note`, shown with the rows;
  `format`, `paper32` by default or `hex`; `length`, the share's length in bytes, as on the
  `reveal` step that created the worksheet.
- **Creates:** one share.
- **Backends:** none.
- **Transcript:** a `prompt_answered` fact, restricted: the message, the note, the format, and
  that rows were entered. A `backend_operation` fact, public: the scheme, the threshold, the
  share's index, and the rows that needed repair. Never the typed value.

```yaml
type_share_back:
  action: enter_share
  with:
    message: "Recovery share 3"
    length: 35
  creates: share_from_bag_3
```

Each row is checked as it is typed. A wrong character is corrected and the row is identified, so
the custodian can check that character on the worksheet. Up to 2 unreadable characters, typed as
`?`, are recovered; a row that needs more is typed again. Case, spaces, and dashes do not matter.
When all rows are entered, rows that are not a share, such as rows from a different worksheet,
are refused and requested again.

With `length`, the prompt requests exactly the right number of rows and refuses a share of another
size. Every row but the last is full, so a short row is the last one. Without `length`, a short
row ends the entry, as does an empty row after full rows.

A share typed back is already one share and is named alone, without `.share_<n>`.

A run without a screen stops at this step, including a dry run, because only a custodian can read
the rows from a worksheet.

## `combine_shares`

`combine_shares` reconstructs the secret from at least `threshold` shares.

- **Reads:** `shares`, a list of at least two shares, in any order. Each is a share from a split or
  from `enter_share`, or a secret or bytes in the share layout, such as a share decrypted by
  `decrypt_data`.
- **Parameters:** none.
- **Creates:** a secret.
- **Backends:** none.
- **Transcript:** a `backend_operation` fact, public: the scheme, the threshold, and the indexes of
  the shares used.

```yaml
recover_seed:
  action: combine_shares
  reads:
    shares:
      - ${artifact.shares.share_3}
      - ${artifact.shares.share_1}
  creates: recovered_seed
```

Each share identifies how many shares are needed. Too few shares are refused before computation.
Shares that disagree about that count or the secret's length are also refused.

Shares cannot identify every incorrect combination. Two shares from different splits of the same
shape combine into a wrong secret without complaint. A recovery therefore ends by checking the
result against something visible, such as an address shown by the wallet after the phrase is
restored, a check value printed by a token, or a `check_value` against a known digest in a drill.

The recovered secret stays in memory and is dropped with the run, like data decrypted by
`decrypt_data`. See [Decrypted data](data-encryption.md#decrypted-data).

## Encrypting a share to a custodian

`encrypt_data` seals one share to a key only one custodian has, such as a public key whose private
half is on that custodian's card. Only that custodian can decrypt it:

```yaml
seal_share_1:
  action: encrypt_data
  backend: openssl
  reads:
    data: ${artifact.shares.share_1}
    recipient: ${artifact.holder_1_public}
  creates: share_1_sealed
```

The container holds the share's bytes in the layout described under [Share encoding](#share-encoding),
the same bytes a worksheet carries. The `encryption_key` input also works for a symmetric key held
by the custodian's own backend. The transcript records the share's scheme, threshold, and index,
and the recipient key.

The threshold holds only if the keys are as separate as the custodians. Seal each share to a
different key held by a different custodian. Two shares sealed to one key give one custodian two
votes; shares sealed under keys held by one backend can be decrypted by whoever controls that
backend.

At recovery, each custodian decrypts their share with `decrypt_data`, and `combine_shares` reads
the decrypted bytes:

```yaml
open_share_1:
  action: decrypt_data
  backend: openssl
  reads:
    encrypted_data: ${artifact.share_1_sealed}
    decryption_key: ${artifact.holder_1_key}
  creates: opened_share_1

recover_kek:
  action: combine_shares
  reads:
    shares:
      - ${artifact.opened_share_1}
      - ${artifact.opened_share_3}
  creates: recovered_kek
```

The container is CMS `AuthEnvelopedData`, as for any content `encrypt_data` seals. See
[CMS container](data-encryption.md#cms-container). A custodian can also decrypt it outside Rite
with `openssl cms -decrypt -inkey` and bring the share back as a file.

## Share format

A share contains three things: the number of shares needed to reconstruct the secret, the share's
index (1, 2, 3, and so on), and one value per byte of the secret. Written down, it is 3 bytes
longer than the secret, with a version byte first. A 32-byte secret produces a 35-byte share;
`length` on `reveal` and `enter_share` takes that size.

## What the transcript records

The transcript never records a share, secret, or digest of either. It also omits the secret's
length because that length would reveal the secret's size and, for a passphrase, its character
count. A sealed share's container is as long as the share, 3 bytes longer than the secret, so
someone holding the container can determine the secret's length.

## Share encoding

A split selects its scheme with `scheme` under `with`. `rite-sss/v1` is the default and the only
scheme. Shares retain the scheme: every step that later writes a share, on paper or sealed to a
custodian, writes that scheme's layout. A step that reads a share learns the scheme from its first
byte. The transcript names the scheme so a recovery decades later can identify it.

`rite-sss/v1` is Shamir's secret sharing over GF(2⁸) with the AES polynomial, one polynomial per
byte of the secret, shares evaluated at 1, 2, 3, and so on, and the secret at 0. This is the
construction in [draft-mcgrew-tss-03](https://datatracker.ietf.org/doc/html/draft-mcgrew-tss-03)
and [SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md), with field
arithmetic from section 4.2 of [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final). Rite's
shares combine with any GF(256) implementation of this construction. The test suite checks the
draft's vector and a split computed with SLIP-0039's reference implementation.

A share's bytes are `[version][threshold][index]` followed by the per-byte values. Version 1
identifies `rite-sss/v1`. The layout does not change, and a later scheme gets its own version byte.
Without the first 2 bytes, it is the plain share described in section 3 of draft-mcgrew-tss-03.

A paper share encodes those bytes as `paper32`: 5 bits per character in the order
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Rows contain 28 characters followed by 4 parity characters.
The parity is the row's polynomial, through its data at field elements 0 to 27 of GF(32) with
x⁵ + x² + 1, evaluated at elements 28 to 31. Decoding a correct worksheet without Rite requires
none of that: drop the last 4 characters of each row, read the rest as base 32, drop the first
byte, read the threshold and index, and give the rest to the arithmetic above.
