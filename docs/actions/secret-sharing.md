# Secret sharing

Secret sharing divides a secret into shares. A chosen number of shares can reconstruct the secret.
For example, any two of three custodians can recover a wallet's recovery phrase. One custodian
alone learns nothing.

- [`split_secret`](#split_secret) divides a secret or a symmetric key into shares.
- [`reveal`](#reveal) shows a share, or any secret, for its custodian to write down.
- [`enter_share`](#enter_share) takes a share back from its worksheet.
- [`combine_shares`](#combine_shares) reconstructs the secret from the shares that come back.

## `split_secret`

`split_secret` divides a secret into shares. It checks that every set of `threshold` shares
reconstructs the secret.

- **Reads:** exactly one of:
  - `secret`, any artifact that resolves to bytes.
  - `key`, a symmetric key held by the backend.
- **Parameters:**
  - `threshold`, the number of shares needed to reconstruct the secret.
  - `shares`, the number of shares to create.
  - `scheme`, by default and only `rite-sss/v1`.
- **Creates:** shares.
- **Backends:** OpenSSL and PKCS#11. The backend supplies the randomness.
- **Transcript:**
  - A public `backend_operation` fact recording:
    - The scheme, threshold, and share count.
    - The name of the artifact split.
    - For `key`, the key's check value.
    - The number of combinations checked.
  - For `key`, an earlier public `backend_operation` fact recording the export.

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

The `secret` input can name material brought into the room or a secret typed in an earlier step.
Both `threshold` and `shares` must be between 2 and 100. The share count must be at least the
threshold.

The step creates one artifact that holds every share. The shares are named `share_1` through
`share_<n>`. A later step reads one share at a time, such as `${artifact.shares.share_2}` in a
`reads` input. `rite check` refuses `${artifact.shares}` where a step expects one share. This
catches the mistake before the first share leaves the room.

Do not put a share in `with`, a `description`, or a message. An expression makes a copy that the
run does not wipe. A message is recorded in the transcript. A step that shows or combines a share
borrows it and gives it back.

Shares are never written to a file. A file holding every share would hold the secret in another
form. One share at a time leaves the machine, either on a worksheet through `reveal` or sealed to
one custodian's public key through `encrypt_data`.

### Split validation

Before the step completes, Rite combines every combination of `threshold` shares and compares
the result with the secret. A share that leaves the room has been checked against every other
share.

The check allows at most 100,000 combinations. Rite refuses a split with more combinations, such
as 9-of-20. Accepted examples include 2-of-100, 3-of-85, 4-of-40, 5-of-26, and 8-of-16.
`rite check` does not count combinations, but a dry run does. A dry run identifies whether a split
exceeds the limit.

A split needs randomness from the step's backend, so `split_secret` names a backend. A biased draw
would leak the secret. The backend supplies randomness as it does for a generated key. Rite never
draws it from the ceremony entropy source. See [Randomness](../evidence/randomness.md). Rite
implements the arithmetic in one file intended to be read in full. See [Cryptographic
dependencies](https://github.com/rite-ly/rite/blob/main/docs/development/cryptographic-dependencies.md)
for why Rite does not take this primitive from a provider.

### Splitting a key

The `key` input splits a symmetric key held by the backend. This example generates an exportable
key and splits it. A later recovery can import the key with `import_key`:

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

The `key` input shows that the key leaves its backend in this step. The split reads the key's value
and does not pass it on. Later steps can name the shares, but not the key's value. The `key` input
names a whole key. Its check value, `${artifact.kek.kcv}`, is bytes and can instead be split with
the `secret` input.

The key's policy determines whether its value may leave the backend. The default keeps the value
inside and prevents the split. Both `sensitive: false` and `extractable: true` are required. Set
them in the step that generates, imports, or unwraps the key. See [Key
policy](key-generation.md#key-policy). A backend that never releases a key's value, such as a PIV
card, cannot supply this input. See [PIV](../backends/piv.md).

The transcript records the export as soon as the value leaves the backend. The transcript still
shows the export if the split later fails. Both the export and split facts carry the key's check
value. The backend computes that value over the bytes it handed over and compares it with the
value recorded for the key. The shares are tied to the key, and the key is tied to whatever it
encrypted.

## `reveal`

`reveal` shows a value once for its custodian to write down on a worksheet.

- **Reads:** `value`, one share or any artifact that resolves to bytes.
- **Parameters:**
  - `message`, required, the window's title and the worksheet's heading.
  - `note`, shown with the value and printed beneath the heading.
  - `format`, `paper32` by default, `hex`, or `bip39`.
  - `length`, the value's size in bytes, or in words for `bip39`. Rite fills it in when earlier
    steps fix the size.
- **Creates:** nothing.
- **Backends:** none.
- **Transcript:** a restricted `prompt_answered` fact recording the message, the note, and the
  acknowledgment. The value is never recorded.

```yaml
reveal_share_1:
  action: reveal
  role: ${role.custodian_1}
  reads:
    value: ${artifact.shares.share_1}
  with:
    message: "Share 1, for the first custodian's envelope"
```

The window first says that the value is coming and shows the step's `note`. It displays the value
when the custodian presses Enter. After another Enter, the window asks whether every row has been
written down and checked. It does not show the value again. Only a yes closes the window and
removes the value from the screen. In a plain console, the value stays in the terminal, and the
custodian is told to clear it. The `message` identifies the value and says what to do with it.

The value appears in rows of characters. Each row has 28 data characters and 4 parity characters,
except that the last row can be shorter. The alphabet contains digits and letters except `I`, `L`,
`O`, and `U`, in either case. When a value is typed back, `O` reads as `0`, and `I` or `L` reads
as `1`. `U` reads as a character that could not be read. A 32-byte secret takes a row of 32
characters and a row of 28. Its 35-byte share takes 2 full rows of 32 characters. This encoding is
called `paper32`. For row correction and recovery of unreadable characters during entry, see
[`enter_share`](#enter_share). The `format: hex` value shows the bytes as 2 characters per byte
instead.

When Rite reads a definition, it follows the size of each artifact through the steps. These steps
fix a size:

- `enter_secret` or `enter_value` with a `length`, in any format except `text`.
- `enter_share` with a `length`.
- `generate_key`, `import_key`, or `unwrap_key` with an AES algorithm.
- `split_secret`, which adds 3 bytes to the secret.
- `combine_shares`, which removes those 3 bytes.
- An earlier `reveal` of the same value with a `length`.

Only a written value fixes a size. A `length`, `format`, or `algorithm` given by an expression,
such as `${param.n}`, does not.

When the size is known and the step gives no `length`, Rite fills it in. The worksheet that
`rite script` prints then has exactly the right number of rows. Before showing the value, `reveal`
rejects a value of another size. If the step gives a `length` and the size is known, `rite check`
compares the two. Every share of a split has the same size.

A material file or a decrypted value has no known size before the run. For these values, give
`length`. Without it, the worksheet has 5 rows to use as needed, or 24 rows for a phrase.

A dry run walks through a `reveal` step. A real run under `--frontend headless` stops at that step
because no one is there to write down the value. Rite does not print a secret to a log.

### Worksheets

`rite script` prints a worksheet for every `reveal` step. It writes one page per step in a separate
document named `<name>.worksheets.html`, beside the printed script. Print the worksheet once and
keep it with the value while the script is copied for everyone in the room. The worksheet has
rows of boxes grouped in fours. Parity cells are shaded at the end of each row. Small print names
the encoding, and the step's `note` appears beneath the heading. A phrase's worksheet has 8 boxes
per word, the length of the longest word in the list.

### Recovery phrases

`reveal` with `format: bip39` shows a secret as a wallet's recovery phrase. It shows one numbered
word per row, in the order a wallet asks for the words. Use it for what `enter_secret` with
`format: bip39` took in: entropy of 16 to 32 bytes, in steps of 4. Recovery phrases are most
often recovered from shares:

```yaml
show_phrase:
  action: reveal
  reads:
    value: ${artifact.recovered}
  with:
    message: "Type these words into the spare device, in order"
    format: bip39
```

The phrase typed before the split fixes the number of words, so this step requires no `length`.
`reveal` refuses a share and a value of any other length. Nothing records which format a secret
was typed in, so name the format in the step. A phrase recovered and shown as `paper32` by
mistake appears as rows of characters, not words. For the `bip39` format itself, see
[BIP-39 recovery phrases](manual-entry.md#bip-39-recovery-phrases).

## `enter_share`

`enter_share` takes a share from its worksheet, one row at a time.

- **Reads:** none.
- **Parameters:**
  - `message`, required, identifies the worksheet.
  - `note`, shown with the rows.
  - `format`, `paper32` by default or `hex`.
  - `length`, the share's length in bytes, as on the `reveal` step that created the worksheet.
- **Creates:** one share.
- **Backends:** none.
- **Transcript:**
  - A restricted `prompt_answered` fact recording the message, the note, the format, and that rows
    were entered.
  - A public `backend_operation` fact recording the scheme, the threshold, the share's index, and
    the rows that needed repair.
  - The typed value is never recorded.

```yaml
type_share_back:
  action: enter_share
  with:
    message: "Recovery share 3"
    length: 35
  creates: share_from_bag_3
```

Rite checks each row as it is typed. It corrects a wrong character and identifies the row, so the
custodian can check that character on the worksheet. Rite recovers up to 2 unreadable characters,
typed as `?`. It requests the row again if more characters need recovery. Case, spaces, and dashes
do not matter. After entry, Rite refuses rows that do not form a share, such as rows from a
different worksheet, and requests them again.

With `length`, the prompt requests exactly the right number of rows and refuses a share of another
size. Every row except the last is full, so a short row is the last one. Without `length`, a short
row ends the entry, as does an empty row after full rows.

A share typed back is already one share. Name it alone, without `.share_<n>`.

A run without a screen stops at this step, including a dry run. Only a custodian can read the rows
from a worksheet.

## `combine_shares`

`combine_shares` reconstructs the secret from at least `threshold` shares.

- **Reads:** `shares`, a list of at least two shares in any order. Each item can be a share from a
  split or from `enter_share`, or a secret or bytes in the share layout, such as a share decrypted
  by `decrypt_data`.
- **Parameters:** none.
- **Creates:** a secret.
- **Backends:** none.
- **Transcript:** a public `backend_operation` fact recording the scheme, the threshold, and the
  indexes of the shares used.

```yaml
recover_seed:
  action: combine_shares
  reads:
    shares:
      - ${artifact.shares.share_3}
      - ${artifact.shares.share_1}
  creates: recovered_seed
```

Each share identifies how many shares are needed. Rite refuses too few shares before computation.
It also refuses shares that disagree about that count or the secret's length. When `rite check`
knows the sizes of two shares and they differ, it rejects the step before the run.

Shares cannot identify every incorrect combination. Two shares from different splits with the
same shape combine into a wrong secret without complaint. End a recovery by checking the result
against something visible. Examples include an address shown by the wallet after the phrase is
restored, a check value printed by a token, or a `check_value` against a known digest in a drill.

The recovered secret stays in memory and is dropped with the run, like data decrypted by
`decrypt_data`. See [Decrypted data](data-encryption.md#decrypted-data).

## Encrypting a share to a custodian

`encrypt_data` seals one share to a key that only one custodian has, such as a public key whose
private half is on that custodian's card. Only that custodian can decrypt the share:

```yaml
seal_share_1:
  action: encrypt_data
  backend: openssl
  reads:
    data: ${artifact.shares.share_1}
    recipient: ${artifact.holder_1_public}
  creates: share_1_sealed
```

The container holds the share's bytes in the layout described under [Share
encoding](#share-encoding). It holds the same bytes as a worksheet. The `encryption_key` input also
works for a symmetric key held by the custodian's own backend. The transcript records the share's
scheme, threshold, and index, along with the recipient key.

The threshold holds only if the keys are as separate as the custodians. Seal each share to a
different key held by a different custodian. Two shares sealed to one key give one custodian two
votes. Anyone who controls a backend can decrypt shares sealed under keys held by that backend.

During recovery, each custodian decrypts their share with `decrypt_data`. Then
`combine_shares` reads the decrypted bytes:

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

The container is CMS `AuthEnvelopedData`, as for any content that `encrypt_data` seals. See
[CMS container](data-encryption.md#cms-container). A custodian can also decrypt it outside Rite
with `openssl cms -decrypt -inkey` and bring the share back as a file.

## Share format

A share contains three things: the number of shares needed to reconstruct the secret, the share's
index (1, 2, 3, and so on), and one value per byte of the secret. Written down, a share is 3 bytes
longer than the secret, with a version byte first. A 32-byte secret produces a 35-byte share.
`length` on `reveal` and `enter_share` takes that size. When the secret's size is known, Rite
works out the share's size for a `reveal`.

## What the transcript records

The transcript never records a share, secret, or digest of either. It also omits the secret's
length. That length would reveal the secret's size and, for a passphrase, its character count. A
sealed share's container is as long as the share, 3 bytes longer than the secret. Someone holding
the container can determine the secret's length.

## Share encoding

A split selects its scheme with `scheme` under `with`. `rite-sss/v1` is the default and the only
scheme. Shares retain the scheme. Every step that later writes a share, on paper or sealed to a
custodian, writes that scheme's layout. A step that reads a share learns the scheme from its first
byte. The transcript names the scheme so a recovery decades later can identify it.

`rite-sss/v1` is Shamir's secret sharing over GF(2⁸) with the AES polynomial. It uses one
polynomial per byte of the secret, evaluates shares at 1, 2, 3, and so on, and places the secret
at 0. This is the construction in
[draft-mcgrew-tss-03](https://datatracker.ietf.org/doc/html/draft-mcgrew-tss-03) and
[SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md), with field arithmetic
from section 4.2 of [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final). Rite's shares combine
with any GF(256) implementation of this construction. The test suite checks the draft's vector
and a split computed with SLIP-0039's reference implementation.

A share's bytes are `[version][threshold][index]` followed by the per-byte values. Version 1
identifies `rite-sss/v1`. The layout does not change. A later scheme gets its own version byte.
Without the first 2 bytes, the share is the plain share described in section 3 of
draft-mcgrew-tss-03.

A paper share encodes those bytes as `paper32`: 5 bits per character in the order
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Rows contain 28 characters followed by 4 parity characters.
The parity is the row's polynomial through its data at field elements 0 to 27 of GF(32) with
x⁵ + x² + 1. Rite evaluates that polynomial at elements 28 to 31. Decoding a correct worksheet
without Rite requires none of that. Drop the last 4 characters of each row, read the rest as base
32, drop the first byte, read the threshold and index, and give the rest to the arithmetic above.
