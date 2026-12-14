# Randomness

A ceremony uses three kinds of random values, from distinct sources. Only values from the
ceremony entropy source are re-checked by `rite verify`.

## Kinds of randomness

| Kind | Source | Examples | Secret | Re-checked by `rite verify` |
|---|---|---|---|---|
| Drawn values | Ceremony entropy source | Certificate serial | No | Yes, against the recorded inputs |
| Backend randomness | The step's backend | Keys, Shamir coefficients, content-encryption keys | Yes | No |
| Operating system randomness | The operating system's random source | Machine seed, run ID, transcript salts | Salts for withheld facts | No |

A value drawn from the ceremony entropy source is public. The transcript records the machine seed
and every contribution, so anyone with the transcript can re-derive every drawn value. The only
consumer is `issue_certificate`, which draws a 16-byte certificate serial with purpose
`cert-serial`. The 16 bytes become the certificate's serial number, encoded as an unsigned
`INTEGER`. No key, share, or other secret comes from this source because every reader of the
transcript can re-derive what it produces.

Backend randomness is produced by the backend, outside Rite's entropy source. OpenSSL generates
its keys and the polynomial coefficients used by `split_secret`. A YubiKey generates its keys on
the card with its own generator. For `encrypt_data` and a CMS `wrap_key`, OpenSSL generates a
content-encryption key and an AES-GCM nonce. For an EC recipient, it also generates an ephemeral
key pair. Signature algorithms use their own random values, such as ECDSA's `k` and the RSA-PSS
salt. PIV and YubiKey backends draw the RSA-PSS salt from the operating system's random source.
The card computes ECDSA itself. OpenSSL key IDs also contain 16 random bytes. These identifiers
name a key within a run and are recorded in public facts. Rite cannot re-check backend randomness.
Choosing a backend means choosing whose random generator the ceremony trusts for keys and secrets.

Rite takes other values directly from the operating system's random source: the 32-byte machine
seed at the start of a run, the 16-byte run ID in the transcript header, and the 16-byte salt for
each transcript fact. A salt hides a withheld fact in a disclosure. It must stay secret from
readers of that disclosure, so it does not come from the public ceremony entropy source. See
[Transcripts](transcript-format.md) for salts and disclosures.

## Ceremony entropy source

The ceremony entropy source is Rite's source of public random values that can be re-derived from
the transcript. Rite seeds it once at the start of a run, before any step, with a 32-byte machine
seed from the operating system. The public `entropy_seeded` fact records the seed as `m` in hex,
its `source` (`os` or `dry-run`), and the `derivation` (`rite-kdf/v1`).

A participant can add a contribution with the [`gather_entropy`](../actions/entropy.md) action.
A contribution must not be empty or blank. Rite accepts any other value and does not judge its
quality. It folds the accepted value verbatim as UTF-8 text. A contribution is public and must not
contain a secret. Rite folds each contribution into the source and advances its epoch. An epoch is
the number of contributions folded so far. Each contribution affects only values drawn after it.

The previous seed is the HMAC key and the contribution is the message. A weak or empty
contribution never weakens the machine seed. An unpredictable contribution adds unpredictability
when the machine's generator is weak or predictable and the binary is honest.

Rite derives each drawn value from the seed for the current epoch and a derivation path of
`<epoch>/<step>/<purpose>`. A purpose names the kind of value, such as `cert-serial`. A step
draws a purpose at most once.

The derivation uses HKDF-SHA-256. The exact byte encodings and derivation rules are specified in
[Ceremony entropy and verifiable randomness](https://github.com/rite-ly/rite/blob/main/docs/development/entropy-and-verification.md).

## What `rite verify` checks

`rite verify` rebuilds the source from the recorded machine seed, folds each recorded contribution
in chain order, checks each recorded epoch, and re-derives each drawn value from its path. It
rejects an unknown derivation, a second seed fact, an out-of-sequence epoch, a path inconsistent
with its step or epoch, a repeated path, or a value that does not re-derive.

Re-derivation shows that a drawn value follows from the recorded inputs. It cannot be set directly
to a chosen value after those inputs are recorded. However, the machine chooses the machine seed,
and nothing commits to that seed outside the machine before the contribution is entered. A machine
that controls its seed can try different seeds and keep one whose drawn values it prefers. A
participant's contribution lets the participant see and record an input the machine did not
choose, but it does not prevent the machine from rewriting the transcript before the fingerprint
is written down. Re-derivation does not show that the machine seed was random, or that a drawn
value is secret or unpredictable to someone who can read the transcript.

`rite verify` also checks that each certificate carries the serial drawn for it. It compares the
drawn value with the serial the `issue_certificate` step recorded. When the run directory or bundle
holds the certificate file, it compares the drawn value with the serial in that file too.
Verification fails when a certificate has no drawn serial or carries another value. The comparison
is between numbers. DER strips leading zero bytes, so the encoded serial can be shorter than the
16-byte draw.

`rite verify` cannot check backend randomness.

## Dry runs

A dry run uses a fixed, publicly known machine seed and records `source: dry-run`. Its header has
`dry_run: true`, so its drawn values are not evidence of randomness in a real ceremony.
