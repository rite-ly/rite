# Authentication

`authenticate` presents a credential to a backend, such as a card PIN, a PKCS#11 token's user PIN,
or a YubiKey management key.
Declare credentials, grants, and sources under `credentials`. See [Materials, artifacts, and
credentials](../writing/artifacts-and-credentials.md).

## `authenticate`

`authenticate` presents a credential to its backend to unlock the keys on a card or token, or to
open a YubiKey admin session.

- **Reads:**
  - `credential`, a credential declared under `credentials`, referenced as `${credential.<id>}`.
  - `value`, a secret or bytes artifact holding the credential's value, for `source: held` only.
- **Parameters:** `message`, shown to the operator when the step starts.
- **Creates:** none.
- **Backends:** the step's `backend` must be the credential's backend. Supported combinations are:
  - A user credential with source `entered` on a PIV, YubiKey, or PKCS#11 backend.
  - An admin credential with source `factory_default`, `held`, or `protected_by` on a YubiKey
    backend.
- **Transcript:** a public `backend_operation` fact recording the credential ID, grants, and source.
  It never records the credential's value or length. For a PIN, it records the remaining-try count
  when the device reports one. A PKCS#11 token reports a count only on its final try. After a wrong
  PIN, the fact records `retries_low: true` when the token reports a low count; otherwise, it
  records neither field. On a YubiKey, it records whether the PIN and PUK still have their factory
  values. For a management key, it records its algorithm (3DES or AES) and whether it is still the
  factory key.

With `protected_by`, the transcript has two facts, one for the PIN and one for the management key,
in that order.

```yaml
unlock_card:
  action: authenticate
  backend: token
  reads:
    credential: ${credential.card_pin}
  with:
    message: "Enter the card PIN to unlock the signing key."
```

`rite check` refuses a step that reads a `held` credential without `value`, a `value` for any other
source, and a credential whose backend does not support its `grants` and `source`. The fields
`grants: unblock` and `source: on_device` are not supported. For an unsupported combination, prepare
the device with its vendor's tool before the ceremony.

The step's role holder types the PIN, and Rite masks the entry. A PIV PIN has 6 to 8 characters. A
PKCS#11 token reports the byte lengths it accepts. If the PIN has the wrong length, Rite asks again
and sends nothing to the device, so the entry costs no try. Before prompting, the step warns when
the device reports one try left or a low retry count. A wrong PIN fails the step. When the device
reports a remaining-try count, the step reports it. A blocked PIN also fails the step. See [Errors
and retries](../writing/error-handling.md).

After the card verifies the PIN, it stays unlocked for later steps on the same backend until the run
ends, the card is reset or removed, or a key with PIN policy `ALWAYS` is used once. The `per_use`
authentication policy corresponds to `ALWAYS`; see [Access
policy](../backends/yubikey.md#access-policy).

On a YubiKey, `authenticate` warns when the PIN or PUK is still at its factory value. For
management-key sources and the admin session needed by `generate_key`, see [The management key in a
ceremony](../backends/yubikey.md#the-management-key-in-a-ceremony). A `protected_by` credential must
name a user credential with `source: entered` on the same backend. The step asks for and verifies
that credential's PIN, then authenticates with the management key released by the card. The card is
unlocked as well.

On a PKCS#11 token, the login lasts until the run ends. The token refuses a second login, whether
or not the PIN is correct, so `rite check` refuses a second `authenticate` with a user credential
on the same backend. The step fails before prompting when the token's user PIN is blocked or was
never set. It warns when the token requires its PIN to be changed before use.
