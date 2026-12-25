# Authentication

Credentials declare what a credential grants, which backend uses it, and how its value is supplied.
Declare them under `credentials`. See [Materials, artifacts, and
credentials](../writing/artifacts-and-credentials.md).

## `authenticate`

`authenticate` presents a credential to its backend. It can unlock keys on a card or token, open a
YubiKey management session, or log in to a PKCS#11 token.

- **Reads:**
  - `credential`, a credential declared under `credentials`, referenced as `${credential.<id>}`.
  - `value`, a secret or bytes artifact holding the credential's value, for `source: held` only.
- **Parameters:** `message`, shown to the operator when the step starts.
- **Creates:** none.
- **Backends:** the step's `backend` must be the credential's backend. Supported combinations are:
  - PIV: `[use_keys]` with `source: entered`.
  - YubiKey: `[use_keys]` with `source: entered`; management-key grants within `manage_keys` and
    `manage_device` with `source: factory_default`, `held`, or `protected_by`.
  - PKCS#11: any grants with `source: entered`, `on_device`, or `out_of_band`.
  - The mock backend accepts PKCS#11 and YubiKey management-key combinations for dry runs. OpenSSL
    does not support credentials.
- **Transcript:** a public `backend_operation` fact records the credential ID, grants, and source.
  It records `login` and `principal` only when they are declared. If the device reports which
  account logged in, the fact's outputs record it as `principal`. It never records the credential's
  value. For `out_of_band`, it also records the description entered by the role holder. For a PIN,
  the fact records the remaining-try count when the device reports one. A PKCS#11 token reports a
  count only on its final try. After a wrong PIN, the fact records `retries_low: true` when the
  token reports a low count; otherwise, it records neither field. On a YubiKey, it records whether
  the PIN and PUK still have their factory values. For a management key, it records its algorithm,
  3DES or AES, and whether it is still the factory key.

With `source: entered`, the role holder types the credential. Rite masks the entry. A PIV PIN has 6
to 8 characters. A PKCS#11 token reports the byte lengths it accepts. If the PIN has the wrong
length, Rite asks again and sends nothing to the device, so the entry costs no try. Before
prompting, the step warns when the device reports one try left or a low retry count. A wrong PIN
fails the step. When the device reports a remaining-try count, the step reports it. A blocked PIN
also fails the step. See [Errors and retries](../writing/error-handling.md).

With `source: on_device`, Rite starts the login without prompting for the credential. The device
asks for it directly, for example through a PIN pad or protected authentication path. Rite sends no
credential value. On a PKCS#11 token, the step fails when the token reports no PIN pad or other path
of its own. A login cancelled on the device fails the step, which can be retried.

With `source: out_of_band`, Rite does not start the login. The role holder logs in outside Rite, for
example on the HSM's terminal or with a vendor tool. The step shows guidance and asks the role
holder to confirm that the login was made. A no answer fails the step, which can be retried. Rite
then asks, "Who logged in, and which cards, keys or tokens were used?" The role holder's answer is
recorded in the transcript. Rite sends nothing to the device.

After a card verifies a PIN, it stays unlocked for later steps on the same backend until the run
ends, the card is reset or removed, or a key with PIN policy `ALWAYS` is used once. The `per_use`
authentication policy corresponds to `ALWAYS`; see [Access
policy](../backends/yubikey.md#access-policy).

On a YubiKey, `authenticate` warns when the PIN or PUK is still at its factory value. For the
management-key sources and the session needed by `generate_key`, see [The management key in a
ceremony](../backends/yubikey.md#the-management-key-in-a-ceremony). A `protected_by` credential must
name a credential that grants `use_keys`, uses `source: entered`, and belongs to the same backend.
The step asks for and verifies that credential's PIN, then authenticates with the management key
released by the card. The card is unlocked as well.

On a PKCS#11 backend, `login` selects the account type for the login. Its values are `user` and
`so`; the default is `user`. `so` logs in as the token's security officer, using PKCS#11's `CKU_SO`
role. `rite check` refuses `login` on a provider other than PKCS#11.

`principal` names the account on the device that owns the credential, such as the NetHSM user
`admin`. Rite records it in the transcript. Rite does not send it to the device because the module
configuration names the account.

A PKCS#11 login lasts until `end_session` or the end of the run. The token refuses a second login,
regardless of whether the second login uses the correct PIN. Separately, `rite check` refuses a
second `authenticate` on the same PKCS#11 backend while a session opened by Rite remains open. Add
an `end_session` step before another Rite login. A login made `out_of_band` does not count for this
rule. The step fails before prompting when the PIN for the selected login is blocked. It also fails
when the user PIN was never set. It warns when the token requires its PIN to be changed before use.

A step that generates, imports, unwraps, wraps, or deletes a key needs an open session on its
backend that grants `manage_keys`. Without one, `rite check` reports an error and suggests adding an
`authenticate` step. A step that uses a private key needs a session granting `use_keys`. Without
one, `rite check` reports an error on PKCS#11 and a warning on PIV or YubiKey. `unblock` is a grant
in the credential model, but no backend supports it yet.

## `end_session`

`end_session` ends a session associated with a credential.

- **Reads:**
  - `credential`, a credential declared under `credentials`, referenced as `${credential.<id>}`.
- **Parameters:** `message`, shown to the operator when the step starts.
- **Creates:** none.
- **Backends:** the step's `backend` must be the credential's backend. On PKCS#11 and the mock
  backend, Rite logs out. For an `out_of_band` credential, the role holder ends the session and
  confirms when it is done. `rite check` refuses `end_session` on PIV and YubiKey.
- **Transcript:** a public `backend_operation` fact records `end_session` and the credential. For an
  `out_of_band` credential, it also records the description entered by the role holder.

For an `out_of_band` credential, the step asks the role holder to confirm that the session has
ended. If the role holder answers no, the step warns that the session must end before the ceremony
can continue. The operator can end the session or abort. The step asks again until the role holder
confirms. Rite then asks, "Who ended, and which cards, keys or tokens were used?" The role holder's
answer is recorded in the transcript. Rite does not log out from the device.

`rite check` refuses `end_session` when the credential has no open session. It also checks that a
later PKCS#11 login does not start while another Rite login on the same backend remains open.

`rite check` warns when a session grants more than `use_keys`, or uses a security-officer login, and
remains open after its last required step while later steps on that backend need something else. The
warning applies when the backend can end sessions.

This NetHSM example ends the security-officer session before logging in as the user:

```yaml
credentials:
  hsm_admin:
    backend: hsm
    grants: [manage_keys]
    login: so
    principal: admin
    source: entered
  hsm_operator:
    backend: hsm
    grants: [use_keys]
    principal: operator
    source: entered

steps:
  admin_login:
    action: authenticate
    backend: hsm
    reads:
      credential: ${credential.hsm_admin}
  generate_key:
    action: generate_key
    backend: hsm
    with:
      algorithm: ECDSA-P256
      label: signing-2026
    creates: signing_key
  admin_logout:
    action: end_session
    backend: hsm
    reads:
      credential: ${credential.hsm_admin}
  user_login:
    action: authenticate
    backend: hsm
    reads:
      credential: ${credential.hsm_operator}
  sign:
    action: sign_data
    backend: hsm
    reads:
      key: ${artifact.signing_key}
      data: ${artifact.message}
    creates: signature
```
