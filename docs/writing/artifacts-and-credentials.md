# Materials, artifacts, and credentials

Materials declare inputs needed for a ceremony. Artifacts include materials and values created by
steps. A credential declaration says which backend has a credential, what it grants, and where its
value comes from when a step needs it.

## Materials

Declare materials under `materials`, keyed by ID. A material can describe a file, a physical item,
or a key already held by a backend.

A file material's `type` names the kind of file it contains. Supported kinds are:

- `public_key`, `private_key`, `certificate`, `certificates`, and `csr`
- `attestation`, `signature`, `wrapped_key`, and `encrypted_data`
- `secret`, `bytes`, and `text`

A `wrapped_key` material also sets `scheme`, the scheme that wrapped the key. See
[Keys wrapped before the ceremony](../actions/key-wrapping.md#keys-wrapped-before-the-ceremony).

Set `path` to a file path relative to the ceremony definition. If a file material has no `path`,
provide it at run time. Set `title` and `description` to describe the material.

A physical material uses `type: physical`. Its optional `title`, `description`, `identifier`, and
`quantity` describe the item or items. Rite loads a physical material as a text artifact. Its value
is the `identifier`, the `title`, or the material ID. Supply a run-specific identifier with
`--material name=value`, without `@`. When the run supplies an identifier, the `material_loaded`
fact records it.

A `backend_key` material identifies a key already held by a backend. Set `backend`, `id`, and
`algorithm`; `expect_key` is optional. Rite binds this material at the first step that names it in
`reads`, not when the run starts. A `with` value can use its `.public` or `.kcv` only in a later
step. The `id` is how the backend names the key:

- On a PIV card or YubiKey, `piv:` and the slot, such as `piv:9c`.
- On a PKCS#11 token, the key's label, such as `root-ca-2026`.

`expect_key` states which key the step expects the backend to hold. The step fails if the key there
does not match. A key pair uses the `sha256:` fingerprint of its public key; an AES key uses its
`cmac-aes:` check value. An earlier ceremony's `generate_key` step usually records this value. A
check value detects a mistake, not a substitution. See
[`unwrap_key`](../actions/key-wrapping.md#unwrap_key).

A PKCS#11 token can hold an AES key. A PIV card or YubiKey holds only key pairs. Some tokens do not
compute a check value. A pinned AES key fails there, and without a pin the transcript names the key
only by its label.

For PIV key materials, see [PIV](../backends/piv.md#keys-placed-before-the-ceremony).

## File materials at run start

Rite loads every file material before step 1. A missing file or a kind mismatch stops the run before
that step. Rite checks file bytes when the kind can be identified from them: certificates, public
keys, and CSRs must parse; text must be UTF-8; a PEM private key must be labeled as one, on an
undamaged `-----BEGIN` line; encrypted data must be a CMS container; and a wrapped key must be what
its `scheme` writes, as far as the bytes show it.

The `path` in the definition is relative to that definition. On the command line, provide a file
material as `--material name=@path`, where `path` is relative to the current directory. For a file
material, `rite check` refuses a value without `@`. The `RITE_MATERIAL_<NAME>` environment variable
accepts the same file-path form. See the [CLI](../reference/cli.md) for input precedence and naming.

Rite records a `material_loaded` fact for each loaded material. It records a separate
`material_digest` fact for each non-secret file material, using SHA-256 of its bytes.

## Artifacts

A material and a step output are both artifacts. Reference either as `${artifact.<id>}` in a step.
Use `reads` to pass an artifact to an action under the input name that action expects. Use `creates`
to assign an ID to the artifact a step produces.

Some artifacts have properties:

- A key held by a backend has `.public` for its public key.
- An AES key held by a backend has `.kcv` for its 3-byte check value.
- The artifact produced by `split_secret` has `.share_1`, `.share_2`, and so on.

An input that accepts a public key also accepts the key pair that contains it. `rite check` rejects
an unknown property. See [Key generation](../actions/key-generation.md) for key-pair use and
public-key export.

## Secrets

The `private_key` and `secret` kinds are secrets. Rite never shows their values. It wipes them from
memory when they are dropped and never digests them in the transcript. Rite writes a secret to a
file only when an output declares it.

## Outputs

Declare files to write from a run under `output`, keyed by artifact ID. Each entry requires a `type`
naming a file kind and can include a `description`.

Rite writes only declared outputs to the run's `artifacts/` directory. It creates files with mode
`0600` and does not overwrite existing files. An `artifact_written` fact records the file name and
kind, and records a digest unless the kind is secret. A backend key is written as its public key.
Shares cannot be outputs. If a step creates an artifact that does not match its declared output
kind, the step fails.

## Credentials

Declare credentials under `credentials`, keyed by ID. Each declaration requires a `backend`, a
non-empty list of distinct `grants`, and a `source`. A credential holds no value. Its `title` and
`description` describe it in the script and at prompts.

`grants` identifies what the credential permits:

- `manage_keys`: generate, import, unwrap, wrap, or delete keys.
- `use_keys`: use a private key to sign or decrypt.
- `manage_device`: change device settings.
- `unblock`: reset a blocked PIN.

`unblock` is part of the credential model, but no backend supports a credential with that grant yet.
For example, `grants: [manage_keys, use_keys]` grants both permissions.

`source` identifies how the credential is supplied:

- `entered`: typed by the person assigned to the step's role.
- `factory_default`: the vendor's default value.
- `held`: supplied from an artifact.
- `on_device`: the device asks for the value directly, such as through a PIN pad or protected
  authentication path. Rite starts the login but sends no value.
- `out_of_band`: a person logs in outside Rite, such as on the HSM's terminal or with a vendor tool.
  Rite does not start the login.
- `{ protected_by: ${credential.<id>} }`: stored on the device and released by another credential.

A PKCS#11 credential can also declare `login: so` or `login: user`. The default is `user`. `so` logs
in as the PKCS#11 security officer (`CKU_SO`). `rite check` refuses `login` on providers other than
PKCS#11. The mock backend accepts this field for dry runs.

`principal` is optional free text naming the account on the device that owns the credential, such as
a NetHSM user name `admin`. It must not be empty. Rite records it in the transcript but does not
send it to the device. The module configuration names the account.

Supported combinations are:

- PIV: `grants: [use_keys]` with `source: entered`.
- YubiKey: `grants: [use_keys]` with `source: entered`; management-key grants within `manage_keys`
  and `manage_device` with `source: factory_default`, `held`, or `protected_by`.
- PKCS#11: any grants with `source: entered`, `on_device`, or `out_of_band`.
- OpenSSL: no credentials.

The mock backend accepts PKCS#11 and YubiKey management-key combinations for dry runs. `rite check`
refuses other combinations.

A credential with `source: protected_by` must name a credential that grants `use_keys`, uses
`source: entered`, and belongs to the same backend.

An `authenticate` step reads a credential with `reads: credential: ${credential.<id>}`. A credential
with `source: held` also requires a `value` input that references an artifact containing its value.
Other credential sources do not use `value`. The [Authentication](../actions/authentication.md) page
covers `authenticate` and `end_session`. A credential reference in text resolves to its title or ID,
never its value.
