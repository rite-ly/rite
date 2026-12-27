# Overview and configuration

A backend stores keys and performs cryptographic operations. Rite supports software backends, such
as OpenSSL, and hardware backends, such as PIV cards and YubiKeys. Each step that uses a key names
the backend that holds it. Steps that involve only people, such as `confirm` or `enter_secret`, do
not use a backend.

## Declaring a backend

Declare backends under `backends`. Give each backend a name and a `provider`. Each step names its
backend with `backend`:

```yaml
backends:
  openssl:
    provider: openssl
  token:
    provider: yubikey

steps:
  make_root_key:
    action: generate_key
    backend: openssl
    with:
      algorithm: ECDSA-P384
    creates: root_keypair
```

| Provider | What it is | Page |
|---|---|---|
| `openssl` | Software keys held in the memory of the `rite` process | [OpenSSL](openssl.md) |
| `piv` | The PIV application of a smart card | [PIV](piv.md) |
| `yubikey` | A YubiKey's PIV application, with the YubiKey extensions | [YubiKey](yubikey.md) |
| `pkcs11` | A token reached through its vendor's PKCS#11 module | [PKCS#11 tokens](#pkcs11-tokens) |
| `mock` | Mock backend for tests and dry runs | |

`rite check` refuses providers outside this list. The `piv` and `yubikey` providers need a build
with PC/SC support. Every release build includes it except the static musl Linux archives (see
[Install Rite](../install/install.md)). If a build does not include a declared provider,
`rite run` refuses to start the first step.

A key belongs to the backend that created or holds it. A step that uses a key's private half must
name that backend. `rite check` refuses a different backend. A step that reads only a key's
public half, such as `wrap_key` with a `recipient` or `${artifact.<id>.public}`, may read a key held
by any backend. For `verify_signature`, omit `backend` or name an OpenSSL backend.

## Operations by provider

| Operation | `openssl` | `piv` | `yubikey` | `pkcs11` |
|---|---|---|---|---|
| Generate a key ([Key generation](../actions/key-generation.md)) | Every algorithm | No | RSA and ECDSA | Every algorithm the token has |
| Sign | Yes | Yes | Yes | Yes |
| Verify a signature | Yes | No | No | No |
| Wrap or unwrap a key ([Key wrapping](../actions/key-wrapping.md)) | Yes | No | No | Raw schemes |
| Import a key | Yes | No | No | AES keys |
| Encrypt data ([Data encryption](../actions/data-encryption.md)) | Yes | No | No | Yes |
| Decrypt data | Yes | RSA and EC recipients | RSA and EC recipients | Yes |
| Split a secret ([Secret sharing](../actions/secret-sharing.md)) | Yes | No | No | Yes |
| Log in ([Authentication](../actions/authentication.md)) | No | PIN | PIN and management key | User or security officer |
| End a session | No | No | No | Yes |
| Read a slot certificate | No | Yes | Yes | No |
| Attest a key | No | No | Yes | No |
| Delete a key ([Key generation](../actions/key-generation.md#delete_key)) | Yes | No | No | Yes |

`rite check` rejects a step whose provider cannot perform its operation. For example, it rejects
`split_secret` on a YubiKey, which cannot draw random bytes for the split. When `rite run` first
uses a backend, it also asks the backend what it supports. If a step needs an operation that the
backend lacks, the run stops there.

A ceremony can use several backends. For example, a YubiKey can hold and use the signing key while
OpenSSL verifies the signature or wraps a key for backup.

## PKCS#11 tokens

The `pkcs11` provider reaches a token through its vendor's PKCS#11 module, a library loaded at run
time. It needs a build with the `pkcs11` feature, which no release build includes. `authenticate`
logs in to the token as its user or its security officer, and `end_session` logs out (see
[Authentication](../actions/authentication.md)). After login, the token makes keys, signs,
wraps and unwraps keys, and decrypts data. See the
[SoftHSM root CA example](https://github.com/rite-ly/rite/blob/main/examples/pkcs11/root_ca_softhsm.rite.yaml),
and the [NetHSM example](https://github.com/rite-ly/rite/blob/main/examples/pkcs11/root_ca_nethsm.rite.yaml),
where the security officer generates the keys and the user signs.

```yaml
backends:
  hsm:
    provider: pkcs11
    module: /usr/lib/softhsm/libsofthsm2.so
    module_digest: sha256:3f2a...
    token_label: root-ca
```

- `module` is the path of the module file. The path depends on the machine, so
  `rite run --backend-module hsm=PATH` or `RITE_BACKEND_MODULE_HSM` replaces it (see
  [Environment variables](../reference/cli.md#environment-variables)). When none of the three
  gives a module, `rite run` refuses to start the first step.
- `module_digest` pins the module's SHA-256 digest. Rite hashes the file before loading it and
  refuses a file with another digest.
- `token_label` and `serial` select the token. The label is the one set when the token was
  initialized, not the backend's name. Write the serial as a quoted string. Without either, the
  module must present exactly one initialized token. `token_label` names the token; `label` names a
  key on it (see [Key generation](../actions/key-generation.md#generate_key)).

The `backend_bound` fact records the token's label, serial, and firmware, whether its slot reports
itself as hardware, and the module's digest. It does not record the module path.

When the slot does not report itself as hardware, `rite report` and `rite verify` say so. The module
makes this claim, and Rite does not check it. A software token such as SoftHSM leaves the claim
unset, and so do some network HSM clients. The module's digest identifies the library that answered.

### What a token supports

Tokens differ in the operations they offer. `rite check` does not open the token, so it cannot
check what the token supports. PKCS#11 calls each cryptographic method a mechanism. When a step needs
a mechanism the token lacks, the step fails and names the mechanism. The table shows what works on
the tokens Rite is tested on:

| Operation | SoftHSM 2.7 | BouncyHsm 2.4 | NetHSM |
|---|---|---|---|
| Generate RSA, ECDSA, and Ed25519 keys | Yes | Yes | Yes |
| Generate ML-DSA and ML-KEM keys | No | Yes | No |
| Generate AES keys | Yes | Yes | No |
| Wrap a key with `AES-256-KWP` | Yes | Yes | No |
| Unwrap a private key with `AES-256-KWP` | Yes | Yes | No |
| Unwrap an AES key with `AES-256-KWP` | No | Yes | No |
| Wrap an AES key with `AES-256-KW` | Yes | No | No |
| Wrap or unwrap with `RSA-OAEP-SHA256` or `RSA-AES-KEY-WRAP-SHA256` | No | Yes | No |
| Decrypt data sealed to an EC key | Yes | Yes | No |
| Decrypt data sealed to an RSA key | No | Yes | Yes |
| Decrypt data sealed to an ML-KEM key | No | Yes | No |
| Encrypt or decrypt data under an AES key | Yes | No | No |
| Split a secret | Yes | Yes | Yes, but not an AES key |

- SoftHSM supports RSA-OAEP only with SHA-1. Rite uses SHA-256.
- SoftHSM 2.6.1, the version Debian and Ubuntu package, pads a key before it wraps it, which RFC 5649
  does not allow. Rite refuses `AES-128-KWP` and `AES-256-KWP` on it. Use SoftHSM 2.7.
- SoftHSM does not report the length of an AES key it unwrapped, so Rite cannot tell AES-128 from
  AES-256. `unwrap_key` deletes the key and fails. An AES key backed up from SoftHSM cannot be
  restored to it.
- NetHSM keeps a key whose policy says `persistent: false`. Delete it with `delete_key`.
- NetHSM gives every RSA key both `sign` and `decrypt`. Rite refuses a key whose usages differ from
  its policy, so declare `usages: [sign, decrypt]`. The token's user can then also decrypt data with
  the key.

## Dry runs

`rite run --dry-run` replaces every backend with the `mock` provider. A definition written for a
YubiKey can then be rehearsed without one. The mock delegates key generation to an embedded
OpenSSL backend and answers PIN prompts. For a `pkcs11` backend, it accepts a PIN of any
length because it cannot know the token's limits. Its output is not evidence about a real device.

## What the transcript records

The first step that uses a backend records a restricted `backend_bound` fact. It includes the
backend's name, provider, and identity, such as `openssl-backend=openssl+openssl=3.6.0` or a
card's serial number and firmware. Each operation records a public `backend_operation` fact that
names the backend without repeating its identity. See
[Transcripts](../evidence/transcript-format.md) for the confidentiality levels.
