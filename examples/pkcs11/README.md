# PKCS#11 Ceremonies

Examples that run on a token reached through its vendor's PKCS#11 module. They
need a `rite` built with the `pkcs11` feature, which no release build includes.
`rite run --dry-run` rehearses them through the mock without a token.

## Ceremonies

### `root_ca_softhsm.rite.yaml`: Root CA on SoftHSM

The crypto officer logs in to the token with its user PIN. The token generates
a P-384 root CA key and a P-256 subordinate CA key, each under its own label.
It signs the root's self-signed certificate and the subordinate CA's
certificate. The subordinate CA key signs a manifest. The signature is checked
in software against the subordinate certificate. A witness attests at the end.

Initialize the token before the ceremony:

```sh
softhsm2-util --init-token --free --label rite-root-ca --so-pin 1234 --pin 1234
```

On macOS, the example uses the Homebrew module path. Elsewhere, set the module
with `--backend-module hsm=<path>`, such as `/usr/lib/softhsm/libsofthsm2.so`
on Debian.

The token keeps the keys under `root-ca-2026` and `sub-ca-2026`. The ceremony
stops at the `generate_key` step whose label is already on the token. Delete the
existing keys or initialize a new token before running the ceremony again.

SoftHSM stores its keys in files on the host. Anyone who can read those files
and knows the PIN can copy the keys. `CKA_NEVER_EXTRACTABLE` on SoftHSM does not
provide the same protection as the attribute on a hardware token.
