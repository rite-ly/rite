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

### `root_ca_nethsm.rite.yaml`: Root CA on a NetHSM

The same keys and certificates on a Nitrokey NetHSM, where two people hold
the token's credentials. The Administrator logs in as the PKCS#11 security
officer and generates both keys. An `end_session` step logs the Administrator
out, because a PKCS#11 token holds one login at a time. The Operator then logs
in as the PKCS#11 user and signs.

The module is Nitrokey's `nethsm-pkcs11`. Name it with
`--backend-module hsm=<path>`. Its configuration file, named by
`P11NETHSM_CONFIG_FILE`, gives the slot label `rite-root-ca`, the NetHSM's URL,
and the user names `admin` and `operator`. Leave the passphrases out of the
file: each person types theirs at their `authenticate` step.

```yaml
slots:
  - label: rite-root-ca
    operator:
      username: operator
    administrator:
      username: admin
    instances:
      - url: https://nethsm.example:8443/api/v1
```

A NetHSM reports every key as not generated on the token (`CKA_LOCAL` false),
whether it was or not. The transcript records the claim as the token made it.
