# OpenSSL

The `openssl` provider keeps keys in the memory of the `rite` process. It supports every key
algorithm and every key, signing, wrapping, encryption, and sharing action in Rite. Use it for
software keys and operations that hardware backends do not perform, such as verifying signatures,
wrapping keys, and encrypting data.

```yaml
backends:
  openssl:
    provider: openssl
```

The OpenSSL backend has no other configuration fields.

## Key lifetime

OpenSSL keys exist in memory only for the duration of a run. When `rite` exits, it discards every
key the backend holds. To preserve a private or symmetric key across runs, export it in protected
form before the run ends:

- `wrap_key` encrypts the key under another key or to a recipient (see
  [Key wrapping](../actions/key-wrapping.md)).
- `split_secret` divides the key into shares for custodians (see
  [Secret sharing](../actions/secret-sharing.md)).

A later run can restore the key with `unwrap_key`, or reconstruct it with `combine_shares` and
install it with `import_key`. For a key file, use `import_key`. A public key can be exported as a
standalone artifact with `export_public` (see
[Key generation](../actions/key-generation.md#export_public)).

## Key policy

The OpenSSL backend enforces `extractable` and `usages`. For other policy fields and backend
enforcement, see [Key policy](../actions/key-generation.md#key-policy).

## OpenSSL version

The release binaries and container image include OpenSSL 3.6. A build from source needs OpenSSL
3.5 or later; ML-KEM keys need OpenSSL 3.6 or later (see
[Install Rite](../install/install.md)). The transcript records the version in the backend's
identity, such as `openssl-backend=openssl+openssl=3.6.0`.

## Security

Every OpenSSL key passes through the memory of the machine running `rite`. Rite wipes buffers
containing a private key in plaintext, but it cannot protect keys on a compromised machine. Run a
ceremony with software keys on a machine kept offline for the ceremony, such as one booted from
Rite Live.
