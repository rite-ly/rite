# Install Rite

Rite is a single command, `rite`. Each release provides it for macOS, Linux, and Windows as a
Homebrew formula, release files, a Docker image, and a crate on crates.io. The builds differ in
one respect: whether they include the PIV and YubiKey backends, which use a smart card through
PC/SC.

| Platform | PIV and YubiKey | Install with |
|---|---|---|
| macOS, Apple silicon | yes | Homebrew, release file |
| Windows | yes | release file |
| Linux, glibc 2.36 or later | yes | release file (`-glibc`), [Docker](docker.md) |
| Linux, any distribution | no | Homebrew, release file |
| Any, from source | with `--features piv,yubikey` | Cargo |

Intel macOS has no release build. Release builds include OpenSSL. Rite Live, the bootable system,
carries the same binary as the Linux glibc build.

A ceremony that uses only the OpenSSL backend runs on every build. `rite check` reports a step
whose action the build does not include.

## Homebrew

```sh
brew tap rite-ly/tap
brew install rite
```

## Release files

Download the file for the platform from the
[latest release](https://github.com/rite-ly/rite/releases/latest), extract it, and put `rite`
(`rite.exe` on Windows) on the `PATH`. `<arch>` is `amd64` or `arm64`.

| File | Platform |
|---|---|
| `rite-<version>-darwin-arm64.tar.gz` | macOS, Apple silicon |
| `rite-<version>-windows-amd64.zip` | Windows |
| `rite-<version>-linux-<arch>-glibc.tar.gz` | Linux with glibc 2.36 or later, with PIV and YubiKey |
| `rite-<version>-linux-<arch>.tar.gz` | any Linux, static, without PIV and YubiKey |

The Linux glibc build needs the PC/SC library (`libpcsclite1` on Debian and Ubuntu,
`pcsc-lite-libs` on Fedora) and the `pcscd` service running. On macOS and Windows, PC/SC is part of
the system.

### Verify a download

`SHA256SUMS` in the release lists every file's SHA-256. Each file also carries a signed build
attestation that ties it to the `rite-ly/rite` release workflow. Run both checks:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify rite-<version>-linux-amd64-glibc.tar.gz --repo rite-ly/rite
```

## Cargo

```sh
cargo install rite
```

The build needs OpenSSL 3.5 or later with its headers. The `--features openssl-vendored` option
builds a bundled OpenSSL instead. The PIV and YubiKey backends are not built by default:

```sh
cargo install rite --features piv,yubikey
```

On Linux, those backends need the PC/SC development files (`libpcsclite-dev` on Debian and
Ubuntu). Generating or wrapping to an ML-KEM key needs OpenSSL 3.6 or newer. See
[Post-quantum recipients](../actions/key-wrapping.md#post-quantum-recipients).

## Check the install

```sh
rite version
```

`rite version --verbose` shows build details, including enabled features.

## Running a ceremony from a USB drive

Rite Live is a read-only system that boots from a USB drive and runs only Rite. It is not installed
on a workstation. Each ceremony gets its own image, built from the release files with the ceremony
definition added. See [Rite Live](https://github.com/rite-ly/rite/blob/main/docs/development/img.md).
