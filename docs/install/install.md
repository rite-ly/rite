# Install Rite

Rite is one command, `rite`. Each release provides it for macOS, Linux and Windows, as a
Homebrew formula, as release files, as a Docker image and on crates.io. The builds differ in
one respect: whether they include the PIV and YubiKey backends, which use a smart card
through PC/SC.

| Install | Platforms | PIV and YubiKey |
|---|---|---|
| Homebrew | macOS (Apple silicon) | yes |
| Homebrew | Linux (amd64, arm64) | no |
| Release file `rite-<version>-darwin-arm64.tar.gz` | macOS (Apple silicon) | yes |
| Release file `rite-<version>-windows-amd64.zip` | Windows | yes |
| Release file `rite-<version>-linux-<arch>-glibc.tar.gz` | Linux with glibc 2.36 or later | yes |
| Release file `rite-<version>-linux-<arch>.tar.gz` | any Linux | no |
| [Docker](docker.md) image `ghcr.io/rite-ly/rite` | Linux amd64 and arm64 | yes |
| `cargo install rite` | anywhere Rust builds | only with `--features piv,yubikey` |

Intel macOS has no release build. The release builds include OpenSSL. Rite Live, the
bootable system, carries the same binary as the Linux glibc build.

A ceremony that uses only the OpenSSL backend runs on every build. `rite check` reports a
step whose action the build does not include.

## Homebrew

```sh
brew tap rite-ly/tap
brew install rite
```

## Release files

Download the file for the platform from the
[latest release](https://github.com/rite-ly/rite/releases/latest), extract it, and put
`rite` (`rite.exe` on Windows) on the `PATH`.

The Linux glibc build needs the PC/SC library (`libpcsclite1` on Debian and Ubuntu,
`pcsc-lite-libs` on Fedora) and the `pcscd` service running. On macOS and Windows, PC/SC is
part of the system.

### Verify a download

`SHA256SUMS` in the release lists every file's SHA-256, and every file carries a signed
build attestation that ties it to the release workflow of `rite-ly/rite`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify rite-<version>-linux-amd64-glibc.tar.gz --repo rite-ly/rite
```

## Cargo

```sh
cargo install rite
```

The build needs OpenSSL 3.5 or later with its headers; `--features openssl-vendored` builds
a bundled OpenSSL instead. The PIV and YubiKey backends are not built by default:

```sh
cargo install rite --features piv,yubikey
```

On Linux they need the PC/SC development files (`libpcsclite-dev` on Debian and Ubuntu).
Wrapping to an ML-KEM key needs OpenSSL 3.6.

## Check the install

```sh
rite version
```

`rite version --verbose` adds the build details, among them the features the build includes.

## Running a ceremony from a USB drive

Rite Live is a read-only system that boots from a USB drive and runs only Rite. It is not
installed on a workstation: each ceremony gets its own image, built from the release files
with the ceremony definition added. See
[Rite Live](https://github.com/rite-ly/rite/blob/main/docs/development/img.md).
