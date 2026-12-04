# Building with Docker

How the release binaries and the `ghcr.io/rite-ly/rite` image are built. Running the
published image is in the user documentation, [Docker](../install/docker.md); which build
includes which backends is in [Install Rite](../install/install.md).

Build the runtime image from the checkout and run it:

```sh
docker buildx build --load -t rite .
docker run --rm -it --init -v "$PWD:/workspace" rite check ceremony.rite.yaml
```

## Build orchestration: `docker-bake.hcl`

All multi-target builds are declared in [`docker-bake.hcl`](../../docker-bake.hcl).
Run all three targets at once:

```sh
docker buildx bake
# produces dist/amd64/{rite,rite-ls}, dist/arm64/{rite,rite-ls}, and a
# multi-arch image in the local buildx cache (push requires `--push`).
```

Run a single target:

```sh
docker buildx bake binaries-amd64    # x86_64 musl binaries → dist/amd64/
docker buildx bake binaries-arm64    # aarch64 musl binaries → dist/arm64/
docker buildx bake image             # multi-arch runtime image (cache only locally)
docker buildx bake binary-glibc-arm64  # the image's aarch64 binary → dist/glibc-arm64/
```

## Build targets

| Bake target          | Dockerfile stage | Output                                                                                                               |
|----------------------|------------------|----------------------------------------------------------------------------------------------------------------------|
| `binaries-amd64`     | `binaries-amd64` | `dist/amd64/{rite, rite-ls}` (musl static)                                                                           |
| `binaries-arm64`     | `binaries-arm64` | `dist/arm64/{rite, rite-ls}` (musl static)                                                                           |
| `image`              | `release`        | multi-arch runtime image (`linux/amd64,linux/arm64`), glibc + hardware backends, with SBOM + provenance attestations |
| `binary-glibc-amd64` | `binary-glibc`   | `dist/glibc-amd64/rite`, the glibc binary, for Live systems and the `-glibc` tarballs                                |
| `binary-glibc-arm64` | `binary-glibc`   | `dist/glibc-arm64/rite`, the glibc binary, for Live systems and the `-glibc` tarballs                                |

## Build stages and toolchains

The single `Dockerfile` carries two independent builder chains; a bake target
only triggers the stages it needs:

- **musl chain** (`builder-amd64` / `builder-arm64`) feeds the `binaries-*`
  targets. It uses [`ghcr.io/rust-cross/rust-musl-cross`](https://github.com/rust-cross/rust-musl-cross)
  base images (one per target triple) with a pre-built musl cross toolchain and
  `CARGO_BUILD_TARGET` pre-set, so a single amd64 host cross-compiles both
  arches with no QEMU for the Rust step. Output is fully static (vendored
  OpenSSL, no libc runtime dependency).
- **glibc chain** (`builder-glibc`) feeds the `image` and `binary-glibc-*` targets. It
  sets no `--platform`, so buildx builds for each target platform, natively on matching
  hosts and under QEMU otherwise. It builds on Debian bookworm, vendors OpenSSL and
  dynamically links `libpcsclite` for the `piv`/`yubikey` backends.

## Custom Cargo features

The `CARGO_BUILD_ARGS` build arg overrides the feature set per target. The
`binaries-*` targets default to `--features openssl-vendored`. The glibc targets always
enable `openssl-vendored`; the arg defaults to `--features piv,yubikey`. To build the
image without the hardware backends:

```sh
docker buildx bake image --set "image.args.CARGO_BUILD_ARGS="
```
