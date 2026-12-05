# Docker

The `ghcr.io/rite-ly/rite` image runs `rite` with the current directory mounted at `/workspace`:

```sh
docker run --rm -it --init -v "$PWD:/workspace" ghcr.io/rite-ly/rite check ceremony.rite.yaml
```

Each release publishes the image for `linux/amd64` and `linux/arm64`. Release tags include the
version (`0.10.0`, `0.10`) and `latest`. Each image has a signed build attestation:

```sh
gh attestation verify oci://ghcr.io/rite-ly/rite:<version> --repo rite-ly/rite
```

The image holds the same glibc binary as the `-glibc` release files. It includes the PIV and YubiKey
backends. To drive a card from the container, pass the reader through with `--device` or mount the
host's `pcscd` socket. `rite check`, `rite script`, `rite run --dry-run`, and `rite verify` do not
need either.

## Hardened runtime flags

```sh
docker run --rm -it --init \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=256 \
  --tmpfs /tmp:noexec,nosuid,size=64m \
  -v "$PWD:/workspace" \
  ghcr.io/rite-ly/rite check ceremony.rite.yaml
```

To build the image or binaries from source, see
[Building with Docker](https://github.com/rite-ly/rite/blob/main/docs/development/docker.md).
