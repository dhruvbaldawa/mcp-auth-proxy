# Container image

The image is a static Go binary on `gcr.io/distroless/static-debian13:nonroot`.
It has no shell and no package manager. The builder and runtime base images
are pinned by digest in the `Dockerfile`, and Dependabot proposes digest bumps.

| What | Value |
|---|---|
| Binary | `/mcp-auth-proxy` (the entrypoint; not on `PATH`) |
| Default command | `serve --config /etc/mcp-auth-proxy/config.yaml` |
| User | `65532:65532` (nonroot) |
| State directory | `/var/lib/mcp-auth-proxy`, owned by 65532, mode 0700; mount a volume there (the image declares no `VOLUME`) |
| Port | `8080` (the default `listen`) |

## Running it

The proxy needs no writable root filesystem and no capabilities. It writes
only to `state_dir`.

```sh
docker run -d --name mcp-auth-proxy \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v /etc/mcp-auth-proxy/config.yaml:/etc/mcp-auth-proxy/config.yaml:ro \
  -v /run/mcp-auth-proxy:/run/secrets:ro \
  -v mcp-auth-proxy-state:/var/lib/mcp-auth-proxy \
  ghcr.io/dhruvbaldawa/mcp-auth-proxy:<tag>
```

- Secret files (the age identity, inbound tokens, client secrets) must be
  readable by UID 65532.
- A new named volume inherits the image's ownership of
  `/var/lib/mcp-auth-proxy`. A bind mount must be owned by 65532 on the host.
- The image declares no `VOLUME`, so a forgotten state mount is not replaced
  by an anonymous volume that would lose rotated tokens. With `--read-only`,
  the first state write then fails instead.
- `scripts/smoke-image.sh <image>` checks a local build: the hardened run,
  UID 65532, `/healthz`, `set-key` into the volume and the missing-mount
  failure. CI runs it on every push.
- Run other subcommands through the same binary, such as
  `docker exec -i mcp-auth-proxy /mcp-auth-proxy set-key ...`.
- Distroless has no `curl`, so the image has no `HEALTHCHECK`. Probe
  `/healthz` (liveness) and `/readyz` (readiness) from outside the container.

## Building locally

```sh
docker build --build-arg VERSION=v0.0.0-local -t mcp-auth-proxy:local .
```

`VERSION` sets the version shown in the usage banner. The build cross-compiles
on the build host's platform, so a multi-arch build needs no emulation.

## Releases

`.github/workflows/release.yml` runs only when a `v*` tag is pushed. It:

- builds `linux/amd64` and `linux/arm64` from scratch, without a build cache;
- pushes `ghcr.io/<owner>/mcp-auth-proxy:<tag>` with BuildKit provenance and
  an SBOM;
- signs a SLSA build provenance attestation for the pushed digest, and stores
  it with GitHub and in the registry.

The workflow starts with no token permissions and grants only what the job
needs. Checkout does not persist credentials, and refs reach shell steps only
through environment variables.
