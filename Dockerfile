# syntax=docker/dockerfile:1

# Builder and runtime images are pinned by multi-arch index digest; Dependabot
# (docker ecosystem) proposes digest bumps. The tags are informational.

# The builder runs on the build host's platform and cross-compiles, so a
# multi-arch build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev

ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal

RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
      -trimpath \
      -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
      -o /out/mcp-auth-proxy \
      ./cmd/mcp-auth-proxy

# The state directory must exist and belong to nonroot (65532) so a fresh
# named volume mounted there inherits that ownership. There is deliberately no
# VOLUME: without a state mount, a read-only container fails on its first
# write instead of keeping rotated tokens in an anonymous volume that is lost
# when the container is recreated.
RUN mkdir -p /out/var/lib/mcp-auth-proxy

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=build /out/mcp-auth-proxy /mcp-auth-proxy
COPY --from=build --chown=65532:65532 --chmod=0700 /out/var/lib/mcp-auth-proxy /var/lib/mcp-auth-proxy

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/mcp-auth-proxy"]
CMD ["serve", "--config", "/etc/mcp-auth-proxy/config.yaml"]
