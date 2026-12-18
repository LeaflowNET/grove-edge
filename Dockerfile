# syntax=docker/dockerfile:1
ARG GO_IMAGE=golang:1.27.4-alpine
ARG RUNTIME_IMAGE=alpine:3.24
ARG CSI_RUNTIME_IMAGE=debian:trixie-slim

FROM ${GO_IMAGE} AS deps
ARG GOWORK=off
ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOTOOLCHAIN=local \
    GOWORK=${GOWORK} \
    GOPRIVATE=leafdev.top \
    GOPROXY=https://goproxy.cn,direct
RUN apk add --no-cache git openssh-client \
    && git config --global url."ssh://git@leafdev.top/".insteadOf "https://leafdev.top/"
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=gitconfig,target=/root/.gitconfig,mode=0400 \
    --mount=type=ssh,required=false \
    --mount=type=cache,target=/go/pkg/mod \
    sh -c 'if [ -S "${SSH_AUTH_SOCK:-}" ]; then mkdir -p /root/.ssh && ssh-keyscan -t rsa,ecdsa,ed25519 leafdev.top >> /root/.ssh/known_hosts 2>/dev/null; fi; if [ "${GOWORK}" = "off" ]; then go mod download; fi'

FROM deps AS build
COPY . .
RUN --mount=type=secret,id=gitconfig,target=/root/.gitconfig,mode=0400 \
    --mount=type=ssh,required=false \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    sh -c 'if [ -S "${SSH_AUTH_SOCK:-}" ]; then mkdir -p /root/.ssh && ssh-keyscan -t rsa,ecdsa,ed25519 leafdev.top >> /root/.ssh/known_hosts 2>/dev/null; fi; go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...'

# CSI node/controller runtime requires mkfs.ext4, mkfs.xfs, mount, and blkid on Debian 13 slim.
FROM ${CSI_RUNTIME_IMAGE} AS runtime-csi
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    tzdata \
    e2fsprogs \
    xfsprogs \
    util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build --chmod=755 /out/csi /app
ENTRYPOINT ["/app"]

# Minimal nonroot Alpine runtime for edgeagent, ccm, and endpointproxy.
FROM ${RUNTIME_IMAGE} AS runtime
RUN apk add --no-cache ca-certificates tzdata && rm -rf /var/cache/apk/*
RUN adduser -D -u 65532 nonroot
ARG CMD
RUN test -n "${CMD}"
COPY --from=build --chmod=755 /out/${CMD} /app
USER nonroot
ENTRYPOINT ["/app"]
