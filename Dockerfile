# syntax=docker/dockerfile:1
ARG GO_IMAGE=golang:1.27.4-alpine
ARG RUNTIME_IMAGE=alpine:3.24
ARG CSI_RUNTIME_IMAGE=debian:trixie-slim

FROM ${GO_IMAGE} AS deps
ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

FROM deps AS build
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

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

# Minimal nonroot Alpine runtime for edgeagent, ccm, endpointproxy, and podidentity.
FROM ${RUNTIME_IMAGE} AS runtime
RUN apk add --no-cache ca-certificates tzdata && rm -rf /var/cache/apk/*
RUN adduser -D -u 65532 nonroot
ARG CMD
RUN test -n "${CMD}"
COPY --from=build --chmod=755 /out/${CMD} /app
USER nonroot
ENTRYPOINT ["/app"]
