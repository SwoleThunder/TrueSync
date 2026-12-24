# Configurable Go toolchain version matching go.mod
ARG GO_VERSION=1.26

# Multi-stage builder compiling a static, zero-CGO Linux binary
FROM golang:${GO_VERSION}-alpine AS builder

WORKDIR /app
RUN apk add --no-cache git

# Cache Go module dependencies separately from source code
COPY go.mod go.sum ./
RUN go mod download

# Copy application source and compile with injected release version
COPY . .

ARG APP_NAME=vault
ARG VERSION=dev

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-X 'github.com/zkvault/vault/internal/config.Version=${VERSION}' -s -w" \
    -o /app/vault ./cmd/vault

# Minimal non-root distroless runtime image
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /app/vault /app/vault

ENTRYPOINT ["/app/vault"]
