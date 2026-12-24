# Build Stage
FROM golang:1.23-alpine AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git

# Copy dependency files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build static binary with brand injection via ldflags
ARG APP_NAME=vault
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-X 'github.com/zkvault/vault/internal/config.Version=0.1.0-alpha' -s -w" \
    -o /app/vault ./cmd/vault

# Final Stage
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/vault /app/vault

# Use non-root user
USER 65532:65532

# Volume for persistent storage
VOLUME ["/app/storage"]

ENTRYPOINT ["/app/vault"]
