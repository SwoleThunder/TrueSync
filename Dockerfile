# Multi-stage non-root production image for TrueSync
FROM golang:1.23-alpine AS builder

WORKDIR /app
RUN apk add --no-cache git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG APP_NAME=vault
ARG VERSION=dev

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-X 'github.com/zkvault/vault/internal/config.Version=${VERSION}' -s -w" \
    -o /app/vault ./cmd/vault

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /app/vault /app/vault

ENTRYPOINT ["/app/vault"]
