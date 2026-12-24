# Zero-Knowledge Vault (zkvault)

A lightweight, ultra-fast, zero-knowledge client-side encryption, sync, and virtual storage platform written in Go.

## Quickstart (Docker)

1. Clone the repository.
2. Copy `.env.example` to `.env`.
3. Run with Docker Compose:
   ```bash
   docker-compose up -d
   ```

## CLI Usage (Native)

1. Build the binary:
   ```bash
   go build -o vault ./cmd/vault
   ```
2. Initialize a new vault:
   ```bash
   ./vault init
   ```
3. Encrypt a file:
   ```bash
   ./vault lock my-sensitive-file.txt
   ```
4. Decrypt a file:
   ```bash
   ./vault unlock my-sensitive-file.txt.zkv
   ```

## Development

- **Language:** Go 1.23+
- **Architecture:** Modular, Container-First, Versioned Cryptography.
- **Security:** Standard primitives (AES-GCM, XChaCha20-Poly1305, Argon2id).
