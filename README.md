# TrueSync

TrueSync is a lightweight, high-performance, container-first **Zero-Knowledge Encryption Vault** written in Go. Every file, directory name, and folder structure is encrypted client-side using the versioned **ZKV1** format before it ever touches cloud or local object storage.

The **CLI** is the primary advanced interface, with a continuous bidirectional sync daemon (`watch`), an RFC 4918 WebDAV drive, and an embedded browser directory manager (`serve`) built directly on top of the exact same Go engine.

---

## Quickstart

Configure `.env` for your storage backend (for the bundled local RustFS container, set `STORAGE_PROVIDER=s3`, `S3_ENDPOINT=s3:9000`, `S3_BUCKET=truesync`, `S3_USE_SSL=false`, `S3_ACCESS_KEY`, and `S3_SECRET_KEY`), then run:

```bash
