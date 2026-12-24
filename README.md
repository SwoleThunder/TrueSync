# TrueSync

TrueSync is a lightweight, high-performance, container-first **Zero-Knowledge Encryption Vault** written in Go. Every file, directory name, and folder structure is encrypted client-side using the versioned **ZKV1** format before it ever touches cloud or local object storage.

The **CLI** is the primary advanced interface, with a continuous bidirectional sync daemon (`watch`), an RFC 4918 WebDAV drive, and an embedded browser directory manager (`serve`) built directly on top of the exact same Go engine.

---

## Key Features

* **Client-Side ZKV1 Format:** Authenticated chunked streaming encryption with per-file random 256-bit keys and salts.
  * `0x01` **AES-256-GCM** (hardware AES-NI accelerated)
  * `0x02` **Dual-Cipher Cascade** (AES-256-GCM + XChaCha20-Poly1305)
* **Zero-Knowledge Metadata:** Files are stored in S3 under random opaque keys (`obj-<32-hex>.zkv`). Real paths, folders, and favorites live exclusively inside an encrypted `manifest.zkv` container.
* **Bidirectional Multi-Device Sync (`sync` & `watch`):** 3-way merge across local state, local directory, and remote `manifest.zkv` with automatic delete propagation and zero-data-loss `.conflict-<timestamp>` preservation.
* **In-Place File Locking:** Lock or unlock standalone files with `lock` / `unlock` and optional `--remove` cleanup.
* **WebDAV & Embedded Browser UI (`serve`):** Stream large media uploads/downloads (with HTTP `206 Partial Content` video seeking), browse directories, manage favorites/copies/renames, mount `/dav/` in your OS file manager, and inspect raw S3 `ZKV1` ciphertext headers live.
* **S3-Compatible & Plug-and-Play:** Works with AWS S3, Cloudflare R2, Backblaze B2, or the bundled local **RustFS** container via `.env`.

---

## Multi-Core Benchmark

Measured on a 20-thread workstation (`vault benchmark`):

| Cipher Suite | Encrypt | Decrypt | 64 MiB Round-Trip |
| :--- | :---: | :---: | :---: |
| `0x01` AES-256-GCM | 4,128 MB/s | 5,602 MB/s | 27 ms |
| `0x02` Dual-Cipher | 2,936 MB/s | 3,468 MB/s | 40 ms |

---
