# TrueSync

TrueSync is a lightweight, high-performance, container-first **Zero-Knowledge Encryption Vault** written in Go. Every file, directory name, and folder structure is encrypted client-side using the versioned **ZKV1** format before it ever touches cloud or local object storage.

The **CLI** is the primary advanced interface, with a continuous bidirectional sync daemon (`watch`), an RFC 4918 WebDAV drive, an embedded browser directory manager (`serve`), and a standalone native Linux desktop app (`truesync-desktop`) built directly on top of the exact same Go engine.

---

## Quickstart

Configure `.env` for your storage backend (for the bundled local RustFS container, set `STORAGE_PROVIDER=s3`, `S3_ENDPOINT=s3:9000`, `S3_BUCKET=truesync`, `S3_USE_SSL=false`, `S3_ACCESS_KEY`, and `S3_SECRET_KEY`), then run:

```bash
# 1. Start bundled RustFS (S3) + Web UI & WebDAV server on [http://127.0.0.1:8080](http://127.0.0.1:8080)
docker compose --profile serve up -d --build

# 2. Generate a master key (save the Recovery Code offline and set VAULT_RECOVERY_CODE in .env)
docker compose run --rm vault init

# 3. Encrypt a standalone file in ./sync
docker compose run --rm vault lock /app/sync/tax-return-2026.pdf
```

Open `http://127.0.0.1:8080` to complete setup or unlock your vault in the browser, launch `truesync-desktop` natively on Linux, or mount `http://127.0.0.1:8080/dav/` as a WebDAV drive.

---

## Screenshots

<img width="1475" height="976" alt="Screenshot_20261224_232208" src="https://github.com/user-attachments/assets/e63b1daa-a180-459e-b653-c5ee58999331" />
<img width="1473" height="979" alt="Screenshot_20261224_232341" src="https://github.com/user-attachments/assets/ef1ac0a9-fcdd-44b0-b22f-aac082d1879e" />
<img width="1477" height="980" alt="Screenshot_20261224_232716" src="https://github.com/user-attachments/assets/2809a071-783f-48c7-ba65-d288453f6b10" />

<!-- TODO: add GIF of browser UI (`serve`) browsing directories and streaming an encrypted video -->
<!-- TODO: add screenshot of the Live Analytics and benchmark panel in Settings -->
<!-- TODO: add screenshot of the `/dav/` WebDAV mount opened in an OS file manager -->

---

## Key Features

- **Client-Side ZKV1 Format:** Authenticated, pooled, in-place chunked streaming encryption with per-file random 256-bit keys and salts.
  - `0x01` **AES-256-GCM** (hardware AES-NI accelerated)
  - `0x02` **Dual-Cipher Cascade** (AES-256-GCM + XChaCha20-Poly1305)
- **Zero-Knowledge Metadata:** Files are stored in S3 under random opaque keys (`obj-<32-hex>.zkv`). Real paths, folders, and favorites live exclusively inside an encrypted `manifest.zkv` container.
- **Bidirectional Multi-Device Sync (`sync` & `watch`):** 3-way merge across local state, local directory, and remote `manifest.zkv` with automatic delete propagation and zero-data-loss `.conflict-<timestamp>` preservation.
- **In-Place File Locking:** Lock or unlock standalone files with `lock` / `unlock` and optional `--remove` cleanup.
- **WebDAV & Embedded Browser UI (`serve`):** Stream large media uploads/downloads (with HTTP `206 Partial Content` video seeking and bounded LRU `ChunkCache`), browse directories, manage favorites/copies/renames, mount `/dav/` in your OS file manager, and inspect raw S3 `ZKV1` ciphertext headers live.
- **Native Linux Desktop App (`truesync-desktop`):** Standalone Wails + WebKitGTK wrapper with native OS file/folder drag-and-drop streaming directly from disk, live transfer progress bar, and optional `TRUESYNC_REMOTE_URL` attachment to an existing Docker or `systemd` engine.
- **S3-Compatible & Plug-and-Play:** Works with AWS S3, Cloudflare R2, Backblaze B2, or the bundled local **RustFS** container via `.env`.

---

## CLI Reference

The compiled CLI binary defaults to `vault` (controlled by `APP_NAME` in `.env`; invoke via `docker compose run --rm vault <command>` when using Docker). Cobra's built-in help covers every flag via `vault --help` or `vault <command> --help`. Storage settings (`STORAGE_PROVIDER`, `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_USE_SSL`) are loaded automatically from `.env`.

### Commands

**`vault setup`** — Interactive first-run wizard to initialize or import a vault, confirm your Recovery Code, and seal a passphrase-protected `vault.key` against the backend in `.env`.
- Connects to `STORAGE_PROVIDER` (`s3` or `local`) from `.env` and verifies key parity if `manifest.zkv` already exists.
- Example: `vault setup`

**`vault init`** — Generate a new 256-bit Master Key and print its offline Base32 Recovery Code.
- No flags; save the printed Recovery Code offline and set `VAULT_RECOVERY_CODE` for headless or standalone `lock`/`unlock` usage.
- Example: `vault init`

**`vault sync [dir]`** — Bidirectionally sync a local directory with remote `manifest.zkv` using 3-way merge and `.conflict-<timestamp>` preservation.
- `[dir]` is optional (defaults to `VAULT_SYNC_PATH`).
- Example: `vault sync ~/Photos/2026-Family`

**`vault push [dir]`** / **`vault pull [dir]`** — One-way upload (local changes and deletions to remote) or download (decrypt remote vault to local).
- `[dir]` is optional (defaults to `VAULT_SYNC_PATH`).
- Example: `vault push ~/Documents/Taxes`

**`vault watch [dir]`** — Run the continuous bidirectional sync daemon, watching local changes and polling remote `manifest.zkv` revisions.
- `[dir]` is optional (defaults to `VAULT_SYNC_PATH`); intervals are configured via `SYNC_POLL_INTERVAL_SEC`, `SYNC_DEBOUNCE_SEC`, and `SYNC_REMOTE_POLL_SEC` in `.env`.
- Example: `vault watch ~/VaultSync` (or `docker compose --profile watch up -d`)

**`vault serve`** — Start the embedded Browser Vault UI (`/`) and RFC 4918 WebDAV server (`/dav/`).
- `--addr`: Bind address (defaults to `SERVE_ADDR`, `:8080`).
- Example: `vault serve --addr 127.0.0.1:8080` — then mount `http://127.0.0.1:8080/dav/` in GNOME Files, Dolphin (`webdav://127.0.0.1:8080/dav/`), macOS Finder (`Cmd+K`), or Windows Explorer.

**`vault lock [file]`** — Encrypt a standalone file into `<file>.zkv` using `VAULT_RECOVERY_CODE` from the environment.
- `--remove`: Remove the original plaintext file after encryption succeeds.
- Example: `vault lock --remove ~/Documents/passport-scan.pdf`

**`vault unlock [file]`** — Decrypt a standalone `.zkv` file back to plaintext (strips `.zkv` or appends `.dec`).
- `--remove`: Remove the encrypted `.zkv` file after decryption succeeds.
- Example: `vault unlock --remove ~/Documents/passport-scan.pdf.zkv`

**`vault verify [original] [decrypted]`** — Verify byte-for-byte SHA-256 integrity between two files.
- Example: `vault verify ~/Backups/archive.tar ~/Backups/archive.tar.dec`

**`vault ls`** — List files stored in the remote vault.
- `--raw`: List raw opaque remote object keys without decrypting `manifest.zkv`.
- Example: `vault ls` or `vault ls --raw`

**`vault cat [vault-path]`** — Stream a decrypted remote file (or byte range) directly to stdout without writing plaintext to disk.
- `--offset`: Plaintext byte offset to start random-access decryption from (default `0`).
- `--length`: Number of decrypted bytes to stream (`-1` streams until EOF).
- Example: `vault cat --offset 0 --length 4096 notes/server-inventory.md`

**`vault status`** — Display the encrypted manifest revision, last writer ID, and vault inventory summary.
- Example: `vault status`

**`vault benchmark`** — Run multi-core encryption and decryption throughput benchmarks for `0x01` AES-256-GCM and `0x02` Dual-Cipher.
- `--size-mb`: Payload size in MiB (defaults to `BENCHMARK_SIZE_MB`, `64`).
- Example: `vault benchmark --size-mb 128`

**`vault key <create|verify>`** & **`vault rekey`** — Create, verify, or change the Argon2id passphrase protecting `vault.key` without re-encrypting remote objects.
- `key create`: `--out` (output path), `--from-recovery` (wrap existing `VAULT_RECOVERY_CODE`), `--force` (overwrite existing file).
- `key verify` / `rekey`: `--file` (keyfile path, defaults to `VAULT_KEYFILE_PATH`).
- Example: `vault key create --from-recovery --out ~/.config/truesync/vault.key`

**`vault rotate-key`** — Crash-safely generate a new Master Key / Recovery Code and re-encrypt all remote objects and `manifest.zkv`.
- `--file`: Keyfile path to update alongside rotation; `--yes`: Skip interactive confirmation.
- Example: `vault rotate-key --file ~/.config/truesync/vault.key`

**`vault link <create|join>`** & **`vault devices <register|remove>`** — Pair another machine offline via a PIN-encrypted `truesync://link/v1/...` URI/QR code and manage the encrypted device registry.
- `link create`: `--endpoint` (LAN/Tailscale/public override), `--use-ssl` (`true|false`), `--pin` (custom 6+ char PIN), `--ttl` (minutes, default `15`), `--no-qr`.
- `link join [pairing-uri]`: `--write-env`, `--env-file` (default `.env`), `--name`, `--mode` (`cli|desktop|server|mobile`), `--keyfile` (see `--help` for `--force`).
- `devices`: Run `vault devices` to list paired nodes, `vault devices register --name "ThinkPad" --mode desktop`, or `vault devices remove <device-id>`.
- Example: `vault link create --endpoint 192.168.1.50:9000 --ttl 10`

**`vault trash`**, **`vault history`**, **`vault restore`**, **`vault doctor`**, **`vault gc`** — Vault maintenance, soft-delete recovery, version rollback, and integrity auditing.
- `trash`: List Trash, `trash restore [id-or-path]`, `trash purge [id]`, or `trash empty`.
- `history [vault-path]` & `restore [vault-path] [object-key-prefix]`: Inspect and roll back archived file versions.
- `doctor`: Audit manifest integrity, verify remote ZKV1 headers, and detect orphaned objects.
- `gc`: Dry-run orphan scan by default; pass `--apply` to permanently delete unreferenced remote objects.
- Example: `vault doctor && vault gc --apply`

---

## Security & Key Management

### Key Hierarchy & Derivation

- **Master Key (256-bit):** Generated from `crypto/rand` and encoded in Base32 as your offline Recovery Code.
- **Optional Personal Pepper (`APP_PERSONAL_PEPPER`):** When set, the pepper is stretched with **Argon2id** (`time=1`, `memory=64 MiB`, `threads=4`, `keyLen=32`) and mixed with the Master Key via **HKDF-SHA256** (`info="zkvault-master-derivation"`) to produce the 32-byte Vault Key (`pepperHash` is zeroed via `clear()` immediately after derivation). `MasterKey` and `Keyfile` support an optional random 32-byte per-vault `pepper_salt` with automatic fallback to `"zkvault-pepper-salt"` for legacy vaults. When unset, an independent copy of the Master Key is used as the Vault Key.
- **Local Keyfile (`vault.key`):** Protects the 32-byte Master Key at rest using a user passphrase (minimum 8 characters) stretched with **Argon2id** (`time=3`, `memory=64 MiB`, `threads=4`, 32-byte random salt) to derive a 256-bit KEK, then sealed with **AES-256-GCM** (12-byte random nonce, AAD `"truesync-keyfile-v1"`). Keyfiles are written atomically with `0600` permissions.
- **Offline Pairing Bundles (`truesync://link/v1/...`):** Encrypt the Master Key and storage settings under a 6+-character PIN using **Argon2id** (`time=3`, `memory=64 MiB`, `threads=4`, 16-byte random salt) and **AES-256-GCM** (12-byte random nonce, AAD `"truesync-pairing-v1"`), with optional expiration timestamps.

### Per-File ZKV1 Encryption

Every encrypted blob gets a unique random 256-bit **File Key** and 256-bit **Salt** (`crypto/rand`). The File Key is wrapped with **AES-256-GCM** (12-byte random nonce) under the Vault Key and stored inside the fixed 112-byte `ZKV1` header alongside the format version, cipher suite ID, chunk size, and plaintext length.

For each chunk (`chunkIndex`, `isFinal`), a unique 32-byte subkey and 12-byte nonce are derived via **HKDF-SHA256**. Every chunk authenticates the 112-byte header plus its chunk subkey as AEAD **AAD**, preventing silent header modification, chunk reordering, or truncation. Streaming encryption and decryption run in-place over size-bucketed pooled buffers and explicitly `clear()` per-file keys, chunk subkeys, Dual-Cipher split keys, and pooled plaintext buffers after each chunk completes:
- `0x01` **AES-256-GCM:** 16-byte authentication tag per chunk.
- `0x02` **Dual-Cipher Cascade:** HKDF-SHA256 splits the chunk subkey into two 32-byte keys (`"dual-cipher-split"`) and derives a 24-byte nonce (`"xchacha-nonce"`), encrypting with **AES-256-GCM** first and **XChaCha20-Poly1305** second (32-byte total tag overhead per chunk).

### Locking, Unlocking & `--remove`

- **Server & Desktop Sessions (`serve`):** Sessions start locked unless headless credentials (`VAULT_RECOVERY_CODE` or `VAULT_PASSPHRASE_FILE`) are supplied, and support idle auto-locking (`SERVE_IDLE_LOCK_MINUTES`, default `30`). Calling `Lock()` zeroes the in-memory `vaultKey` slice, clears the manifest cache, cancels in-flight prefetches, and calls `Purge()` on `ChunkCache` to zeroize all cached plaintext chunks and unwrapped file keys.
- **Standalone `lock` / `unlock` & `--remove`:** `vault lock` and `vault unlock` read `VAULT_RECOVERY_CODE` from the environment, stream-encrypt/decrypt to disk, and delete the source file only after the operation succeeds. `--remove` performs a standard `os.Remove()` on the input file (plaintext after `lock`, `.zkv` after `unlock`)—it does **not** perform multi-pass disk shredding, and it does **not** touch `vault.key` or your Recovery Code.

### Encrypted Manifest (`manifest.zkv`) & Storage Exposure

`manifest.zkv` serializes all file paths, directory entries, SHA-256 hashes, timestamps, favorites, archived versions, Trash items, and paired devices as JSON and encrypts the result as a standard ZKV1 object under the Vault Key.

- **Not exposed to S3/object storage:** Plaintext file contents, filenames, folder hierarchy, favorites, Trash contents, and version history relationships (all file blobs use opaque `obj-<32-hex>.zkv` keys).
- **Exposed to S3/object storage:** Total object count, ciphertext byte sizes (which closely track plaintext lengths plus the 112-byte header and 16–32 bytes per chunk; no size padding is applied), object timestamps, request/access patterns, and the manifest object key name (`manifest.zkv` by default).

### Known Gaps & Honest Caveats

- **Go memory model & swap:** Go does not lock pages with `mlock` and its garbage collector may copy heap allocations; while `serve` and `v1` call `clear()` on keys and plaintext buffers, rely on OS full-disk/swap encryption to protect against swap or core-dump leaks.
- **Standalone CLI key zeroing & env vars:** `vault lock` and `vault unlock` currently read `VAULT_RECOVERY_CODE` directly from the environment (rather than unlocking `vault.key` interactively) and rely on process exit rather than explicit `clear()` calls on top-level CLI key buffers. Avoid placing `VAULT_RECOVERY_CODE` in shell history.
- **Local sync state file:** Bidirectional `sync` and `watch` store a local plaintext JSON mirror (`sync-state.json`) under `VAULT_STORAGE_PATH` on the syncing host to compute 3-way merges.
- **Static pepper salt default:** Although `Keyfile` and `MasterKey` support per-vault `pepper_salt`, existing CLI setup/unlock flows still default to the fixed salt (`"zkvault-pepper-salt"`) and `time=1` Argon2id because it is mixed with a full-entropy 256-bit Master Key; treat `APP_PERSONAL_PEPPER` as a second factor, not a standalone password.
- **Unauthenticated HTTP mode:** If `SERVE_PASSWORD` is left empty, HTTP Basic Auth is disabled and `serve` relies on localhost binding / reverse-proxy auth plus the vault unlock gate.
- **No third-party audit:** The cryptographic packages have race-checked unit tests (covering tampered ciphertext, wrong keys, truncation, corrupted headers, chunk reordering/replay, empty files, boundary sizes, range reads, and in-place parity) plus golden v1 compatibility fixtures, but have not undergone an independent external security audit.

---

## Multi-Core Benchmark

Measured on a 20-thread **Intel Core Ultra 7 255HX** (64 MiB payload, 20 workers, 4 MiB chunks):

Containerized cold run (`docker compose run --rm vault benchmark`):

| Cipher Suite | Encrypt | Decrypt | 64 MiB Round-Trip |
| :--- | :---: | :---: | :---: |
| `0x01` AES-256-GCM | 5,936 MB/s | 9,621 MB/s | 17 ms |
| `0x02` Dual-Cipher | 5,873 MB/s | 7,036 MB/s | 19 ms |

Warm steady-state streaming (`go test -bench=BenchmarkZKV1Stream -benchmem ./internal/crypto/v1/...`, 128 MiB round-trip per op):

| Cipher Suite | Combined Throughput | 64 MiB Round-Trip | Heap Allocated / Op |
| :--- | :---: | :---: | :---: |
| `0x01` AES-256-GCM | 9,778 MB/s | 13.7 ms | 261 KiB (792 allocs) |
| `0x02` Dual-Cipher | 7,176 MB/s | 18.7 ms | 348 KiB (2,072 allocs) |

---
