# Changelog

All notable changes to TrueSync are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Bounded LRU `v1.ChunkCache` (`STREAM_CACHE_MB`) with ZKV1 header caching, singleflight chunk deduplication, in-place AEAD decryption (`DecryptChunkInPlace`), lazy sequential read-ahead, and `Purge()` zeroization on vault lock.
- Pure-Go seekable metadata extractor (`internal/metadata`) for JPEG, PNG, WebP, TIFF, HEIC, MP4/MOV, MP3, FLAC, WAV, and PDF exposed via `/api/metadata` and displayed in the Details modal.
- Offline Material-style color-coded SVG file and folder icon pack across the main file listing and sidebar directory tree.
- Autoplay video/audio playback in the media preview carousel (`preload="metadata"` for bounded renderer memory).
- Unified top 3-dot action menu, highlight-only multi-select (with bulk move/copy/download/delete), and inline collapsible folder expansion in the main file listing.
- Optional `TRUESYNC_REMOTE_URL` single-engine attachment mode in TrueSync Desktop.

### Changed
- Replaced bucket-wide `List` existence checks in manifest reads with O(1) S3 `Stat`/HEAD calls plus ETag and short-TTL (`MANIFEST_CACHE_TTL_MS`) caching.
- Tuned S3 HTTP transport keep-alive connection pools, 256 KiB socket buffers, and disabled transport compression for ciphertext streams.
- Restored `DESKTOP_GPU_POLICY=ondemand` default in TrueSync Desktop while keeping `WEBKIT_DISABLE_DMABUF_RENDERER=1` on Linux.

### Fixed
- Fixed a syntax error in `settings.js` and forced dark/light `color-scheme` and native `<select>`/`<input>` styling for WebKitGTK 4.1.

## [v0.4.0] - 2026-12-24

### Added
- Standalone native Linux desktop application (`truesync-desktop`) via Wails (`webkit2_41`).
- Portable headless `systemd` service units and installer scripts under `deploy/`.
- Settings sidebar navigation, live encryption/streaming analytics panel, and Storage Providers, Key & Security, and Paired Devices UI panels.
- Headless vault unlock via `VAULT_PASSPHRASE_FILE` and crash-safe Master Key / Recovery Code rotation (`vault rotate-key`).
- PIN-encrypted offline device pairing (`vault link create` / `vault link join`), QR code generation, and encrypted device registry (`vault devices`).
- S3 ETag conditional manifest commits (`PutIfMatch` / `If-Match`) and lightweight HEAD change polling.
- Bounded `RangeReader` read-ahead and zero-RAM WebDAV HTTP `206 Partial Content` streaming.

## [v0.3.1] - 2026-12-24

### Changed
- Bumped Docker Go builder image to Go 1.26 via the `GO_VERSION` build argument (tagged alongside `v0.3.0` on `968daa3`).

## [v0.3.0] - 2026-12-24

### Added
- Initial ZKV1 streaming encryption engine (`0x01` AES-256-GCM and `0x02` Dual-Cipher AES-256-GCM + XChaCha20-Poly1305) with `init`, `lock`, `unlock`, and `verify` commands.
- S3-compatible storage provider (AWS S3, Cloudflare R2, Backblaze B2, bundled RustFS), delta sync (`push`, `pull`, `ls`), and `--remove` cleanup flag for `lock`/`unlock`.
- Zero-knowledge encrypted `manifest.zkv`, continuous `watch` daemon, `benchmark` command, golden ZKV1 compatibility fixtures, and GitHub Actions CI.
- Bidirectional 3-way sync (`sync`) with `.conflict-<timestamp>` preservation and remote polling in `watch`.
- Encrypted Trash (`trash`), file version history and rollback (`history`, `restore`), integrity auditing (`doctor`), and orphan garbage collection (`gc`).
- Multi-writer manifest revisions, 3-way merge commits, and `status` command.
- Argon2id passphrase-wrapped keyfile (`vault.key`), `setup` / `key` / `rekey` CLI wizards, locked-by-default `serve` mode, and idle session auto-lock.

### Changed
- Upgraded GitHub Actions `checkout` and `setup-go` workflows to v6 for Node 24 support.

[Unreleased]: https://github.com/SwoleThunder/TrueSync/compare/v0.4.0...HEAD
[v0.4.0]: https://github.com/SwoleThunder/TrueSync/compare/v0.3.1...v0.4.0
[v0.3.1]: https://github.com/SwoleThunder/TrueSync/compare/v0.3.0...v0.3.1
[v0.3.0]: https://github.com/SwoleThunder/TrueSync/releases/tag/v0.3.0
