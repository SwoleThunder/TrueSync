# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha] - 2024-05-22

### Added
- Initial project structure and Docker configuration.
- Multi-core worker pool architecture.
- Modular storage provider interface (local provider).
- `v1` Immutable Cryptographic Header & Codec.
- AES-256-GCM and Dual-Cipher (AES + XChaCha20) support.
- CLI foundation with `init`, `lock`, `unlock`, and `verify`.
- Master Key generation with human-readable recovery codes.
- Argon2id-based Personal Pepper support.
