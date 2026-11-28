# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-11-28

### Security

- Replaced `magic-crypt` (AES-256-CBC without authentication) with
  ChaCha20-Poly1305. `magic-crypt` is affected by
  [RUSTSEC-2024-0430](https://rustsec.org/advisories/RUSTSEC-2024-0430.html),
  which has no patched version.
- Encryption is now randomized. Previously the same key and plaintext always
  produced the same ciphertext.
- Tampered or wrongly keyed ciphertexts are rejected by authentication.
- Keys are derived from the shared secret with HKDF-SHA256 instead of being
  taken from its hexadecimal form.
- Decryption failures return one error, `Error::Decrypt`, without revealing the
  reason.
- The publish workflow runs the tests first, requires approval through the
  `release` GitHub environment, and only runs on `main`.

### Changed (breaking)

- `encrypt` returns `Result<String>` because it needs a random nonce.
- `Error::Decrypt` is now a unit variant. The `magic-crypt` error source is gone.
- Ciphertexts produced by 0.1.x cannot be decrypted by 0.2.0. Decrypt them with
  0.1.x and re-encrypt with 0.2.0.
- `Error::Cipher` is new.

### Added

- Pull request template covering summary, change type, testing, and the
  project checklist.

### Changed

- The Publish workflow now runs on pushes to `main`. When the version in
  `Cargo.toml` has no matching tag, it publishes to crates.io and then creates
  and pushes that tag. It replaces the `v*` tag trigger.

## [0.1.1] - 2026-11-28

### Added

- GitHub Actions publish workflow that releases to crates.io on `v*` tags using
  trusted publishing (OIDC).

### Changed

- Updated `actions/checkout` to v7 in CI.

## [0.1.0] - 2026-11-28

### Added

- Safe Rust API: `KeyPair`, `PublicKey`, `SecretKey`, `SharedSecret`,
  `encrypt`, `decrypt`, and a typed `Error`.
- `KeyPair::generate_from` for deterministic key pairs derived from
  caller-supplied input of any length.
- `KeyPair::from_secret_key` and `KeyPair::into_parts`.
- Lowercase hexadecimal encoding and decoding for every key type.
- Zeroization of secret and shared key material on drop, with redacted `Debug`
  output.
- Rejection of low-order peer public keys.
- Unit, integration, and documentation tests.
- Pre-commit hook, GitHub Actions CI, `Makefile`, and `clippy.toml`.

### Changed

- Renamed the package to `diffie-hellman-encryption`.
- Updated dependencies to their latest stable releases.
- Switched to MIT-only licensing.

### Removed

- The C FFI API (`generate_keys`, `generate_shared_key`, `encrypt_data`,
  `decrypt_data`, `free_string`) and the `cdylib` target. The crate is now a
  pure Rust library with `unsafe` forbidden.

[Unreleased]: https://github.com/RieshBissessur/diffie_hellman/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/RieshBissessur/diffie_hellman/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/RieshBissessur/diffie_hellman/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/RieshBissessur/diffie_hellman/releases/tag/v0.1.0
