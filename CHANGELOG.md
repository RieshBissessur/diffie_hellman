# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/RieshBissessur/diffie_hellman/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/RieshBissessur/diffie_hellman/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/RieshBissessur/diffie_hellman/releases/tag/v0.1.0
