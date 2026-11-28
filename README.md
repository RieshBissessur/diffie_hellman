# diffie-hellman-encryption

[![Crates.io](https://img.shields.io/crates/v/diffie-hellman-encryption.svg)](https://crates.io/crates/diffie-hellman-encryption)
[![Documentation](https://docs.rs/diffie-hellman-encryption/badge.svg)](https://docs.rs/diffie-hellman-encryption)
[![CI](https://github.com/RieshBissessur/diffie_hellman/actions/workflows/ci.yml/badge.svg)](https://github.com/RieshBissessur/diffie_hellman/actions/workflows/ci.yml)

X25519 Diffie-Hellman key agreement with shared-key string encryption.

The crate provides a safe Rust API for generating X25519 key pairs, either
randomly or deterministically from caller-supplied input data, deriving a shared
secret between two parties, and encrypting or decrypting UTF-8 strings with that
shared secret.

## Installation

```sh
cargo add diffie-hellman-encryption
```

The crate requires Rust 1.89 or later.

## Usage

```rust
use diffie_hellman_encryption::{decrypt, encrypt, KeyPair};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = KeyPair::generate()?;
    let bob = KeyPair::generate()?;

    // Both parties derive the same secret from each other's public key.
    let alice_shared = alice.shared_secret(bob.public_key())?;
    let bob_shared = bob.shared_secret(alice.public_key())?;
    assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());

    let ciphertext = encrypt("hello, world", &alice_shared)?;
    assert_eq!(decrypt(&ciphertext, &bob_shared)?, "hello, world");

    Ok(())
}
```

Keys and shared secrets can be serialized as lowercase hexadecimal:

```rust
use diffie_hellman_encryption::{KeyPair, PublicKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pair = KeyPair::generate()?;

    let public_hex = pair.public_key().to_hex();
    let public = PublicKey::from_hex(&public_hex)?;
    assert_eq!(public, *pair.public_key());

    Ok(())
}
```

`SecretKey` and `SharedSecret` deliberately do not implement `Display`, and
their `Debug` output is redacted. Key material is zeroed when dropped.

## Deterministic keys

`KeyPair::generate` reads from operating system randomness. When a pair must be
reproducible, `KeyPair::generate_from` derives it deterministically from
caller-supplied input of any length, hashed with SHA-256:

```rust
use diffie_hellman_encryption::KeyPair;

let first = KeyPair::generate_from("correct horse battery staple");
let second = KeyPair::generate_from("correct horse battery staple");
assert_eq!(first.public_key(), second.public_key());
```

The derived pair is only as secret as the input. A human-chosen password can be
brute-forced, so run it through Argon2, scrypt, or PBKDF2 before calling
`generate_from`. Use `generate` when reproducibility is not required.

## Security

- X25519 provides a shared secret but not authentication. Encrypting with a raw
  shared secret protects confidentiality against a passive observer only. An
  active attacker who can replace public keys can mount a man-in-the-middle
  attack. Authenticate peer public keys out of band or with a signature scheme
  when that matters.
- Low-order peer public keys are rejected because X25519 would otherwise
  produce an all-zero shared secret.
- `KeyPair::generate_from` derives the secret key from a SHA-256 hash of the
  input, so it is deterministic by design. Its strength is bounded by the
  entropy of that input; do not pass a bare password.
- The string cipher is ChaCha20-Poly1305. The key is derived from the shared
  secret with HKDF-SHA256, and each message uses a random nonce, so the same
  plaintext never produces the same ciphertext. Tampered or wrongly keyed
  ciphertexts are rejected.
- Ciphertexts from version 0.1.x cannot be decrypted by 0.2.0 or later. See
  [CHANGELOG.md](CHANGELOG.md).

## Development

```sh
make hooks        # install the pre-commit hook
make check        # cargo fmt --check + clippy -D warnings
make test         # unit, integration, and doc tests
```

The pre-commit hook runs `cargo fmt`, `cargo clippy --fix`, the clippy gate,
and `cargo test`. The same checks run in GitHub Actions on every push and pull
request. Bypass the hook with `git commit --no-verify`.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup,
checks, and commit conventions. Release history is in
[CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
