//! X25519 Diffie-Hellman key agreement with shared-key string encryption.
//!
//! The crate exposes a safe Rust API for generating X25519 key pairs, either
//! randomly or deterministically from caller-supplied input data, deriving a
//! shared secret between two parties, and encrypting or decrypting UTF-8
//! strings with that shared secret.
//!
//! # Example
//!
//! ```
//! use diffie_hellman_encryption::{decrypt, encrypt, KeyPair};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let alice = KeyPair::generate()?;
//! let bob = KeyPair::generate()?;
//!
//! let alice_shared = alice.shared_secret(bob.public_key())?;
//! let bob_shared = bob.shared_secret(alice.public_key())?;
//! assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());
//!
//! let ciphertext = encrypt("hello, world", &alice_shared)?;
//! assert_eq!(decrypt(&ciphertext, &bob_shared)?, "hello, world");
//! # Ok(())
//! # }
//! ```
//!
//! # Security
//!
//! X25519 provides a shared secret, not authentication. Encrypting with a raw
//! shared secret protects confidentiality only against a passive observer;
//! an active attacker who can replace public keys can mount a
//! man-in-the-middle attack. Authenticate peer public keys out of band or with
//! a signature scheme when that matters.
//!
//! The string cipher is ChaCha20-Poly1305 with a key derived from the shared
//! secret by HKDF-SHA256 and a random nonce per message. It provides
//! authenticated encryption, so tampered or wrongly keyed ciphertexts are
//! rejected. Keys are not rotated automatically; derive a new shared secret for
//! each session.

mod cipher;
mod error;
mod key;

pub use cipher::{decrypt, encrypt};
pub use error::{Error, Result};
pub use key::{KEY_LENGTH, KeyPair, PublicKey, SecretKey, SharedSecret};
