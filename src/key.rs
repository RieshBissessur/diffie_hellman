use std::fmt;
use std::str::FromStr;

use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result};

/// Length of an X25519 public key, secret key, or shared secret in bytes.
pub const KEY_LENGTH: usize = 32;

/// Domain-separation tag mixed into seed material by [`KeyPair::generate_from`].
///
/// Including a fixed prefix means a SHA-256 digest produced for another purpose
/// cannot be reused as a seed by accident.
const SEED_DOMAIN: &[u8] = b"diffie-hellman-encryption/key-pair/v1";

/// A peer's X25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; KEY_LENGTH]);

impl PublicKey {
    /// Creates a public key from its raw 32-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }

    /// Returns a copy of the raw 32-byte representation.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; KEY_LENGTH] {
        self.0
    }

    /// Decodes a public key from a 64-character hexadecimal string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Hex`] when the input is not valid hexadecimal, and
    /// [`Error::InvalidKeyLength`] when it does not decode to exactly 32 bytes.
    pub fn from_hex(value: &str) -> Result<Self> {
        decode_hex(value).map(Self)
    }

    /// Encodes the public key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl From<[u8; KEY_LENGTH]> for PublicKey {
    fn from(bytes: [u8; KEY_LENGTH]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_hex(value)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PublicKey")
            .field(&self.to_hex())
            .finish()
    }
}

/// An X25519 secret key.
///
/// The key is zeroed in memory when it is dropped. Its [`Debug`] output is
/// redacted, and it deliberately does not implement [`fmt::Display`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; KEY_LENGTH]);

impl SecretKey {
    /// Creates a secret key from its raw 32-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte representation.
    ///
    /// The returned reference borrows the key material. Avoid copying it into
    /// longer-lived buffers that are not zeroed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }

    /// Returns a copy of the raw 32-byte representation.
    ///
    /// The copy is not automatically zeroed when it goes out of scope. Prefer
    /// [`SecretKey::as_bytes`] unless ownership is required.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; KEY_LENGTH] {
        self.0
    }

    /// Decodes a secret key from a 64-character hexadecimal string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Hex`] when the input is not valid hexadecimal, and
    /// [`Error::InvalidKeyLength`] when it does not decode to exactly 32 bytes.
    pub fn from_hex(value: &str) -> Result<Self> {
        decode_hex(value).map(Self)
    }

    /// Encodes the secret key as a 64-character lowercase hexadecimal string.
    ///
    /// The returned string is not zeroed when it is dropped.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl From<[u8; KEY_LENGTH]> for SecretKey {
    fn from(bytes: [u8; KEY_LENGTH]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_hex(value)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey([REDACTED])")
    }
}

/// A shared secret derived from two X25519 keys.
///
/// The secret is zeroed in memory when it is dropped. Its [`Debug`] output is
/// redacted, and it deliberately does not implement [`fmt::Display`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; KEY_LENGTH]);

impl SharedSecret {
    /// Creates a shared secret from its raw 32-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }

    /// Returns a copy of the raw 32-byte representation.
    ///
    /// The copy is not automatically zeroed when it goes out of scope.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; KEY_LENGTH] {
        self.0
    }

    /// Decodes a shared secret from a 64-character hexadecimal string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Hex`] when the input is not valid hexadecimal, and
    /// [`Error::InvalidKeyLength`] when it does not decode to exactly 32 bytes.
    pub fn from_hex(value: &str) -> Result<Self> {
        decode_hex(value).map(Self)
    }

    /// Encodes the shared secret as a 64-character lowercase hexadecimal string.
    ///
    /// The returned string is not zeroed when it is dropped.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl From<[u8; KEY_LENGTH]> for SharedSecret {
    fn from(bytes: [u8; KEY_LENGTH]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl FromStr for SharedSecret {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_hex(value)
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SharedSecret([REDACTED])")
    }
}

/// An X25519 key pair.
///
/// # Example
///
/// ```
/// use diffie_hellman_encryption::KeyPair;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let alice = KeyPair::generate()?;
/// let bob = KeyPair::generate()?;
///
/// assert_eq!(
///     alice.shared_secret(bob.public_key())?.as_bytes(),
///     bob.shared_secret(alice.public_key())?.as_bytes(),
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct KeyPair {
    public: PublicKey,
    secret: SecretKey,
}

impl KeyPair {
    /// Generates a new key pair from operating system randomness.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] if the operating system random number
    /// generator fails.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0_u8; KEY_LENGTH]);
        getrandom::fill(bytes.as_mut())?;

        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from_bytes(DalekPublicKey::from(&secret).to_bytes());
        let secret = SecretKey::from_bytes(secret.to_bytes());

        Ok(Self { public, secret })
    }

    /// Rebuilds a key pair from an existing secret key.
    ///
    /// The public key is recomputed from the secret, so the result is always
    /// consistent.
    #[must_use]
    pub fn from_secret_key(secret: SecretKey) -> Self {
        let bytes = Zeroizing::new(secret.to_bytes());
        let dalek_secret = StaticSecret::from(*bytes);
        let public = PublicKey::from_bytes(DalekPublicKey::from(&dalek_secret).to_bytes());

        Self { public, secret }
    }

    /// Derives a key pair deterministically from caller-supplied input data.
    ///
    /// Unlike [`KeyPair::generate`], which reads from operating system
    /// randomness, this hashes `input` with SHA-256 and uses the digest as the
    /// secret key. The same input always produces the same pair, which makes it
    /// suitable for reproducible tests and for rebuilding a pair from stored
    /// material.
    ///
    /// The input may be any length: a passphrase, a file, or a protocol
    /// transcript all work. A fixed domain-separation tag is mixed into the
    /// hash, so a digest produced elsewhere cannot be reused as a seed by
    /// accident.
    ///
    /// # Security
    ///
    /// The resulting pair is only as secret as the input. Low-entropy input,
    /// such as a human-chosen password, can be brute-forced; run it through a
    /// password-hashing function (Argon2, scrypt, or PBKDF2) first. Use
    /// [`KeyPair::generate`] when the input does not need to be reproducible.
    ///
    /// # Example
    ///
    /// ```
    /// use diffie_hellman_encryption::KeyPair;
    ///
    /// let first = KeyPair::generate_from("a stable seed");
    /// let second = KeyPair::generate_from("a stable seed");
    ///
    /// assert_eq!(first.public_key(), second.public_key());
    /// ```
    #[must_use]
    pub fn generate_from(input: impl AsRef<[u8]>) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SEED_DOMAIN);
        hasher.update(input.as_ref());

        let digest = Zeroizing::new(hasher.finalize());
        let mut secret = Zeroizing::new([0_u8; KEY_LENGTH]);
        secret.copy_from_slice(digest.as_slice());

        Self::from_secret_key(SecretKey::from_bytes(*secret))
    }

    /// Returns the public half of the pair.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Returns the secret half of the pair.
    #[must_use]
    pub const fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// Derives the shared secret with a peer's public key.
    ///
    /// Both parties derive the same bytes when each uses the other's public
    /// key. The result is suitable for use as a symmetric encryption key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LowOrderPublicKey`] when the peer key is a low-order
    /// point and the exchange produces an all-zero secret.
    pub fn shared_secret(&self, peer: &PublicKey) -> Result<SharedSecret> {
        let bytes = Zeroizing::new(self.secret.to_bytes());
        let secret = StaticSecret::from(*bytes);
        let peer = DalekPublicKey::from(*peer.as_bytes());
        let shared = secret.diffie_hellman(&peer);
        let shared_bytes = Zeroizing::new(shared.to_bytes());

        if shared_bytes.iter().all(|byte| *byte == 0) {
            return Err(Error::LowOrderPublicKey);
        }

        Ok(SharedSecret::from_bytes(*shared_bytes))
    }

    /// Consumes the pair and returns its public and secret halves.
    #[must_use]
    pub fn into_parts(self) -> (PublicKey, SecretKey) {
        (self.public, self.secret)
    }
}

fn decode_hex(value: &str) -> Result<[u8; KEY_LENGTH]> {
    let bytes = hex::decode(value)?;
    let actual = bytes.len();

    bytes.try_into().map_err(|_| Error::InvalidKeyLength {
        expected: KEY_LENGTH,
        actual,
    })
}

#[cfg(test)]
mod tests;
