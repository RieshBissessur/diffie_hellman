use thiserror::Error;

/// Result type returned by fallible operations in this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors produced while handling keys or encrypted strings.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A hexadecimal key could not be decoded.
    #[error("invalid hexadecimal key: {0}")]
    Hex(#[from] hex::FromHexError),

    /// A decoded key had the wrong number of bytes.
    #[error("key must be {expected} bytes, got {actual}")]
    InvalidKeyLength {
        /// Required length in bytes.
        expected: usize,
        /// Actual decoded length in bytes.
        actual: usize,
    },

    /// The peer public key was a low-order point.
    ///
    /// X25519 returns an all-zero shared secret for low-order points, which
    /// would make every session use the same predictable key.
    #[error("peer public key is a low-order point and produces an all-zero shared secret")]
    LowOrderPublicKey,

    /// The operating system random number generator failed.
    #[error("could not obtain random bytes: {0}")]
    Random(#[from] getrandom::Error),

    /// Decrypting the ciphertext failed.
    #[error("decryption failed: {0}")]
    Decrypt(#[source] magic_crypt::MagicCryptError),
}
