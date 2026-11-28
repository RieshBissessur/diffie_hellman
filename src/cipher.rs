use magic_crypt::{MagicCryptTrait, new_magic_crypt};
use zeroize::Zeroizing;

use crate::{Error, Result, SharedSecret};

/// Encrypts a UTF-8 string with a shared secret.
///
/// The plaintext is encrypted with AES-256-CBC and PKCS#7 padding, then encoded
/// as standard Base64. The key is derived from the hexadecimal form of
/// `shared_secret`, matching the historical wire format of this crate.
///
/// Encryption is infallible: the returned Base64 string never contains a NUL
/// byte.
#[must_use]
pub fn encrypt(plaintext: &str, shared_secret: &SharedSecret) -> String {
    let password = Zeroizing::new(shared_secret.to_hex());
    let crypt = new_magic_crypt!(password.as_str(), 256);

    crypt.encrypt_str_to_base64(plaintext)
}

/// Decrypts a Base64 string produced by [`encrypt`].
///
/// # Errors
///
/// Returns [`Error::Decrypt`] when the input is not valid Base64, when the
/// ciphertext length is invalid, or when the padding does not decrypt under
/// the supplied key.
pub fn decrypt(ciphertext: &str, shared_secret: &SharedSecret) -> Result<String> {
    let password = Zeroizing::new(shared_secret.to_hex());
    let crypt = new_magic_crypt!(password.as_str(), 256);

    crypt
        .decrypt_base64_to_string(ciphertext)
        .map_err(Error::Decrypt)
}

#[cfg(test)]
mod tests;
