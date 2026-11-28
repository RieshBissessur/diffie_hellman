use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, KEY_LENGTH, Result, SharedSecret};

const NONCE_LENGTH: usize = 12;
const INFO: &[u8] = b"diffie-hellman-encryption/cipher/v2";

/// Encrypts a UTF-8 string with a shared secret.
///
/// The key is derived from `shared_secret` with HKDF-SHA256. The plaintext is
/// sealed with ChaCha20-Poly1305 under a fresh random 96-bit nonce. The output
/// is standard Base64 of `nonce || ciphertext || tag`, so encrypting the same
/// plaintext twice produces different output.
///
/// # Errors
///
/// Returns [`Error::Random`] if the operating system random number generator
/// fails, and [`Error::Cipher`] if the cipher cannot run.
pub fn encrypt(plaintext: &str, shared_secret: &SharedSecret) -> Result<String> {
    let key = derive_key(shared_secret)?;
    let cipher = ChaCha20Poly1305::new(&(*key).into());

    let mut nonce = [0_u8; NONCE_LENGTH];
    getrandom::fill(&mut nonce)?;

    let sealed = cipher
        .encrypt(&nonce.into(), plaintext.as_bytes())
        .map_err(|_| Error::Cipher)?;

    let mut framed = Vec::with_capacity(NONCE_LENGTH + sealed.len());
    framed.extend_from_slice(&nonce);
    framed.extend_from_slice(&sealed);

    Ok(STANDARD.encode(framed))
}

/// Decrypts a Base64 string produced by [`encrypt`].
///
/// # Errors
///
/// Returns [`Error::Decrypt`] when the input is not valid Base64, is too short
/// to contain a nonce and tag, was encrypted under a different key, or has been
/// modified. The same error is returned in every case, so the failure reason is
/// not revealed to an attacker.
pub fn decrypt(ciphertext: &str, shared_secret: &SharedSecret) -> Result<String> {
    let framed = STANDARD.decode(ciphertext).map_err(|_| Error::Decrypt)?;
    let (nonce, sealed) = framed
        .split_at_checked(NONCE_LENGTH)
        .ok_or(Error::Decrypt)?;
    let nonce: [u8; NONCE_LENGTH] = nonce.try_into().map_err(|_| Error::Decrypt)?;

    let key = derive_key(shared_secret)?;
    let cipher = ChaCha20Poly1305::new(&(*key).into());

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce.into(), sealed)
            .map_err(|_| Error::Decrypt)?,
    );

    std::str::from_utf8(&plaintext)
        .map(str::to_owned)
        .map_err(|_| Error::Decrypt)
}

fn derive_key(shared_secret: &SharedSecret) -> Result<Zeroizing<[u8; KEY_LENGTH]>> {
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut key = Zeroizing::new([0_u8; KEY_LENGTH]);
    hkdf.expand(INFO, key.as_mut()).map_err(|_| Error::Cipher)?;

    Ok(key)
}

#[cfg(test)]
mod tests;
