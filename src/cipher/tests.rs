// Assertions are the verdict of a test, so the in-result panic lint does not apply.
#![allow(clippy::panic_in_result_fn)]

use super::*;

fn fixed_secret(byte: u8) -> SharedSecret {
    SharedSecret::from_bytes([byte; crate::KEY_LENGTH])
}

#[test]
fn encrypt_then_decrypt_returns_the_plaintext() -> Result<()> {
    let key = fixed_secret(0x11);
    let plaintext = "hello, world";

    let ciphertext = encrypt(plaintext, &key)?;

    assert_ne!(ciphertext, plaintext);
    assert_eq!(decrypt(&ciphertext, &key)?, plaintext);

    Ok(())
}

#[test]
fn empty_plaintext_round_trips() -> Result<()> {
    let key = fixed_secret(0x22);
    let ciphertext = encrypt("", &key)?;

    assert_eq!(decrypt(&ciphertext, &key)?, "");

    Ok(())
}

#[test]
fn unicode_plaintext_round_trips() -> Result<()> {
    let key = fixed_secret(0x33);
    let plaintext = "Grüße, 世界, 🦀";

    let ciphertext = encrypt(plaintext, &key)?;

    assert_eq!(decrypt(&ciphertext, &key)?, plaintext);

    Ok(())
}

#[test]
fn encryption_is_randomized() -> Result<()> {
    let key = fixed_secret(0x44);

    let first = encrypt("same input", &key)?;
    let second = encrypt("same input", &key)?;

    assert_ne!(first, second);

    Ok(())
}

#[test]
fn decrypt_with_a_different_key_is_rejected() -> Result<()> {
    let key = fixed_secret(0x55);
    let other_key = fixed_secret(0x56);

    let ciphertext = encrypt("secret message", &key)?;
    let error = decrypt(&ciphertext, &other_key).unwrap_err();

    assert!(matches!(error, Error::Decrypt));

    Ok(())
}

#[test]
fn decrypt_rejects_a_modified_ciphertext() -> Result<()> {
    let key = fixed_secret(0x66);
    let ciphertext = encrypt("secret message", &key)?;

    let mut framed = STANDARD.decode(&ciphertext).map_err(|_| Error::Decrypt)?;
    let last = framed.len() - 1;
    framed[last] ^= 0x01;
    let tampered = STANDARD.encode(framed);

    let error = decrypt(&tampered, &key).unwrap_err();

    assert!(matches!(error, Error::Decrypt));

    Ok(())
}

#[test]
fn decrypt_rejects_invalid_base64() {
    let key = fixed_secret(0x77);

    let error = decrypt("not valid base64!", &key).unwrap_err();

    assert!(matches!(error, Error::Decrypt));
}

#[test]
fn decrypt_rejects_a_truncated_ciphertext() {
    let key = fixed_secret(0x88);

    let error = decrypt("AAAA", &key).unwrap_err();

    assert!(matches!(error, Error::Decrypt));
}

#[test]
fn decrypt_rejects_a_nonce_without_a_tag() {
    let key = fixed_secret(0x99);
    let nonce_only = STANDARD.encode([0_u8; NONCE_LENGTH]);

    let error = decrypt(&nonce_only, &key).unwrap_err();

    assert!(matches!(error, Error::Decrypt));
}
