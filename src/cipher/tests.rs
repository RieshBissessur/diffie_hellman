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

    let ciphertext = encrypt(plaintext, &key);

    assert_ne!(ciphertext, plaintext);
    assert_eq!(decrypt(&ciphertext, &key)?, plaintext);

    Ok(())
}

#[test]
fn empty_plaintext_round_trips() -> Result<()> {
    let key = fixed_secret(0x22);
    let ciphertext = encrypt("", &key);

    assert_eq!(decrypt(&ciphertext, &key)?, "");

    Ok(())
}

#[test]
fn unicode_plaintext_round_trips() -> Result<()> {
    let key = fixed_secret(0x33);
    let plaintext = "Grüße, 世界, 🦀";

    let ciphertext = encrypt(plaintext, &key);

    assert_eq!(decrypt(&ciphertext, &key)?, plaintext);

    Ok(())
}

#[test]
fn decrypt_with_a_different_key_does_not_return_the_plaintext() -> Result<()> {
    let key = fixed_secret(0x44);
    let other_key = fixed_secret(0x55);
    let plaintext = "secret message";

    let ciphertext = encrypt(plaintext, &key);
    let recovered = decrypt(&ciphertext, &other_key).ok();

    assert_ne!(recovered.as_deref(), Some(plaintext));

    Ok(())
}

#[test]
fn decrypt_rejects_invalid_base64() {
    let key = fixed_secret(0x66);

    let error = decrypt("not valid base64!", &key).unwrap_err();

    assert!(matches!(error, Error::Decrypt(_)));
}

#[test]
fn decrypt_rejects_a_truncated_ciphertext() {
    let key = fixed_secret(0x77);

    let error = decrypt("AAAA", &key).unwrap_err();

    assert!(matches!(error, Error::Decrypt(_)));
}
