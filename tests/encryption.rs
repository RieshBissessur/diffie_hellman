//! Integration tests for encrypting and decrypting with a shared key.

// Assertions are the verdict of a test, so the in-result panic lint does not apply.
#![allow(clippy::panic_in_result_fn)]

use diffie_hellman_encryption::{Error, KeyPair, decrypt, encrypt};

#[test]
fn alice_encrypts_and_bob_decrypts() -> Result<(), Error> {
    let alice = KeyPair::generate()?;
    let bob = KeyPair::generate()?;

    let alice_shared = alice.shared_secret(bob.public_key())?;
    let bob_shared = bob.shared_secret(alice.public_key())?;

    let plaintext = "a message for bob";
    let ciphertext = encrypt(plaintext, &alice_shared);

    assert_eq!(decrypt(&ciphertext, &bob_shared)?, plaintext);

    Ok(())
}

#[test]
fn ciphertexts_are_deterministic_for_the_same_key_and_plaintext() -> Result<(), Error> {
    let alice = KeyPair::generate()?;
    let bob = KeyPair::generate()?;
    let shared = alice.shared_secret(bob.public_key())?;

    let first = encrypt("same input", &shared);
    let second = encrypt("same input", &shared);

    assert_eq!(first, second);

    Ok(())
}
