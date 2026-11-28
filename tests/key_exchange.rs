//! Integration tests for X25519 key exchange and key serialization.

// Assertions are the verdict of a test, so the in-result panic lint does not apply.
#![allow(clippy::panic_in_result_fn)]

use diffie_hellman_encryption::{Error, KEY_LENGTH, KeyPair, PublicKey, SecretKey};

#[test]
fn two_parties_derive_the_same_shared_secret() -> Result<(), Error> {
    let alice = KeyPair::generate()?;
    let bob = KeyPair::generate()?;

    let alice_shared = alice.shared_secret(bob.public_key())?;
    let bob_shared = bob.shared_secret(alice.public_key())?;

    assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());

    Ok(())
}

#[test]
fn keys_survive_a_hex_round_trip() -> Result<(), Error> {
    let pair = KeyPair::generate()?;

    let public = PublicKey::from_hex(&pair.public_key().to_hex())?;
    let secret = SecretKey::from_hex(&pair.secret_key().to_hex())?;
    let restored = KeyPair::from_secret_key(secret);

    assert_eq!(public, *pair.public_key());
    assert_eq!(restored.public_key(), pair.public_key());

    Ok(())
}

#[test]
fn seeded_key_pairs_are_reproducible() -> Result<(), Error> {
    let alice = KeyPair::generate_from("alice seed");
    let bob = KeyPair::generate_from("bob seed");

    let first = alice.shared_secret(bob.public_key())?;
    let second = KeyPair::generate_from("alice seed")
        .shared_secret(KeyPair::generate_from("bob seed").public_key())?;

    assert_eq!(first.as_bytes(), second.as_bytes());

    Ok(())
}

#[test]
fn low_order_public_keys_are_rejected() -> Result<(), Error> {
    let pair = KeyPair::generate()?;
    let zero_key = PublicKey::from_bytes([0_u8; KEY_LENGTH]);

    let error = pair.shared_secret(&zero_key).unwrap_err();

    assert!(matches!(error, Error::LowOrderPublicKey));

    Ok(())
}
