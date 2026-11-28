// Assertions are the verdict of a test, so the in-result panic lint does not apply.
#![allow(clippy::panic_in_result_fn)]

use super::*;

#[test]
fn key_pair_generate_produces_distinct_keys() -> Result<()> {
    let first = KeyPair::generate()?;
    let second = KeyPair::generate()?;

    assert_ne!(first.public_key(), second.public_key());
    assert_ne!(
        first.secret_key().as_bytes(),
        second.secret_key().as_bytes()
    );

    Ok(())
}

#[test]
fn generate_from_is_deterministic() {
    let first = KeyPair::generate_from("a stable seed");
    let second = KeyPair::generate_from("a stable seed");

    assert_eq!(first.public_key(), second.public_key());
    assert_eq!(
        first.secret_key().as_bytes(),
        second.secret_key().as_bytes()
    );
}

#[test]
fn generate_from_depends_on_the_input() {
    let first = KeyPair::generate_from("seed one");
    let second = KeyPair::generate_from("seed two");

    assert_ne!(first.public_key(), second.public_key());
    assert_ne!(
        first.secret_key().as_bytes(),
        second.secret_key().as_bytes()
    );
}

#[test]
fn generate_from_accepts_input_of_any_length() {
    let empty = KeyPair::generate_from([]);
    let single_byte = KeyPair::generate_from([0_u8]);
    let long = KeyPair::generate_from(vec![0x42_u8; 4096]);

    assert_ne!(empty.public_key(), single_byte.public_key());
    assert_ne!(single_byte.public_key(), long.public_key());
    assert_ne!(empty.public_key(), long.public_key());
}

#[test]
fn generate_from_pairs_can_exchange_a_secret() -> Result<()> {
    let alice = KeyPair::generate_from("alice seed");
    let bob = KeyPair::generate_from("bob seed");

    let alice_shared = alice.shared_secret(bob.public_key())?;
    let bob_shared = bob.shared_secret(alice.public_key())?;

    assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());

    Ok(())
}

#[test]
fn generate_from_reproduces_the_same_public_key_from_its_secret() {
    let pair = KeyPair::generate_from("a stable seed");
    let rebuilt = KeyPair::from_secret_key(pair.secret_key().clone());

    assert_eq!(rebuilt.public_key(), pair.public_key());
}

#[test]
fn shared_secret_matches_in_both_directions() -> Result<()> {
    let alice = KeyPair::generate()?;
    let bob = KeyPair::generate()?;

    let alice_shared = alice.shared_secret(bob.public_key())?;
    let bob_shared = bob.shared_secret(alice.public_key())?;

    assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());

    Ok(())
}

#[test]
fn public_key_hex_round_trips() -> Result<()> {
    let pair = KeyPair::generate()?;
    let encoded = pair.public_key().to_hex();

    assert_eq!(encoded.len(), 64);
    assert_eq!(PublicKey::from_hex(&encoded)?, *pair.public_key());
    assert_eq!(encoded.parse::<PublicKey>()?, *pair.public_key());

    Ok(())
}

#[test]
fn secret_key_hex_round_trips() -> Result<()> {
    let pair = KeyPair::generate()?;
    let encoded = pair.secret_key().to_hex();

    assert_eq!(encoded.len(), 64);
    assert_eq!(
        SecretKey::from_hex(&encoded)?.as_bytes(),
        pair.secret_key().as_bytes()
    );
    assert_eq!(
        encoded.parse::<SecretKey>()?.as_bytes(),
        pair.secret_key().as_bytes()
    );

    Ok(())
}

#[test]
fn shared_secret_hex_round_trips() -> Result<()> {
    let pair = KeyPair::generate()?;
    let peer = KeyPair::generate()?;
    let shared = pair.shared_secret(peer.public_key())?;
    let encoded = shared.to_hex();

    assert_eq!(encoded.len(), 64);
    assert_eq!(
        SharedSecret::from_hex(&encoded)?.as_bytes(),
        shared.as_bytes()
    );
    assert_eq!(
        encoded.parse::<SharedSecret>()?.as_bytes(),
        shared.as_bytes()
    );

    Ok(())
}

#[test]
fn from_hex_rejects_invalid_characters() {
    let error = PublicKey::from_hex("zz").unwrap_err();

    assert!(matches!(error, Error::Hex(_)));
}

#[test]
fn from_hex_rejects_the_wrong_length() {
    let error = SecretKey::from_hex("00").unwrap_err();

    assert!(matches!(
        error,
        Error::InvalidKeyLength {
            expected: KEY_LENGTH,
            actual: 1,
        }
    ));
}

#[test]
fn from_secret_key_recomputes_the_public_key() -> Result<()> {
    let original = KeyPair::generate()?;
    let restored = KeyPair::from_secret_key(original.secret_key().clone());

    assert_eq!(restored.public_key(), original.public_key());
    assert_eq!(
        restored.secret_key().as_bytes(),
        original.secret_key().as_bytes()
    );

    Ok(())
}

#[test]
fn into_parts_returns_the_original_halves() -> Result<()> {
    let pair = KeyPair::generate()?;
    let expected_public = *pair.public_key();
    let expected_secret = pair.secret_key().clone();

    let (public, secret) = pair.into_parts();

    assert_eq!(public, expected_public);
    assert_eq!(secret.as_bytes(), expected_secret.as_bytes());

    Ok(())
}

#[test]
fn shared_secret_rejects_a_low_order_public_key() -> Result<()> {
    let pair = KeyPair::generate()?;
    let error = pair
        .shared_secret(&PublicKey::from_bytes([0_u8; KEY_LENGTH]))
        .unwrap_err();

    assert!(matches!(error, Error::LowOrderPublicKey));

    Ok(())
}

#[test]
fn secret_key_debug_is_redacted() {
    let key = SecretKey::from_bytes([0xab; KEY_LENGTH]);

    let output = format!("{key:?}");

    assert!(output.contains("REDACTED"));
    assert!(!output.contains("abab"));
}

#[test]
fn shared_secret_debug_is_redacted() {
    let secret = SharedSecret::from_bytes([0xcd; KEY_LENGTH]);

    let output = format!("{secret:?}");

    assert!(output.contains("REDACTED"));
    assert!(!output.contains("cdcd"));
}

#[test]
fn public_key_display_is_lowercase_hex() -> Result<()> {
    let pair = KeyPair::generate()?;
    let displayed = pair.public_key().to_string();

    assert_eq!(displayed, pair.public_key().to_hex());
    assert_eq!(displayed, displayed.to_lowercase());

    Ok(())
}
