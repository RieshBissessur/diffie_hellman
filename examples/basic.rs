//! Basic key exchange and encryption example.

use diffie_hellman_encryption::{KeyPair, decrypt, encrypt};

#[allow(clippy::print_stdout)] // The example's purpose is to print its result.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = KeyPair::generate()?;
    let bob = KeyPair::generate()?;

    let alice_shared = alice.shared_secret(bob.public_key())?;
    let bob_shared = bob.shared_secret(alice.public_key())?;

    let ciphertext = encrypt("Test.", &alice_shared)?;
    let plaintext = decrypt(&ciphertext, &bob_shared)?;

    println!("Encrypted data: {ciphertext}");
    println!("Decrypted data: {plaintext}");

    Ok(())
}
