//! The `NaCl` `box` construction on the x25519 and XSalsa20-Poly1305 crates already in the graph.

use crypto_secretbox::aead::generic_array::GenericArray;
use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::{Kdf, Nonce, XSalsa20Poly1305};
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) struct CryptoBox {
    cipher: XSalsa20Poly1305,
}

impl CryptoBox {
    pub(crate) fn new(public: &PublicKey, secret: &StaticSecret) -> Self {
        let shared = secret.diffie_hellman(public);
        let key = <XSalsa20Poly1305 as Kdf>::kdf(
            GenericArray::from_slice(shared.as_bytes()),
            GenericArray::from_slice(&[0; 16]),
        );
        Self {
            cipher: XSalsa20Poly1305::new(&key),
        }
    }

    pub(crate) fn encrypt(&self, nonce: &[u8; 24], plaintext: &[u8]) -> Option<Vec<u8>> {
        self.cipher
            .encrypt(Nonce::from_slice(nonce), plaintext)
            .ok()
    }

    pub(crate) fn decrypt(&self, nonce: &[u8; 24], ciphertext: &[u8]) -> Option<Vec<u8>> {
        self.cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .ok()
    }
}

pub(crate) fn generate() -> StaticSecret {
    StaticSecret::from(crate::psiphon_ssh::random::<32>())
}

pub(crate) fn public(secret: &StaticSecret) -> PublicKey {
    PublicKey::from(secret)
}

pub(crate) fn parse_public(bytes: &[u8]) -> Option<PublicKey> {
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    Some(PublicKey::from(bytes))
}
