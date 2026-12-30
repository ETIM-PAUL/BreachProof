//! Vulnerability reports, encrypted to the protocol's public key.
//!
//! A hunter encrypts the report so only the protocol can read it. The sha256
//! of the ciphertext goes into the proof, so the protocol can later check that
//! the report it received is the one the hunter committed to.
//!
//! Format: `"BPRPT1" || ephemeral X25519 public key (32) || nonce (12) || AEAD ciphertext`.
//! Key: X25519 shared secret run through HKDF-SHA256, salted with both public
//! keys; cipher: ChaCha20-Poly1305.
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAGIC: &[u8; 6] = b"BPRPT1";
const HEADER: usize = 6 + 32 + 12;
const INFO: &[u8] = b"breachproof.report.v1";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a Breachproof report, or truncated.
    Malformed,
    /// Wrong key, or the ciphertext was altered.
    Decrypt,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Malformed => write!(f, "not a Breachproof report"),
            Error::Decrypt => write!(f, "could not decrypt: wrong key, or the report was altered"),
        }
    }
}

impl std::error::Error for Error {}

/// A protocol's report key pair. The public half is registered on the bounty.
pub struct KeyPair {
    pub secret: [u8; 32],
    pub public: [u8; 32],
}

/// 32 random bytes from the operating system.
pub fn random_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn generate_keypair() -> KeyPair {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    keypair_from_secret(secret)
}

pub fn keypair_from_secret(secret: [u8; 32]) -> KeyPair {
    let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
    KeyPair { secret, public }
}

fn cipher(shared: &[u8; 32], eph_pub: &[u8; 32], recipient_pub: &[u8; 32]) -> ChaCha20Poly1305 {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub);
    salt[32..].copy_from_slice(recipient_pub);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), shared).expand(INFO, &mut key).expect("32 bytes is a valid length");
    ChaCha20Poly1305::new(&key.into())
}

/// Encrypt `report` so only the holder of the secret key for `recipient` can read it.
pub fn encrypt(recipient: &[u8; 32], report: &[u8]) -> Vec<u8> {
    let mut eph = [0u8; 32];
    OsRng.fill_bytes(&mut eph);
    encrypt_with(recipient, report, eph, {
        let mut n = [0u8; 12];
        OsRng.fill_bytes(&mut n);
        n
    })
}

/// Deterministic core, so tests can pin the output.
pub fn encrypt_with(recipient: &[u8; 32], report: &[u8], eph_secret: [u8; 32], nonce: [u8; 12]) -> Vec<u8> {
    let eph = StaticSecret::from(eph_secret);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(*recipient)).to_bytes();
    let ct = cipher(&shared, &eph_pub, recipient)
        .encrypt(&Nonce::from(nonce), report)
        .expect("encryption cannot fail");
    let mut out = Vec::with_capacity(HEADER + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Read a report with the protocol's secret key.
pub fn decrypt(secret: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, Error> {
    if blob.len() < HEADER + 16 || &blob[..6] != MAGIC {
        return Err(Error::Malformed);
    }
    let eph_pub: [u8; 32] = blob[6..38].try_into().unwrap();
    let nonce: [u8; 12] = blob[38..50].try_into().unwrap();
    let me = StaticSecret::from(*secret);
    let my_pub = PublicKey::from(&me).to_bytes();
    let shared = me.diffie_hellman(&PublicKey::from(eph_pub)).to_bytes();
    cipher(&shared, &eph_pub, &my_pub).decrypt(&Nonce::from(nonce), &blob[HEADER..]).map_err(|_| Error::Decrypt)
}

/// The value committed to inside the proof: sha256 of the whole ciphertext blob.
pub fn report_hash(blob: &[u8]) -> [u8; 32] {
    Sha256::digest(blob).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let kp = generate_keypair();
        let blob = encrypt(&kp.public, b"withdraw() skips require_auth");
        assert_eq!(decrypt(&kp.secret, &blob).unwrap(), b"withdraw() skips require_auth");
    }

    #[test]
    fn the_report_is_not_in_the_clear() {
        let kp = generate_keypair();
        let blob = encrypt(&kp.public, b"secret details of the bug");
        assert!(!blob.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn another_key_cannot_read_it() {
        let blob = encrypt(&generate_keypair().public, b"x");
        assert_eq!(decrypt(&generate_keypair().secret, &blob), Err(Error::Decrypt));
    }

    #[test]
    fn any_altered_byte_is_detected() {
        let kp = generate_keypair();
        let blob = encrypt(&kp.public, b"some report text");
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(decrypt(&kp.secret, &bad).is_err(), "byte {i} change went unnoticed");
        }
    }

    #[test]
    fn truncated_or_foreign_input_is_malformed() {
        let kp = generate_keypair();
        assert_eq!(decrypt(&kp.secret, b"short"), Err(Error::Malformed));
        assert_eq!(decrypt(&kp.secret, &[0u8; 100]), Err(Error::Malformed));
    }

    #[test]
    fn empty_reports_work_and_each_encryption_is_fresh() {
        let kp = generate_keypair();
        let (a, b) = (encrypt(&kp.public, b""), encrypt(&kp.public, b""));
        assert_ne!(a, b);
        assert_eq!(decrypt(&kp.secret, &a).unwrap(), b"");
    }

    #[test]
    fn hash_commits_to_the_exact_ciphertext() {
        let kp = generate_keypair();
        let a = encrypt(&kp.public, b"same text");
        let b = encrypt(&kp.public, b"same text");
        assert_eq!(report_hash(&a), report_hash(&a));
        assert_ne!(report_hash(&a), report_hash(&b));
    }

    #[test]
    fn pinned_vector() {
        // Guards against accidental format changes.
        let kp = keypair_from_secret([7; 32]);
        let blob = encrypt_with(&kp.public, b"hello", [9; 32], [1; 12]);
        assert_eq!(blob.len(), HEADER + 5 + 16);
        assert_eq!(decrypt(&kp.secret, &blob).unwrap(), b"hello");
        assert_eq!(
            blob[..6].iter().chain(&blob[38..50]).copied().collect::<Vec<u8>>(),
            [b"BPRPT1".as_slice(), &[1; 12]].concat()
        );
    }
}

#[cfg(test)]
mod vector {
    use super::*;
    /// The same vector is decrypted by the web app (web/scripts/test-report.ts).
    #[test]
    fn web_vector() {
        let kp = keypair_from_secret([7; 32]);
        let blob = encrypt_with(&kp.public, b"withdraw() skips require_auth", [9; 32], [1; 12]);
        assert_eq!(hex_of(&blob), include_str!("../../../web/scripts/report-vector.hex").trim(), "regenerate with: cargo test -p report print_vector -- --nocapture");
    }
    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    #[test]
    #[ignore]
    fn print_vector() {
        let kp = keypair_from_secret([7; 32]);
        println!("{}", hex_of(&encrypt_with(&kp.public, b"withdraw() skips require_auth", [9; 32], [1; 12])));
    }
}
