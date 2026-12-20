#![forbid(unsafe_code)]

//! Hyper-optimized cryptography primitives (`std::crypto`):
//! - **BLAKE3**: SIMD AVX2/AVX-512 default hash, keyed MAC, and KDF.
//! - **SHA-256 & HMAC-SHA256**: Hardware-accelerated interop (JWT, AWS SigV4, TLS).
//! - **AEAD**: `ChaCha20-Poly1305` and `AES-256-GCM` authenticated encryption with AAD.
//! - **Ed25519**: Fast constant-time digital signatures.
//! - **OS CSPRNG**: Cryptographically secure random bytes via `ring::rand::SystemRandom`.

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, Ed25519KeyPair as RingEd25519, KeyPair};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("CSPRNG failure")]
    Rng,
    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("invalid nonce length: expected 12, got {0}")]
    InvalidNonceLength(usize),
    #[error("AEAD encryption failed")]
    AeadSeal,
    #[error("AEAD authentication/decryption failed")]
    AeadOpen,
    #[error("Ed25519 key generation or parsing failed")]
    Ed25519Key,
    #[error("Ed25519 signature verification failed")]
    Ed25519Verify,
    #[error("invalid hex string")]
    InvalidHex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    ChaCha20Poly1305,
    Aes256Gcm,
}

impl AeadAlgorithm {
    fn ring_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
            Self::Aes256Gcm => &aead::AES_256_GCM,
        }
    }
}

// ---------- BLAKE3 (Default Fast Hash / MAC / KDF) ----------

/// SIMD-accelerated BLAKE3 hash (32 bytes).
#[must_use]
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// BLAKE3 keyed MAC using a 32-byte key.
#[must_use]
pub fn blake3_keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// BLAKE3 domain-separated key derivation (32 bytes).
#[must_use]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

// ---------- SHA-256 & HMAC-SHA256 ----------

/// Hardware-accelerated SHA-256 digest (32 bytes).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// HMAC-SHA256 tag (32 bytes).
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time HMAC-SHA256 verification.
#[must_use]
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&signing_key, data, tag).is_ok()
}

// ---------- AEAD (ChaCha20-Poly1305 & AES-256-GCM) ----------

/// Authenticated encryption returning `ciphertext || 16-byte tag`.
pub fn aead_seal(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: key.len(),
        });
    }
    if nonce.len() != 12 {
        return Err(CryptoError::InvalidNonceLength(nonce.len()));
    }
    let unbound = UnboundKey::new(alg.ring_alg(), key).map_err(|_| CryptoError::AeadSeal)?;
    let sealing_key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;
    let mut buf = Vec::with_capacity(plaintext.len() + 16);
    buf.extend_from_slice(plaintext);
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| CryptoError::AeadSeal)?;
    Ok(buf)
}

/// Authenticated decryption verifying the 16-byte tag and AAD before returning plaintext.
pub fn aead_open(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: key.len(),
        });
    }
    if nonce.len() != 12 {
        return Err(CryptoError::InvalidNonceLength(nonce.len()));
    }
    let unbound = UnboundKey::new(alg.ring_alg(), key).map_err(|_| CryptoError::AeadOpen)?;
    let opening_key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;
    let mut buf = ciphertext_and_tag.to_vec();
    let plain_len = opening_key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| CryptoError::AeadOpen)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

// ---------- Ed25519 Digital Signatures ----------

pub struct Ed25519Key {
    inner: RingEd25519,
    pkcs8_der: Vec<u8>,
}

impl Ed25519Key {
    /// Generate a fresh Ed25519 key pair from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let doc = RingEd25519::generate_pkcs8(&rng).map_err(|_| CryptoError::Ed25519Key)?;
        let pkcs8_der = doc.as_ref().to_vec();
        let inner = RingEd25519::from_pkcs8(&pkcs8_der).map_err(|_| CryptoError::Ed25519Key)?;
        Ok(Self { inner, pkcs8_der })
    }

    /// Reconstruct an Ed25519 key pair from PKCS#8 DER bytes.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, CryptoError> {
        let inner = RingEd25519::from_pkcs8(der).map_err(|_| CryptoError::Ed25519Key)?;
        Ok(Self {
            inner,
            pkcs8_der: der.to_vec(),
        })
    }

    #[must_use]
    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8_der
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.inner.public_key().as_ref());
        out
    }

    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.inner.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }
}

/// Verify an Ed25519 signature against a 32-byte public key.
pub fn ed25519_verify(
    public_key: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), CryptoError> {
    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
    verifier
        .verify(message, signature_bytes)
        .map_err(|_| CryptoError::Ed25519Verify)
}

// ---------- OS CSPRNG ----------

pub fn csprng_fill(dest: &mut [u8]) -> Result<(), CryptoError> {
    SystemRandom::new().fill(dest).map_err(|_| CryptoError::Rng)
}

pub fn csprng_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut out = vec![0u8; len];
    csprng_fill(&mut out)?;
    Ok(out)
}

pub fn csprng_u64() -> Result<u64, CryptoError> {
    let mut buf = [0u8; 8];
    csprng_fill(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

// ---------- Fast Lowercase Hex Helpers ----------

#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(CryptoError::InvalidHex);
    }
    let nibble = |c: u8| -> Result<u8, CryptoError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(CryptoError::InvalidHex),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = nibble(chunk[0])?;
        let lo = nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_hmac_vectors() {
        let b3 = hex_encode(&blake3_hash(b"tektite"));
        assert_eq!(b3.len(), 64);
        let derived = blake3_derive_key("tektite.session.v1", b"master-secret");
        assert_eq!(blake3_keyed_hash(&derived, b"msg").len(), 32);

        // Known NIST SHA-256("") vector
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let tag = hmac_sha256(b"secret-key", b"payload");
        assert!(hmac_sha256_verify(b"secret-key", b"payload", &tag));
        assert!(!hmac_sha256_verify(b"secret-key", b"tampered", &tag));
    }

    #[test]
    fn aead_chacha20_and_aes_gcm_roundtrip_and_tamper_reject() {
        let key = blake3_derive_key("tektite.aead.test", b"seed");
        let nonce = [7u8; 12];
        let aad = b"header:v1";
        let pt = b"confidential columnar telemetry payload";

        for alg in [AeadAlgorithm::ChaCha20Poly1305, AeadAlgorithm::Aes256Gcm] {
            let mut ct = aead_seal(alg, &key, &nonce, aad, pt).expect("seal");
            assert_eq!(ct.len(), pt.len() + 16);
            let opened = aead_open(alg, &key, &nonce, aad, &ct).expect("open");
            assert_eq!(opened, pt);

            // Wrong AAD fails authentication
            assert!(aead_open(alg, &key, &nonce, b"wrong-aad", &ct).is_err());
            // Flipped ciphertext bit fails authentication
            ct[0] ^= 0x01;
            assert!(aead_open(alg, &key, &nonce, aad, &ct).is_err());
        }
    }

    #[test]
    fn ed25519_and_csprng_work() {
        let kp = Ed25519Key::generate().expect("keygen");
        let pubkey = kp.public_key_bytes();
        let msg = b"tektite signed manifest v1";
        let sig = kp.sign(msg);
        ed25519_verify(&pubkey, msg, &sig).expect("verify");
        assert!(ed25519_verify(&pubkey, b"tampered", &sig).is_err());

        let kp2 = Ed25519Key::from_pkcs8(kp.pkcs8_bytes()).expect("from_pkcs8");
        assert_eq!(kp2.public_key_bytes(), pubkey);

        let r1 = csprng_bytes(32).expect("rng1");
        let r2 = csprng_bytes(32).expect("rng2");
        assert_ne!(r1, r2);
        assert_eq!(hex_decode(&hex_encode(&r1)).expect("hex"), r1);
    }
}
