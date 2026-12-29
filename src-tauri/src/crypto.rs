use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CredoraError, Result};

pub const ENVELOPE_VERSION: u32 = 1;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

// OWASP-aligned Argon2id defaults for interactive desktop unlock.
pub const DEFAULT_MEMORY_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 4;

const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars, no ambiguous 0/O/1/I
const RECOVERY_BYTES: usize = 32; // 256 bits of CSPRNG entropy

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

impl KdfParams {
    pub fn new_default() -> Self {
        Self::new_with(DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM)
    }

    pub fn new_with(memory_kib: u32, iterations: u32, parallelism: u32) -> Self {
        let salt = random_bytes::<SALT_LEN>();
        Self {
            algorithm: "argon2id".to_string(),
            version: 0x13,
            memory_kib,
            iterations,
            parallelism,
            salt_b64: B64.encode(salt),
        }
    }

    pub fn decode_salt(&self) -> Result<Vec<u8>> {
        if self.algorithm != "argon2id" {
            return Err(CredoraError::InvalidBackup(format!(
                "Unsupported KDF algorithm: {}",
                self.algorithm
            )));
        }
        let salt = B64
            .decode(&self.salt_b64)
            .map_err(|_| CredoraError::Crypto)?;
        if salt.len() < 8 {
            return Err(CredoraError::Crypto);
        }
        Ok(salt)
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedEnvelope {
    pub version: u32,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn generate_vault_key() -> VaultKey {
    VaultKey::from_bytes(random_bytes::<KEY_LEN>())
}

/// Generates a human-friendly, offline 256-bit recovery key grouped in 4-char blocks.
/// Each char represents 5 bits from a 32-char unambiguous alphabet (52 chars = 260 bits >= 256).
pub fn generate_recovery_key() -> Zeroizing<String> {
    let raw = random_bytes::<RECOVERY_BYTES>();
    // Encode 256 bits as 52 base32 chars using a simple bit accumulator.
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut chars = String::with_capacity(52 + 12);
    let mut count = 0;
    for byte in raw {
        acc = (acc << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            if count > 0 && count % 4 == 0 {
                chars.push('-');
            }
            chars.push(RECOVERY_ALPHABET[idx] as char);
            count += 1;
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        if count > 0 && count % 4 == 0 {
            chars.push('-');
        }
        chars.push(RECOVERY_ALPHABET[idx] as char);
    }
    Zeroizing::new(chars)
}

pub fn normalize_recovery_key(input: &str) -> Zeroizing<String> {
    let normalized: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    Zeroizing::new(normalized)
}

pub fn derive_key(secret: &[u8], kdf: &KdfParams) -> Result<VaultKey> {
    let salt = kdf.decode_salt()?;
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(KEY_LEN))
        .map_err(|_| CredoraError::Crypto)?;
    let version = match kdf.version {
        0x10 => Version::V0x10,
        _ => Version::V0x13,
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, version, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(secret, &salt, &mut *out)
        .map_err(|_| CredoraError::Crypto)?;
    Ok(VaultKey::from_bytes(*out))
}

pub fn aad_for(domain: &str, vault_id: &str, item_id: Option<&str>) -> Vec<u8> {
    match item_id {
        Some(id) => format!("credora:v{ENVELOPE_VERSION}:{domain}:{vault_id}:{id}").into_bytes(),
        None => format!("credora:v{ENVELOPE_VERSION}:{domain}:{vault_id}").into_bytes(),
    }
}

pub fn encrypt(key: &VaultKey, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedEnvelope> {
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CredoraError::Crypto)?;
    Ok(EncryptedEnvelope {
        version: ENVELOPE_VERSION,
        nonce: nonce_bytes,
        ciphertext,
    })
}

pub fn decrypt(key: &VaultKey, envelope: &EncryptedEnvelope, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(CredoraError::Crypto);
    }
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::from_slice(&envelope.nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: envelope.ciphertext.as_slice(),
                aad,
            },
        )
        .map_err(|_| CredoraError::Crypto)?;
    Ok(Zeroizing::new(plaintext))
}

pub fn wrap_vault_key(kek: &VaultKey, vek: &VaultKey, domain: &str, vault_id: &str) -> Result<EncryptedEnvelope> {
    let aad = aad_for(domain, vault_id, None);
    encrypt(kek, vek.as_bytes(), &aad)
}

pub fn unwrap_vault_key(
    kek: &VaultKey,
    envelope: &EncryptedEnvelope,
    domain: &str,
    vault_id: &str,
) -> Result<VaultKey> {
    let aad = aad_for(domain, vault_id, None);
    let bytes = decrypt(kek, envelope, &aad)?;
    if bytes.len() != KEY_LEN {
        return Err(CredoraError::Crypto);
    }
    let mut key_bytes = [0u8; KEY_LEN];
    key_bytes.copy_from_slice(&bytes);
    let vek = VaultKey::from_bytes(key_bytes);
    key_bytes.zeroize();
    Ok(vek)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn b64_decode(encoded: &str) -> Result<Vec<u8>> {
    B64.decode(encoded).map_err(|_| CredoraError::Crypto)
}

pub fn nonce_from_slice(slice: &[u8]) -> Result<[u8; NONCE_LEN]> {
    if slice.len() != NONCE_LEN {
        return Err(CredoraError::Crypto);
    }
    let mut arr = [0u8; NONCE_LEN];
    arr.copy_from_slice(slice);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfParams {
        KdfParams::new_with(8_192, 1, 1)
    }

    #[test]
    fn roundtrip_encrypt_decrypt_and_aad_binding() {
        let key = generate_vault_key();
        let aad = aad_for("record", "vault-1", Some("rec-1"));
        let env = encrypt(&key, b"super-secret-token", &aad).unwrap();

        let dec = decrypt(&key, &env, &aad).unwrap();
        assert_eq!(dec.as_slice(), b"super-secret-token");

        // Wrong AAD must fail authentication.
        let wrong_aad = aad_for("record", "vault-1", Some("rec-2"));
        assert!(decrypt(&key, &env, &wrong_aad).is_err());

        // Tampered ciphertext must fail authentication.
        let mut tampered = env.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(decrypt(&key, &tampered, &aad).is_err());
    }

    #[test]
    fn unique_nonce_per_encryption() {
        let key = generate_vault_key();
        let aad = aad_for("record", "vault-1", Some("rec-1"));
        let e1 = encrypt(&key, b"same", &aad).unwrap();
        let e2 = encrypt(&key, b"same", &aad).unwrap();
        assert_ne!(e1.nonce, e2.nonce);
        assert_ne!(e1.ciphertext, e2.ciphertext);
    }

    #[test]
    fn envelope_wrap_and_unwrap_with_argon2id() {
        let kdf = test_kdf();
        let kek = derive_key(b"correct horse battery staple", &kdf).unwrap();
        let wrong_kek = derive_key(b"wrong password", &kdf).unwrap();
        let vek = generate_vault_key();

        let wrapped = wrap_vault_key(&kek, &vek, "kek-wrap", "v-1").unwrap();
        let unwrapped = unwrap_vault_key(&kek, &wrapped, "kek-wrap", "v-1").unwrap();
        assert_eq!(vek.as_bytes(), unwrapped.as_bytes());
        assert!(unwrap_vault_key(&wrong_kek, &wrapped, "kek-wrap", "v-1").is_err());
    }

    #[test]
    fn recovery_key_normalization_matches() {
        let rk = generate_recovery_key();
        let n1 = normalize_recovery_key(&rk);
        let n2 = normalize_recovery_key(&rk.to_lowercase().replace('-', "  "));
        assert_eq!(*n1, *n2);
        assert!(n1.len() >= 52);
    }
}
