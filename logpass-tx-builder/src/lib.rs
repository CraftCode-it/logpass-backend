//! Transaction builder for the LogPass blockchain node.
//!
//! Implements binary serialization compatible with the LogPass C++ node,
//! including Ed25519 signing with the `LOGPASS SIGNED TRANSACTION:\n` prefix.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

const SIGNATURE_PREFIX: &[u8] = b"LOGPASS SIGNED TRANSACTION:\n";

const MULTI_SIG_TYPE_USER_ED25519: u8 = 0x11; // USER(0x10) | ED25519(0x01)

pub const TX_TYPE_STORAGE_CREATE_PREFIX: u8 = 0x50;
pub const TX_TYPE_STORAGE_ADD_ENTRY: u8 = 0x55;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("signing failed: {0}")]
    Signing(String),
    #[error("invalid prefix name: must be 4-16 chars, uppercase A-Z and digits 0-9")]
    InvalidPrefixName,
    #[error("string too long for uint8 length prefix (max 255 bytes)")]
    StringTooLong,
}

pub type Result<T> = std::result::Result<T, Error>;

/// 32-byte UserId = SHA-256(LogPass PublicKey).
/// LogPass PublicKey = [0x01] + raw_ed25519_pubkey (33 bytes total).
pub fn compute_user_id(verifying_key: &VerifyingKey) -> [u8; 32] {
    let mut logpass_pubkey = [0u8; 33];
    logpass_pubkey[0] = 0x01;
    logpass_pubkey[1..].copy_from_slice(verifying_key.as_bytes());
    Sha256::digest(logpass_pubkey).into()
}

fn serialize_string_u8(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    if bytes.len() > 255 {
        return Err(Error::StringTooLong);
    }
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    Ok(())
}

fn serialize_string_u16(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn build_tx_header(tx_type: u8, block_id: u32, pricing: i16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(7);
    buf.push(tx_type);
    buf.extend_from_slice(&block_id.to_le_bytes());
    buf.extend_from_slice(&pricing.to_le_bytes());
    buf
}

fn sign_and_append_multisig(
    tx_body: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>> {
    let verifying_key = signing_key.verifying_key();
    let raw_pubkey = verifying_key.as_bytes();
    let user_id = compute_user_id(&verifying_key);
    let tx_hash = Sha256::digest(tx_body);

    // Build signing payload: hash + type + raw_pubkey + userId + empty_map(0x00)
    let mut sign_payload = Vec::with_capacity(32 + 1 + 32 + 32 + 1);
    sign_payload.extend_from_slice(&tx_hash);
    sign_payload.push(MULTI_SIG_TYPE_USER_ED25519);
    sign_payload.extend_from_slice(raw_pubkey);
    sign_payload.extend_from_slice(&user_id);
    sign_payload.push(0x00); // empty additional signatures map

    let mut to_sign = Vec::with_capacity(SIGNATURE_PREFIX.len() + sign_payload.len());
    to_sign.extend_from_slice(SIGNATURE_PREFIX);
    to_sign.extend_from_slice(&sign_payload);

    let signature = signing_key.sign(&to_sign);

    // Assemble: tx_body + MultiSignatures
    let mut full_tx = Vec::with_capacity(tx_body.len() + 130);
    full_tx.extend_from_slice(tx_body);
    full_tx.push(MULTI_SIG_TYPE_USER_ED25519);
    full_tx.extend_from_slice(raw_pubkey);
    full_tx.extend_from_slice(&user_id);
    full_tx.push(0x00); // empty map
    full_tx.extend_from_slice(&signature.to_bytes());

    Ok(full_tx)
}

/// Build a signed `StorageCreatePrefix` transaction.
///
/// Prefix names must be 4-16 chars, uppercase A-Z and digits 0-9 only.
/// Uses uint8_t string length prefix per the C++ node's serialization.
pub fn build_create_prefix_tx(
    block_id: u32,
    pricing: i16,
    prefix_name: &str,
    signing_key: &SigningKey,
) -> Result<Vec<u8>> {
    if !is_valid_prefix_name(prefix_name) {
        return Err(Error::InvalidPrefixName);
    }

    let mut tx_body = build_tx_header(TX_TYPE_STORAGE_CREATE_PREFIX, block_id, pricing);
    serialize_string_u8(&mut tx_body, prefix_name)?;

    sign_and_append_multisig(&tx_body, signing_key)
}

/// Build a signed `StorageAddEntry` transaction.
///
/// Per the C++ source (`add_entry.cpp`):
///   prefix: `serialize<uint8_t>` — 1-byte length prefix
///   key:    `serialize<uint8_t>` — 1-byte length prefix
///   value:  `serialize<uint16_t>` — 2-byte length prefix
pub fn build_add_entry_tx(
    block_id: u32,
    pricing: i16,
    prefix: &str,
    key: &str,
    value: &str,
    signing_key: &SigningKey,
) -> Result<Vec<u8>> {
    let mut tx_body = build_tx_header(TX_TYPE_STORAGE_ADD_ENTRY, block_id, pricing);
    serialize_string_u8(&mut tx_body, prefix)?;
    serialize_string_u8(&mut tx_body, key)?;
    serialize_string_u16(&mut tx_body, value);

    sign_and_append_multisig(&tx_body, signing_key)
}

fn is_valid_prefix_name(name: &str) -> bool {
    let len = name.len();
    if !(4..=16).contains(&len) {
        return false;
    }
    name.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_key() -> SigningKey {
        let secret = [42u8; 32];
        SigningKey::from_bytes(&secret)
    }

    #[test]
    fn test_valid_prefix_names() {
        assert!(is_valid_prefix_name("ABCD"));
        assert!(is_valid_prefix_name("TEST123"));
        assert!(is_valid_prefix_name("LOGPASSVC"));
        assert!(is_valid_prefix_name("A1B2C3D4E5F6G7H8")); // 16 chars
    }

    #[test]
    fn test_invalid_prefix_names() {
        assert!(!is_valid_prefix_name("abc")); // too short + lowercase
        assert!(!is_valid_prefix_name("AB")); // too short
        assert!(!is_valid_prefix_name("logpass_vc")); // lowercase + underscore
        assert!(!is_valid_prefix_name("A1B2C3D4E5F6G7H8X")); // 17 chars
    }

    #[test]
    fn test_compute_user_id() {
        let key = test_key();
        let uid = compute_user_id(&key.verifying_key());
        assert_eq!(uid.len(), 32);
        assert_ne!(uid, [0u8; 32]);
    }

    #[test]
    fn test_build_create_prefix_tx() {
        let key = test_key();
        let tx = build_create_prefix_tx(100, -1, "LOGPASSVC", &key).unwrap();
        // type(1) + blockId(4) + pricing(2) + len(1) + "LOGPASSVC"(9) + multisig(130)
        assert_eq!(tx.len(), 1 + 4 + 2 + 1 + 9 + 130);
        assert_eq!(tx[0], TX_TYPE_STORAGE_CREATE_PREFIX);
    }

    #[test]
    fn test_build_add_entry_tx() {
        let key = test_key();
        let tx = build_add_entry_tx(100, -1, "LOGPASSVC", "key1", "value1", &key).unwrap();
        // type(1) + blockId(4) + pricing(2)
        // + u8(1)+"LOGPASSVC"(9) + u8(1)+"key1"(4) + u16(2)+"value1"(6)
        // + multisig(130)
        assert_eq!(tx.len(), 1 + 4 + 2 + 1 + 9 + 1 + 4 + 2 + 6 + 130);
        assert_eq!(tx[0], TX_TYPE_STORAGE_ADD_ENTRY);
    }

    #[test]
    fn test_invalid_prefix_rejected() {
        let key = test_key();
        assert!(build_create_prefix_tx(100, -1, "bad", &key).is_err());
    }
}
