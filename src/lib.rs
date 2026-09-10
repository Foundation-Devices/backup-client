mod crypto;
mod error;
mod types;

pub use crypto::{CryptoProvider, KeyPair, LibcruxKeyPair, LibcruxProvider};
pub use error::Error;
pub use types::*;

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// The bytes the server verifies. `backup-server` repeats them, so a change
/// here without a change there rejects every upload.
pub fn post_message(hash: &str, timestamp: u64, ciphertext: &[u8]) -> String {
    format!(
        "post2:{}:{}:{}:{}",
        hash,
        timestamp,
        hex::encode(Sha256::digest(ciphertext)),
        ciphertext.len()
    )
}

/// Prepare a [`BackupRequest`]. Takes the ciphertext rather than its hex, so
/// the signed digest cannot disagree with what the request carries.
pub fn prepare_post_backup<C: CryptoProvider>(
    crypto: &C,
    keys: &C::KeyPair,
    hash: &str,
    ciphertext: &[u8],
) -> Result<BackupRequest, Error> {
    let ts = now()?;
    let message = post_message(hash, ts, ciphertext);
    let sig = crypto.sign(keys, message.as_bytes())?;
    let pubkey = crypto.public_key_bytes(keys);

    Ok(BackupRequest {
        timestamp: ts,
        hash: hash.to_string(),
        pubkey: hex::encode(pubkey),
        backup: hex::encode(ciphertext),
        client_signature: None,
        client_signature_v2: Some(hex::encode(sig)),
    })
}

/// Prepare a signed [`GetBackupRequest`].
pub fn prepare_get_backup<C: CryptoProvider>(
    crypto: &C,
    keys: &C::KeyPair,
    key: &str,
) -> Result<GetBackupRequest, Error> {
    let ts = now()?;
    let message = format!("get:{}:{}", key, ts);
    let sig = crypto.sign(keys, message.as_bytes())?;

    Ok(GetBackupRequest {
        key: key.to_string(),
        ts,
        sig: hex::encode(sig),
    })
}

/// Prepare a signed [`DeleteBackupRequest`].
pub fn prepare_delete_backup<C: CryptoProvider>(
    crypto: &C,
    keys: &C::KeyPair,
    key: &str,
) -> Result<DeleteBackupRequest, Error> {
    let ts = now()?;
    let message = format!("delete:{}:{}", key, ts);
    let sig = crypto.sign(keys, message.as_bytes())?;

    Ok(DeleteBackupRequest {
        key: key.to_string(),
        ts,
        sig: hex::encode(sig),
    })
}

fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Clock)
}
