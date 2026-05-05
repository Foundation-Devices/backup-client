mod crypto;
mod error;
mod types;

pub use crypto::{CryptoProvider, KeyPair, LibcruxKeyPair, LibcruxProvider};
pub use error::Error;
pub use types::*;

use std::time::{SystemTime, UNIX_EPOCH};

/// Prepare a [`BackupRequest`].
pub fn prepare_post_backup<C: CryptoProvider>(
    crypto: &C,
    keys: &C::KeyPair,
    hash: &str,
    backup_data: &str,
) -> Result<BackupRequest, Error> {
    let ts = now()?;
    let message = format!("post:{}:{}", hash, ts);
    let sig = crypto.sign(keys, message.as_bytes())?;
    let pubkey = crypto.public_key_bytes(keys);

    Ok(BackupRequest {
        timestamp: ts,
        hash: hash.to_string(),
        pubkey: hex::encode(pubkey),
        backup: backup_data.to_string(),
        client_signature: hex::encode(sig),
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
