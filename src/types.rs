use serde::{Deserialize, Serialize};

/// Request body for `POST /backup`.
#[derive(Serialize)]
pub struct BackupRequest {
    pub timestamp: u64,
    /// 64-char hex backup identifier.
    pub hash: String,
    /// Hex-encoded ML-DSA-44 public key.
    pub pubkey: String,
    /// Encrypted backup payload.
    pub backup: String,
    /// Hex-encoded ML-DSA-44 client signature.
    pub client_signature: String,
}

/// Prepared request for `GET /backup`.
#[derive(Serialize)]
pub struct GetBackupRequest {
    pub key: String,
    pub ts: u64,
    pub sig: String,
}

/// Prepared request for `DELETE /backup`.
#[derive(Serialize)]
pub struct DeleteBackupRequest {
    pub key: String,
    pub ts: u64,
    pub sig: String,
}

/// Response from `GET /backup`.
#[derive(Deserialize)]
pub struct BackupResponse {
    pub backup: String,
}
