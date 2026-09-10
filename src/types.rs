use serde::{Deserialize, Serialize};

/// Request body for `POST /backup`. The server takes exactly one signature.
#[derive(Serialize)]
pub struct BackupRequest {
    pub timestamp: u64,
    /// 64-char hex backup identifier.
    pub hash: String,
    /// Hex-encoded ML-DSA-44 public key.
    pub pubkey: String,
    /// Encrypted backup payload, hex-encoded.
    pub backup: String,
    /// Signature over `post:{hash}:{timestamp}`, which leaves `backup` free.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_signature: Option<String>,
    /// Signature over the message that also covers `backup`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_signature_v2: Option<String>,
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
