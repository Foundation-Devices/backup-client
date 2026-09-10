use std::{
    cell::RefCell,
    time::{SystemTime, UNIX_EPOCH},
};

use backup_client::{
    post_message, prepare_delete_backup, prepare_get_backup, prepare_post_backup, BackupResponse,
    CryptoProvider, Error, KeyPair, LibcruxProvider,
};
use libcrux_ml_dsa::ml_dsa_44;
use serde_json::json;

const TEST_SIGNATURE: [u8; 3] = [0xde, 0xad, 0xbe];
const TEST_PUBLIC_KEY: [u8; 3] = [0xca, 0xfe, 0x01];

#[derive(Default)]
struct TestKeyPair {
    signing_key: Vec<u8>,
    verification_key: Vec<u8>,
}

impl KeyPair for TestKeyPair {
    fn signing_key_bytes(&self) -> Vec<u8> {
        self.signing_key.clone()
    }

    fn verification_key_bytes(&self) -> Vec<u8> {
        self.verification_key.clone()
    }
}

#[derive(Default)]
struct TestCrypto {
    signed_messages: RefCell<Vec<Vec<u8>>>,
    fail_signing: bool,
}

impl TestCrypto {
    fn failing() -> Self {
        Self {
            fail_signing: true,
            ..Self::default()
        }
    }

    fn only_signed_message(&self) -> String {
        let messages = self.signed_messages.borrow();
        assert_eq!(messages.len(), 1);
        String::from_utf8(messages[0].clone()).expect("the request message should be UTF-8")
    }
}

impl CryptoProvider for TestCrypto {
    type KeyPair = TestKeyPair;

    fn generate_keypair(&self) -> Result<Self::KeyPair, Error> {
        Ok(TestKeyPair {
            signing_key: vec![0x01],
            verification_key: TEST_PUBLIC_KEY.to_vec(),
        })
    }

    fn keypair_from_bytes(
        &self,
        signing_key: &[u8],
        verification_key: &[u8],
    ) -> Result<Self::KeyPair, Error> {
        Ok(TestKeyPair {
            signing_key: signing_key.to_vec(),
            verification_key: verification_key.to_vec(),
        })
    }

    fn sign(&self, _keys: &Self::KeyPair, message: &[u8]) -> Result<Vec<u8>, Error> {
        if self.fail_signing {
            return Err(Error::Signing);
        }

        self.signed_messages.borrow_mut().push(message.to_vec());
        Ok(TEST_SIGNATURE.to_vec())
    }

    fn public_key_bytes(&self, _keys: &Self::KeyPair) -> Vec<u8> {
        TEST_PUBLIC_KEY.to_vec()
    }
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the test clock should be after the Unix epoch")
        .as_secs()
}

fn assert_current_timestamp(timestamp: u64, before: u64, after: u64) {
    assert!(
        (before..=after).contains(&timestamp),
        "timestamp {timestamp} should be between {before} and {after}"
    );
}

#[test]
fn prepares_post_backup_request_and_signs_the_protocol_message() {
    let crypto = TestCrypto::default();
    let keys = crypto.generate_keypair().unwrap();
    let hash = "a".repeat(64);
    let before = unix_time();

    let request = prepare_post_backup(&crypto, &keys, &hash, b"encrypted-backup").unwrap();

    let after = unix_time();
    assert_current_timestamp(request.timestamp, before, after);
    assert_eq!(
        crypto.only_signed_message(),
        post_message(&hash, request.timestamp, b"encrypted-backup")
    );
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        json!({
            "timestamp": request.timestamp,
            "hash": hash,
            "pubkey": "cafe01",
            "backup": hex::encode(b"encrypted-backup"),
            "client_signature_v2": "deadbe",
        })
    );
}

/// `backup-server` builds the same string. Drift between the two rejects every
/// upload, so both sides pin it.
#[test]
fn post_message_is_stable() {
    let message = post_message(&"ab".repeat(32), 1_700_000_000, b"payload");

    assert_eq!(
        message,
        "post2:abababababababababababababababababababababababababababababababab:1700000000:\
         239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5:7"
    );
}

#[test]
fn post_message_changes_with_the_payload() {
    let hash = "a".repeat(64);

    assert_ne!(
        post_message(&hash, 1, b"encrypted"),
        post_message(&hash, 1, b"3ncrypt3d")
    );
}

#[test]
fn prepares_get_backup_request_and_signs_the_protocol_message() {
    let crypto = TestCrypto::default();
    let keys = crypto.generate_keypair().unwrap();
    let before = unix_time();

    let request = prepare_get_backup(&crypto, &keys, "backup-key").unwrap();

    let after = unix_time();
    assert_current_timestamp(request.ts, before, after);
    assert_eq!(
        crypto.only_signed_message(),
        format!("get:backup-key:{}", request.ts)
    );
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        json!({
            "key": "backup-key",
            "ts": request.ts,
            "sig": "deadbe",
        })
    );
}

#[test]
fn prepares_delete_backup_request_and_signs_the_protocol_message() {
    let crypto = TestCrypto::default();
    let keys = crypto.generate_keypair().unwrap();
    let before = unix_time();

    let request = prepare_delete_backup(&crypto, &keys, "backup-key").unwrap();

    let after = unix_time();
    assert_current_timestamp(request.ts, before, after);
    assert_eq!(
        crypto.only_signed_message(),
        format!("delete:backup-key:{}", request.ts)
    );
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        json!({
            "key": "backup-key",
            "ts": request.ts,
            "sig": "deadbe",
        })
    );
}

#[test]
fn request_preparation_propagates_signing_errors() {
    let crypto = TestCrypto::failing();
    let keys = crypto.generate_keypair().unwrap();

    assert!(matches!(
        prepare_post_backup(&crypto, &keys, "hash", b"backup"),
        Err(Error::Signing)
    ));
    assert!(matches!(
        prepare_get_backup(&crypto, &keys, "key"),
        Err(Error::Signing)
    ));
    assert!(matches!(
        prepare_delete_backup(&crypto, &keys, "key"),
        Err(Error::Signing)
    ));
}

#[test]
fn deserializes_backup_response() {
    let response: BackupResponse =
        serde_json::from_str(r#"{"backup":"encrypted-backup"}"#).unwrap();

    assert_eq!(response.backup, "encrypted-backup");
}

#[test]
fn libcrux_keys_round_trip_and_restored_key_can_sign() {
    let crypto = LibcruxProvider;
    let original = crypto.generate_keypair().unwrap();
    let signing_key = original.signing_key_bytes();
    let verification_key = original.verification_key_bytes();

    assert_eq!(signing_key.len(), 2560);
    assert_eq!(verification_key.len(), 1312);

    let restored = crypto
        .keypair_from_bytes(&signing_key, &verification_key)
        .unwrap();
    assert_eq!(restored.signing_key_bytes(), signing_key);
    assert_eq!(restored.verification_key_bytes(), verification_key);

    let message = b"backup-client integration test";
    let signature: [u8; 2420] = crypto.sign(&restored, message).unwrap().try_into().unwrap();
    let signature = ml_dsa_44::MLDSA44Signature::new(signature);

    ml_dsa_44::verify(&restored.verification_key, message, b"", &signature).unwrap();
}

#[test]
fn libcrux_rejects_invalid_key_lengths() {
    let crypto = LibcruxProvider;

    assert!(matches!(
        crypto.keypair_from_bytes(&[0; 2559], &[0; 1312]),
        Err(Error::InvalidKey("signing key must be 2560 bytes"))
    ));
    assert!(matches!(
        crypto.keypair_from_bytes(&[0; 2560], &[0; 1311]),
        Err(Error::InvalidKey("verification key must be 1312 bytes"))
    ));
}
