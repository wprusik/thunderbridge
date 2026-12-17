//! Session credentials encrypted at rest under the individual bridge password.
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::proton::auth::Auth;
use crate::proton::crypto::PgpPassphrases;
use crate::state;

const NONCE_LEN: usize = 24;
const SESSION_LIMIT: u64 = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("session store I/O error")]
    Io(#[from] std::io::Error),
    #[error("session store is invalid")]
    Json(#[from] serde_json::Error),
    #[error("invalid bridge password")]
    BadPassword,
    #[error("could not seal or open session")]
    Crypto,
    #[error("account session is unavailable")]
    NotFound,
}

/// Only mail access material is kept; older records' unused login password is ignored.
#[derive(Serialize, Deserialize)]
pub struct CachedSession {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_password: Option<String>,
    #[serde(default, skip_serializing_if = "PgpPassphrases::is_empty")]
    pub key_passphrases: PgpPassphrases,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub key_salts: serde_json::Value,
}

impl CachedSession {
    pub fn from_auth(auth: &Auth, key_passphrases: PgpPassphrases) -> Self {
        Self {
            uid: auth.uid.clone(),
            access_token: auth.access_token.clone(),
            refresh_token: auth.refresh_token.clone(),
            mailbox_password: None,
            key_passphrases,
            key_salts: serde_json::Value::Null,
        }
    }
}

impl Drop for CachedSession {
    fn drop(&mut self) {
        self.uid.zeroize();
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.mailbox_password.zeroize();
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct SessionKey([u8; 32]);

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SessionKey {
    fn from_password(password: &str) -> Result<Self, StoreError> {
        let bytes = Zeroizing::new(B64.decode(password.trim()).map_err(|_| StoreError::BadPassword)?);
        Ok(Self(bytes.as_slice().try_into().map_err(|_| StoreError::BadPassword)?))
    }

    fn from_random() -> Result<Self, StoreError> {
        let mut key = Self([0; 32]);
        getrandom::fill(&mut key.0).map_err(|_| StoreError::Crypto)?;
        Ok(key)
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, StoreError> {
        XChaCha20Poly1305::new_from_slice(&self.0).map_err(|_| StoreError::Crypto)
    }
}

fn read_all(path: &Path) -> Result<HashMap<String, String>, StoreError> {
    use std::io::Read;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::new();
    file.take(SESSION_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > SESSION_LIMIT {
        return Err(std::io::Error::other("session store is too large").into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn encode(session: &CachedSession, key: &SessionKey) -> Result<String, StoreError> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| StoreError::Crypto)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(session)?);
    let ciphertext = key.cipher()?.encrypt(
        &XNonce::try_from(nonce.as_slice()).map_err(|_| StoreError::Crypto)?,
        plaintext.as_slice(),
    ).map_err(|_| StoreError::Crypto)?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&ciphertext);
    Ok(B64.encode(blob))
}

fn decode(blob: &str, key: &SessionKey) -> Result<CachedSession, StoreError> {
    let blob = B64.decode(blob).map_err(|_| StoreError::Crypto)?;
    let (nonce, ciphertext) = blob.split_at_checked(NONCE_LEN).ok_or(StoreError::Crypto)?;
    let plaintext = Zeroizing::new(key.cipher()?.decrypt(
        &XNonce::try_from(nonce).map_err(|_| StoreError::Crypto)?,
        ciphertext,
    ).map_err(|_| StoreError::Crypto)?);
    Ok(serde_json::from_slice(&plaintext)?)
}

fn edit<T>(
    action: impl FnOnce(&mut HashMap<String, String>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let dir = state::dir()?;
    let _lock = state::lock(&dir.join("sessions.lock"))?;
    let path = dir.join("sessions.json");
    let mut map = read_all(&path)?;
    let result = action(&mut map)?;
    state::write(&path, &serde_json::to_vec_pretty(&map)?)?;
    Ok(result)
}

pub fn encrypt_and_save(username: &str, session: &CachedSession) -> Result<String, StoreError> {
    let key = SessionKey::from_random()?;
    let blob = encode(session, &key)?;
    edit(|map| {
        map.insert(username.to_string(), blob);
        Ok(())
    })?;
    Ok(B64.encode(key.0))
}

pub(crate) fn load(
    username: &str,
    bridge_password: &str,
) -> Result<(CachedSession, Arc<SessionKey>), StoreError> {
    let key = SessionKey::from_password(bridge_password)?;
    let map = read_all(&state::dir()?.join("sessions.json"))?;
    let blob = map.get(username).ok_or(StoreError::NotFound)?;
    Ok((decode(blob, &key)?, Arc::new(key)))
}

pub(crate) fn rotate(
    username: &str,
    key: &SessionKey,
    uid: &str,
    access: &str,
    refresh: &str,
) -> Result<(), StoreError> {
    edit(|map| {
        let blob = map.get_mut(username).ok_or(StoreError::NotFound)?;
        // An old worker must never recreate a removed session or overwrite a new login.
        let mut session = decode(blob, key)?;
        session.uid = uid.to_string();
        session.access_token = access.to_string();
        if !refresh.is_empty() {
            session.refresh_token = refresh.to_string();
        }
        *blob = encode(&session, key)?;
        Ok(())
    })
}

pub(crate) fn migrate_unlock(
    username: &str,
    key: &SessionKey,
    passphrases: PgpPassphrases,
) -> Result<(), StoreError> {
    edit(|map| {
        let blob = map.get_mut(username).ok_or(StoreError::NotFound)?;
        let mut session = decode(blob, key)?;
        session.mailbox_password.zeroize();
        session.mailbox_password = None;
        session.key_salts = serde_json::Value::Null;
        session.key_passphrases = passphrases;
        *blob = encode(&session, key)?;
        Ok(())
    })
}

pub fn list_usernames() -> Result<Vec<String>, StoreError> {
    let mut users: Vec<String> = read_all(&state::dir()?.join("sessions.json"))?.into_keys().collect();
    users.sort_unstable();
    Ok(users)
}

pub fn remove(username: &str) -> Result<bool, StoreError> {
    edit(|map| Ok(map.remove(username).is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_sessions_reject_the_wrong_password() {
        let key = SessionKey::from_random().unwrap();
        let other = SessionKey::from_random().unwrap();
        let session = CachedSession {
            uid: "example".into(),
            access_token: "access".into(),
            refresh_token: "refresh".into(),
            mailbox_password: Some("mail".into()),
            key_passphrases: PgpPassphrases::default(),
            key_salts: serde_json::json!([]),
        };
        let blob = encode(&session, &key).unwrap();
        assert!(decode(&blob, &other).is_err());
        assert_eq!(decode(&blob, &key).unwrap().mailbox_password.as_deref(), Some("mail"));
    }

    #[test]
    fn legacy_session_does_not_reserialize_unused_login_credentials() {
        let legacy = serde_json::json!({
            "uid": "uid", "access_token": "access", "refresh_token": "refresh",
            "mailbox_password": "mail", "login_password": "old-password",
            "password_mode": 2, "key_salts": []
        });
        let parsed: CachedSession = serde_json::from_value(legacy).unwrap();
        let rewritten = serde_json::to_value(parsed).unwrap();
        assert!(rewritten.get("login_password").is_none());
        assert_eq!(rewritten["mailbox_password"], "mail");
    }

    #[test]
    fn new_session_keeps_only_derived_unlock_material() {
        let passphrases = serde_json::from_value(serde_json::json!({"key-id": "derived"})).unwrap();
        let auth: Auth = serde_json::from_value(serde_json::json!({
            "UID": "uid", "AccessToken": "token", "RefreshToken": "refresh"
        })).unwrap();
        let saved = serde_json::to_value(CachedSession::from_auth(&auth, passphrases)).unwrap();
        assert!(saved.get("login_password").is_none());
        assert!(saved.get("mailbox_password").is_none());
        assert_eq!(saved["key_passphrases"]["key-id"], "derived");
    }
}
