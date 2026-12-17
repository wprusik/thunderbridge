//! Persistent IMAP UID mapping. Proton message IDs (strings) are mapped to the
//! increasing integer UIDs IMAP expects, per folder and STABLE across reconnects, so
//! Thunderbird doesn't re-download messages over and over.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::state;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct FolderUids {
    /// Highest UID assigned in this folder.
    pub next: u32,
    /// ProtonMsgID → UID.
    pub map: HashMap<String, u32>,
    /// Stable UIDVALIDITY for the folder (assigned when first seen).
    pub uidvalidity: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct UidStore {
    /// labelID → folder UID state.
    pub folders: HashMap<String, FolderUids>,
}

impl UidStore {
    pub fn load(account: Option<&str>) -> anyhow::Result<Self> {
        let dir = state::dir()?;
        if let Some(account) = account {
            let maps = read_account_maps(&dir.join("account-uids.json"))?;
            return Ok(maps.into_iter().find(|(name, _)| name == account)
                .map(|(_, map)| map).unwrap_or_default());
        }
        read_optional(&dir.join("uidmap.json"))
    }

    pub fn save(&self, account: Option<&str>) -> anyhow::Result<()> {
        let dir = state::dir()?;
        let _lock = state::lock(&dir.join("uidmap.lock"))?;
        if let Some(account) = account {
            let path = dir.join("account-uids.json");
            let maps = read_account_maps(&path)?;
            let mut updated: HashMap<&str, &Self> = maps.iter()
                .map(|(name, map)| (name.as_str(), map)).collect();
            updated.insert(account, self);
            return Ok(state::write(&path, &serde_json::to_vec(&updated)?)?);
        }
        Ok(state::write(&dir.join("uidmap.json"), &serde_json::to_vec(self)?)?)
    }

    /// Returns a folder's UIDVALIDITY (deterministically assigned on first call).
    pub fn uidvalidity(&mut self, label: &str) -> u32 {
        let f = self.folders.entry(label.to_string()).or_default();
        if f.uidvalidity == 0 {
            f.uidvalidity = fnv1a(label).max(1);
        }
        f.uidvalidity
    }

    /// Persistent UID for a ProtonMsgID; assigns a new (increasing) one if absent.
    pub fn uid_for(&mut self, label: &str, msg_id: &str) -> u32 {
        let f = self.folders.entry(label.to_string()).or_default();
        if f.uidvalidity == 0 {
            f.uidvalidity = fnv1a(label).max(1);
        }
        if let Some(u) = f.map.get(msg_id) {
            return *u;
        }
        f.next += 1;
        let u = f.next;
        f.map.insert(msg_id.to_string(), u);
        u
    }

    pub fn uidnext(&self, label: &str) -> u32 {
        self.folders.get(label).map(|f| f.next + 1).unwrap_or(1)
    }
}

fn read_account_maps(path: &std::path::Path) -> anyhow::Result<HashMap<String, UidStore>> {
    read_optional(path)
}

fn read_optional<T: Default + serde::de::DeserializeOwned>(path: &std::path::Path) -> anyhow::Result<T> {
    match std::fs::read(path) {
        Ok(data) => Ok(serde_json::from_slice(&data)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e.into()),
    }
}

fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}
