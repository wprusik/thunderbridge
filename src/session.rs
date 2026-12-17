//! One authenticated Proton session and refresh chain per listening account.
use std::sync::Arc;

use crate::proton::Client;
use crate::proton::crypto::{Keyring, PgpPassphrases};
use crate::proton::mail::Address;
use crate::store::{self, CachedSession, SessionKey};

pub struct Session {
    pub client: Client,
    pub keyring: Keyring,
    pub addresses: Vec<Address>,
}

#[derive(Default)]
pub struct SessionSlot {
    active: tokio::sync::Mutex<Option<(Arc<SessionKey>, Arc<Session>)>>,
}

impl SessionSlot {
    pub async fn open(&self, username: &str, password: &str) -> anyhow::Result<Arc<Session>> {
        let mut active = self.active.lock().await;
        // A cached session never bypasses verification against the stored bridge password.
        let (cached, key) = store::load(username, password)?;
        if let Some((existing_key, session)) = active.as_ref()
            && **existing_key == *key
        {
            return Ok(Arc::clone(session));
        }

        let session = Arc::new(Session::open(username, cached, Arc::clone(&key)).await?);
        *active = Some((key, Arc::clone(&session)));
        Ok(session)
    }
}

impl Session {
    async fn open(
        username: &str,
        cached: CachedSession,
        key: Arc<SessionKey>,
    ) -> anyhow::Result<Self> {
        let client = Client::new()?;
        client.set_session(cached.uid.clone(), cached.access_token.clone());
        client.set_refresh_token(cached.refresh_token.clone());

        let persist_user = username.to_string();
        let persist_key = Arc::clone(&key);
        client.set_persist(move |uid, access, refresh| {
            store::rotate(&persist_user, &persist_key, uid, access, refresh)
                .map_err(|_| crate::proton::client::ApiError::Other("could not update the stored session".into()))
        });

        let user = client.get_current_user().await?;
        let addresses = client.list_addresses().await?;
        let keyring = if let Some(password) = &cached.mailbox_password {
            let salts = crate::proton::mail::key_salts_from_value(&cached.key_salts)?;
            let passphrases = PgpPassphrases::from_mailbox_password(&salts, password)?;
            let keys = Keyring::unlock(&user, &addresses, &passphrases)?;
            store::migrate_unlock(username, &key, passphrases)?;
            keys
        } else {
            Keyring::unlock(&user, &addresses, &cached.key_passphrases)?
        };
        Ok(Self { client, keyring, addresses })
    }
}
