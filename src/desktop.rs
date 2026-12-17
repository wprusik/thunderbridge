use std::collections::HashSet;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::proton::{Client, client::{ApiError, HumanVerification, HvHeaders}, humanverify};
use crate::proton::crypto::{Keyring, PgpPassphrases};
use crate::session::SessionSlot;
use crate::{imap, smtp, state, store, tls, transport};

const ACCOUNT_LIMIT: usize = 32;
const MAX_INPUT: u64 = 128 * 1024;

#[derive(Deserialize)]
struct Configuration {
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    username: String,
    imap_port: u16,
    smtp_port: u16,
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(default = "enabled")]
    use_tls: bool,
}

fn enabled() -> bool { true }

fn validate_username(username: &str) -> anyhow::Result<()> {
    ensure!(
        !username.is_empty() && username.len() <= 254
            && !username.chars().any(|c| c.is_control() || c.is_whitespace()),
        "Invalid Proton username."
    );
    Ok(())
}

impl Configuration {
    fn validate(self) -> anyhow::Result<Vec<Account>> {
        ensure!(self.accounts.len() <= ACCOUNT_LIMIT, "Account limit exceeded.");
        let mut names = HashSet::new();
        let mut ports = HashSet::new();
        let mut active = Vec::new();
        for account in self.accounts {
            validate_username(&account.username)?;
            ensure!(names.insert(account.username.to_lowercase()), "Duplicate Proton username.");
            if account.enabled {
                ensure!(
                    account.imap_port != 0 && account.smtp_port != 0
                        && ports.insert(account.imap_port) && ports.insert(account.smtp_port),
                    "Enabled accounts require distinct IMAP and SMTP ports."
                );
                active.push(account);
            }
        }
        ensure!(!active.is_empty(), "Enable at least one Proton account before starting the bridge.");
        Ok(active)
    }
}

pub fn emit(event: impl Serialize) -> anyhow::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &event)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn read_value() -> anyhow::Result<String> {
    #[derive(Deserialize)]
    struct Input { value: String }

    let mut buffer = Zeroizing::new(Vec::new());
    let read = io::stdin().lock().take(MAX_INPUT + 1).read_until(b'\n', &mut buffer)?;
    ensure!(read > 0, "Sign-in cancelled.");
    ensure!(read as u64 <= MAX_INPUT && buffer.ends_with(b"\n"), "Invalid sign-in input.");
    // PowerShell or other external clients may emit one UTF-8 BOM on the first frame.
    let bytes = buffer.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&buffer);
    let parsed: Input = serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("Invalid sign-in input."))?;
    Ok(parsed.value)
}

pub enum AuthUi {
    Console,
    Desktop(tokio::sync::mpsc::Receiver<anyhow::Result<String>>),
}

impl AuthUi {
    pub fn desktop() -> io::Result<Self> {
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        std::thread::Builder::new().name("thunderbridge-auth-input".into()).spawn(move || {
            loop {
                let value = read_value();
                let done = value.is_err();
                if sender.blocking_send(value).is_err() || done { break; }
            }
        })?;
        Ok(Self::Desktop(receiver))
    }

    async fn prompt(&mut self, event: Value, label: &str, secret: bool) -> anyhow::Result<String> {
        match self {
            Self::Console if secret => Ok(rpassword::prompt_password(label)?),
            Self::Console => prompt_console(label),
            Self::Desktop(receiver) => {
                emit(event)?;
                receiver.recv().await.context("Sign-in cancelled.")?
            }
        }
    }

    async fn verify(&mut self, hv: &HumanVerification) -> anyhow::Result<HvHeaders> {
        match humanverify::challenge(hv)? {
            humanverify::Challenge::Code(destination) => {
                let value = Zeroizing::new(self.prompt(json!({
                    "type": "verification_code", "destination": destination
                }), "Proton verification code: ", true).await?);
                humanverify::headers(destination, &value)
            }
            humanverify::Challenge::Captcha(token) => {
                let captcha = humanverify::Captcha::start(token).await?;
                match self {
                    Self::Console => {
                        let _ = open::that(captcha.url.as_str());
                        println!("Solve the verification in the browser or open {}", captcha.url);
                        let input = humanverify::read_async(|| {
                            prompt_console("Press Enter after verification, or paste its response: ")
                        }).await??;
                        captcha.wait(async {
                            if input.is_empty() {
                                std::future::pending().await
                            } else {
                                Ok(input)
                            }
                        }).await
                    }
                    Self::Desktop(receiver) => {
                        emit(json!({"type": "captcha", "url": captcha.url.as_str()}))?;
                        captcha.wait(async {
                            receiver.recv().await.context("Sign-in cancelled.")?
                        }).await
                    }
                }
            }
        }
    }
}

fn prompt_console(label: &str) -> anyhow::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut value = String::new();
    ensure!(io::stdin().read_line(&mut value)? != 0, "Sign-in cancelled.");
    Ok(value.trim().to_string())
}

pub async fn authenticate(username: &str, mut ui: AuthUi) -> anyhow::Result<String> {
    validate_username(username)?;
    let mut client = Client::new()?;
    let password = Zeroizing::new(ui.prompt(json!({"type": "password"}), "Password: ", true).await?);
    ensure!(!password.is_empty(), "A Proton password is required.");
    let prepared = client.prepare_auth(username, &password).await?;
    let auth = match client.submit_auth(&prepared, None).await {
        Ok(auth) => auth,
        Err(ApiError::HumanVerification(hv)) => {
            let headers = ui.verify(&hv).await?;
            client.submit_auth(&prepared, Some(&headers)).await?
        }
        Err(error) => return Err(error.into()),
    };

    if auth.two_factor.enabled != 0 {
        ensure!(auth.two_factor.totp == 1, "This account requires a second factor other than TOTP.");
        let code = Zeroizing::new(ui.prompt(json!({"type": "totp"}), "2FA TOTP code: ", true).await?);
        ensure!(code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()), "Enter the six-digit TOTP code.");
        client.auth_totp(&code).await?;
    }

    let mailbox_password = Zeroizing::new(if auth.password_mode == 1 {
        password.to_string()
    } else {
        ui.prompt(json!({"type": "mailbox_password"}), "Mailbox password: ", true).await?
    });
    let salts: Value = client.get_json("/keys/salts").await.context("Could not load Proton encryption keys.")?;
    let salts = crate::proton::mail::key_salts_from_value(&salts)?;
    let passphrases = PgpPassphrases::from_mailbox_password(&salts, &mailbox_password)
        .context("Proton did not return usable encryption keys.")?;
    let user = client.get_current_user().await.context("Could not load the Proton account.")?;
    let addresses = client.list_addresses().await.context("Could not load the Proton addresses.")?;
    Keyring::unlock(&user, &addresses, &passphrases)?;
    let session = store::CachedSession::from_auth(&auth, passphrases);
    Ok(store::encrypt_and_save(username, &session)?)
}

pub async fn auth(username: &str) -> anyhow::Result<()> {
    #[derive(Serialize)]
    struct Authenticated<'a> {
        #[serde(rename = "type")]
        event: &'static str,
        bridge_password: &'a str,
    }

    let password = Zeroizing::new(authenticate(username, AuthUi::desktop()?).await?);
    emit(Authenticated { event: "authenticated", bridge_password: &password })
}

pub async fn serve(config: &Path) -> anyhow::Result<()> {
    let file = std::fs::File::open(config).context("Could not open the bridge configuration.")?;
    let mut contents = Vec::new();
    file.take(MAX_INPUT + 1).read_to_end(&mut contents)?;
    ensure!(contents.len() as u64 <= MAX_INPUT, "Bridge configuration exceeds the size limit.");
    let settings: Configuration = serde_json::from_slice(&contents)
        .context("Invalid bridge configuration.")?;
    let accounts = settings.validate()?;
    let state_dir = state::dir()?;
    let lock = state::lock_file(&state_dir.join("desktop-worker.lock"))?;
    lock.try_lock().map_err(|_| anyhow::anyhow!("A bridge worker already owns this state directory."))?;
    let sessions: HashSet<_> = store::list_usernames()?.into_iter().collect();
    let acceptor = accounts.iter().any(|account| account.use_tls)
        .then(|| tls::acceptor().context("Could not load the loopback TLS identity."))
        .transpose()?;
    let mut bindings = Vec::new();
    for account in accounts {
        ensure!(sessions.contains(&account.username), "An enabled account is missing its Proton session.");
        let account_tls = acceptor.clone().filter(|_| account.use_tls);
        bindings.push(bind_account(
            account.username,
            &[(account.imap_port, account_tls.clone()), (account.smtp_port, account_tls)],
            true,
        ).await?);
    }
    let mut workers = JoinSet::new();
    for account in bindings {
        account.start(&mut workers);
    }
    emit(json!({"type": "ready"}))?;

    tokio::select! {
        result = workers.join_next() => result.context("Bridge had no active listeners.")??,
        closed = humanverify::read_async(|| io::stdin().read(&mut [0u8; 1])) => {
            closed??;
            Ok(())
        },
    }
}

struct BoundAccount {
    username: Arc<str>,
    sockets: Vec<(TcpListener, Option<TlsAcceptor>)>,
    session: Arc<SessionSlot>,
    imap_state: Arc<imap::SharedState>,
}

impl BoundAccount {
    fn start(self, workers: &mut JoinSet<anyhow::Result<()>>) {
        for (index, (socket, tls)) in self.sockets.into_iter().enumerate() {
            let username = Arc::clone(&self.username);
            if index % 2 == 0 {
                let state = Arc::clone(&self.imap_state);
                workers.spawn(imap::serve_bound(socket, username, tls, state));
            } else {
                let session = Arc::clone(&self.session);
                workers.spawn(smtp::serve_bound(socket, username, tls, session));
            }
        }
    }
}

async fn bind_account(
    username: String,
    listeners: &[(u16, Option<TlsAcceptor>)],
    isolated_uids: bool,
) -> anyhow::Result<BoundAccount> {
    let mut sockets = Vec::new();
    for (port, tls) in listeners {
        let bound = transport::listen(*port).await
            .with_context(|| format!("Could not listen on local port {port}."))?;
        sockets.push((bound, tls.clone()));
    }
    let session = Arc::new(SessionSlot::default());
    let namespace = isolated_uids.then(|| username.clone());
    let imap_state = Arc::new(imap::SharedState::new(Arc::clone(&session), namespace)?);
    Ok(BoundAccount { username: Arc::from(username), sockets, session, imap_state })
}

pub async fn console_serve(
    username: String,
    imap: u16,
    smtp: u16,
    tls: Option<(u16, u16)>,
) -> anyhow::Result<()> {
    let mut listeners = vec![(imap, None), (smtp, None)];
    if let Some((imaps, smtps)) = tls {
        let acceptor = tls::acceptor()?;
        listeners.extend([(imaps, Some(acceptor.clone())), (smtps, Some(acceptor))]);
    }
    let bound = bind_account(username, &listeners, false).await?;
    for (index, (port, tls)) in listeners.iter().enumerate() {
        let protocol = if index % 2 == 0 { "IMAP" } else { "SMTP" };
        let security = if tls.is_some() { " over TLS" } else { "" };
        eprintln!("{protocol}{security} listening on 127.0.0.1:{port}");
    }
    let mut workers = JoinSet::new();
    bound.start(&mut workers);
    workers.join_next().await.context("Bridge had no active listeners.")??
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_accounts_do_not_reserve_ports() {
        let config: Configuration = serde_json::from_value(json!({"accounts": [
            {"username": "owner", "imap_port": 1993, "smtp_port": 1465},
            {"username": "second", "imap_port": 2993, "smtp_port": 1465, "enabled": false}
        ]})).unwrap();
        let active = config.validate().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].username, "owner");
    }

    #[test]
    fn existing_accounts_keep_tls_and_other_accounts_can_opt_out() {
        let config: Configuration = serde_json::from_value(json!({"accounts": [
            {"username": "owner", "imap_port": 1993, "smtp_port": 1465},
            {"username": "second", "imap_port": 2993, "smtp_port": 2465, "use_tls": false}
        ]})).unwrap();
        let active = config.validate().unwrap();
        assert!(active[0].use_tls);
        assert!(!active[1].use_tls);
    }

    #[test]
    fn duplicate_bindings_and_empty_configs_are_rejected() {
        let duplicate: Configuration = serde_json::from_value(json!({"accounts": [
            {"username": "owner", "imap_port": 1993, "smtp_port": 1465},
            {"username": "second", "imap_port": 2993, "smtp_port": 1993, "enabled": true}
        ]})).unwrap();
        assert!(duplicate.validate().is_err());
        assert!(Configuration { accounts: vec![] }.validate().is_err());
    }
}
