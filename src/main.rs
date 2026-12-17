//! thunderbridge — a local bridge that connects a ProtonMail account to Thunderbird.
//!
//! The `auth` command logs in via SRP, clears the `9001` human-verification wall with
//! a CAPTCHA (browser) or an email/sms code, stores the session encrypted on disk, and
//! prints the bridge password to enter into Thunderbird.

mod desktop;
mod imap;
mod proton;
mod session;
mod smtp;
mod state;
mod store;
mod tls;
mod transport;
mod uidmap;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "thunderbridge", about = "ProtonMail ↔ Thunderbird bridge")]
struct Cli {
    /// Override the directory for session, UID and TLS state (absolute path).
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in using the desktop client's private JSON pipe.
    #[command(hide = true)]
    DesktopAuth { username: String },
    /// Run enabled desktop accounts over TLS until the parent closes the pipe.
    #[command(hide = true)]
    DesktopServe { config: PathBuf },
    /// Log in to a ProtonMail account and save the session.
    Auth {
        /// ProtonMail username (the part before @ in the email).
        username: String,
    },
    /// List saved sessions.
    Status,
    /// Remove a saved session.
    Logout {
        username: String,
    },
    /// Start the IMAP server (Thunderbird connects to 127.0.0.1:1143).
    Imap {
        username: String,
        #[arg(long, default_value_t = 1143)]
        port: u16,
    },
    /// Start the SMTP server (Thunderbird sends via 127.0.0.1:1025).
    Smtp {
        username: String,
        #[arg(long, default_value_t = 1025)]
        port: u16,
    },
    /// Run IMAP + SMTP together (plaintext + optional TLS ports).
    Serve {
        username: String,
        #[arg(long, default_value_t = 1143)]
        imap_port: u16,
        #[arg(long, default_value_t = 1025)]
        smtp_port: u16,
        /// Also open TLS (self-signed) ports.
        #[arg(long)]
        tls: bool,
        #[arg(long, default_value_t = 1993)]
        imaps_port: u16,
        #[arg(long, default_value_t = 1465)]
        smtps_port: u16,
    },
    /// Install and enable the systemd user service (starts automatically at login).
    InstallService {
        username: String,
        /// Also open TLS ports.
        #[arg(long)]
        tls: bool,
    },
    /// Trust the bridge's self-signed TLS certificate in Thunderbird (NSS), so the
    /// SSL/TLS ports connect without a certificate error. Quit Thunderbird first.
    TrustThunderbird,
    /// Write a PEM copy of the self-signed TLS certificate (to trust in other clients).
    ExportCert {
        /// Output path for the PEM file (default: next to the DER cert).
        #[arg(long)]
        out: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let json_output = matches!(cli.command, Command::DesktopAuth { .. } | Command::DesktopServe { .. });
    let result = run(cli).await;
    if let Err(error) = result {
        if json_output {
            let _ = desktop::emit(serde_json::json!({"type": "error", "message": error.to_string()}));
        } else {
            eprintln!("\nerror: {error}");
        }
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    if let Some(path) = cli.state_dir {
        state::set_dir(path)?;
    }
    match cli.command {
        Command::DesktopAuth { username } => desktop::auth(&username).await,
        Command::DesktopServe { config } => desktop::serve(&config).await,
        Command::Auth { username } => cmd_auth(&username).await,
        Command::Status => cmd_status(),
        Command::Logout { username } => cmd_logout(&username),
        Command::Imap { username, port } => imap::serve(username, port).await,
        Command::Smtp { username, port } => smtp::serve(username, port).await,
        Command::Serve {
            username,
            imap_port,
            smtp_port,
            tls,
            imaps_port,
            smtps_port,
        } => desktop::console_serve(username, imap_port, smtp_port, tls.then_some((imaps_port, smtps_port))).await,
        Command::InstallService { username, tls } => cmd_install_service(&username, tls),
        Command::TrustThunderbird => cmd_trust_thunderbird(),
        Command::ExportCert { out } => cmd_export_cert(out),
    }
}

/// Writes and enables the systemd user service.
fn cmd_install_service(username: &str, tls: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let dirs = directories::BaseDirs::new()
        .ok_or_else(|| anyhow::anyhow!("home directory not found"))?;
    let unit_dir = dirs.config_dir().join("systemd/user");
    std::fs::create_dir_all(&unit_dir)?;
    let unit_path = unit_dir.join("thunderbridge.service");

    let tls_flag = if tls { " --tls" } else { "" };
    let unit = format!(
        "[Unit]\n\
         Description=thunderbridge ProtonMail bridge\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         ExecStart={exe} serve {username}{tls_flag}\n\
         Restart=on-failure\n\
         RestartSec=5\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        exe = exe.display(),
    );
    std::fs::write(&unit_path, unit)?;
    println!("✓ Service written: {}", unit_path.display());
    println!("\nTo enable it:");
    println!("  systemctl --user daemon-reload");
    println!("  systemctl --user enable --now thunderbridge");
    println!("\nStatus: systemctl --user status thunderbridge");
    println!("Logs:   journalctl --user -u thunderbridge -f");
    Ok(())
}

/// Trusts the self-signed TLS certificate in every local Thunderbird profile.
///
/// Thunderbird's account-setup wizard rejects a self-signed cert outright ("Can't find
/// a server") instead of offering the security-exception dialog, so the reliable fix is
/// to import the cert into each profile's NSS store (`cert9.db`) with CA+peer SSL trust.
fn cmd_trust_thunderbird() -> anyhow::Result<()> {
    if !certutil_available() {
        anyhow::bail!(
            "`certutil` not found — install the NSS tools and re-run:\n  \
             Arch: sudo pacman -S nss   Debian/Ubuntu: sudo apt install libnss3-tools   Fedora: sudo dnf install nss-tools"
        );
    }
    let cert = tls::cert_der_path()?;
    let profiles = thunderbird_profiles();
    if profiles.is_empty() {
        anyhow::bail!(
            "no Thunderbird profile found (looked under ~/.thunderbird, ~/.config/thunderbird, \
             and the Flatpak path). Start Thunderbird once so it creates a profile, then re-run."
        );
    }
    if thunderbird_running() {
        println!(
            "⚠  Thunderbird looks like it is running. Quit it completely first — NSS may otherwise overwrite this change."
        );
    }
    const NICK: &str = "thunderbridge (local)";
    let mut trusted = 0usize;
    for p in &profiles {
        let db = format!("sql:{}", p.display());
        // Drop any stale entry (ignore failure), then add with CA+peer SSL trust.
        let _ = std::process::Command::new("certutil")
            .args(["-D", "-d", &db, "-n", NICK])
            .output();
        let status = std::process::Command::new("certutil")
            .args(["-A", "-d", &db, "-n", NICK, "-t", "CP,,", "-i"])
            .arg(&cert)
            .status()?;
        if status.success() {
            println!("✓ trusted in {}", p.display());
            trusted += 1;
        } else {
            eprintln!("✗ could not import into {}", p.display());
        }
    }
    if trusted == 0 {
        anyhow::bail!("failed to trust the certificate in any profile");
    }
    println!(
        "\n✓ Done ({trusted} profile(s)). Start Thunderbird and use the TLS ports:\n  \
         IMAP 127.0.0.1:1993 (SSL/TLS)   SMTP 127.0.0.1:1465 (SSL/TLS)"
    );
    Ok(())
}

/// Writes a PEM copy of the self-signed certificate for trusting in other mail clients.
fn cmd_export_cert(out: Option<String>) -> anyhow::Result<()> {
    let der_path = tls::cert_der_path()?;
    let out_path = match out {
        Some(p) => std::path::PathBuf::from(p),
        None => der_path.with_file_name("tls-cert.pem"),
    };
    std::fs::write(&out_path, tls::cert_pem()?)?;
    println!("✓ PEM certificate written: {}", out_path.display());
    println!("  (DER original:           {})", der_path.display());
    println!(
        "\nImport it as a trusted certificate in your mail client to use the TLS ports without a warning.\n\
         Thunderbird: `thunderbridge trust-thunderbird` does this automatically."
    );
    Ok(())
}

/// Whether the NSS `certutil` binary is available on PATH.
fn certutil_available() -> bool {
    std::process::Command::new("certutil")
        .arg("-H")
        .output()
        .is_ok()
}

/// Best-effort check for a running Thunderbird (via `pgrep`); false if `pgrep` is absent.
fn thunderbird_running() -> bool {
    std::process::Command::new("pgrep")
        .args(["-x", "thunderbird"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Finds Thunderbird profile directories (any dir containing `prefs.js`) across the
/// standard and Flatpak locations.
fn thunderbird_profiles() -> Vec<std::path::PathBuf> {
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Some(dirs) = directories::BaseDirs::new() {
        let home = dirs.home_dir();
        roots.push(home.join(".thunderbird"));
        roots.push(home.join(".config/thunderbird"));
        roots.push(home.join(".var/app/org.mozilla.Thunderbird/.thunderbird"));
    }
    let mut profiles = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() && path.join("prefs.js").exists() {
                profiles.push(path);
            }
        }
    }
    profiles
}

async fn cmd_auth(username: &str) -> anyhow::Result<()> {
    let password = zeroize::Zeroizing::new(desktop::authenticate(username, desktop::AuthUi::Console).await?);
    println!("\n✓ Login successful. Session saved encrypted.");
    println!("\n  Bridge password (enter this in Thunderbird, NOT your real Proton password):");
    println!("      {}", password.as_str());
    println!("\n  Thunderbird settings (once the servers are running):");
    println!("      IMAP  127.0.0.1:1143   user: {username}   password: bridge password");
    println!("      SMTP  127.0.0.1:1025   user: {username}   password: bridge password");
    Ok(())
}
fn cmd_status() -> anyhow::Result<()> {
    let users = store::list_usernames()?;
    if users.is_empty() {
        println!("No saved sessions.");
    } else {
        println!("Saved sessions:");
        for u in users {
            println!("  - {u}");
        }
    }
    Ok(())
}


fn cmd_logout(username: &str) -> anyhow::Result<()> {
    if store::remove(username)? {
        println!("Session removed: {username}");
    } else {
        println!("No such session: {username}");
    }
    Ok(())
}
