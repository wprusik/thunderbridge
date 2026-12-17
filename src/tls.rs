//! A stable loopback TLS identity stored separately from exported certificates.
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::{Zeroize, Zeroizing};

use crate::state;

#[derive(Deserialize, Serialize)]
struct TlsIdentity {
    certificate: Vec<u8>,
    key: Vec<u8>,
}

impl Drop for TlsIdentity {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn load_or_generate() -> anyhow::Result<TlsIdentity> {
    let dir = state::dir()?;
    let _lock = state::lock(&dir.join("tls.lock"))?;
    let path = dir.join("tls-identity.json");
    match fs::read(&path) {
        Ok(contents) => return Ok(serde_json::from_slice(&Zeroizing::new(contents))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let cert_path = dir.join("tls-cert.der");
    let key_path = dir.join("tls-key.der");
    let identity = match (fs::read(&cert_path), fs::read(&key_path)) {
        (Ok(certificate), Ok(key)) => TlsIdentity { certificate, key },
        (Err(cert), Err(key))
            if cert.kind() == std::io::ErrorKind::NotFound
                && key.kind() == std::io::ErrorKind::NotFound =>
        {
            let generated = rcgen::generate_simple_self_signed(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ])?;
            TlsIdentity {
                certificate: generated.cert.der().to_vec(),
                key: generated.signing_key.serialize_der(),
            }
        }
        _ => anyhow::bail!("could not read the existing loopback TLS key pair"),
    };

    // The certificate and its private key commit together.
    state::write(&path, &Zeroizing::new(serde_json::to_vec(&identity)?))?;
    if key_path.exists() {
        fs::remove_file(key_path)?;
    }
    Ok(identity)
}

pub fn cert_der_path() -> anyhow::Result<PathBuf> {
    let path = state::dir()?.join("tls-cert.der");
    let identity = load_or_generate()?;
    state::write(&path, &identity.certificate)?;
    Ok(path)
}

pub fn cert_pem() -> anyhow::Result<String> {
    let identity = load_or_generate()?;
    let b64 = B64.encode(&identity.certificate);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk)?);
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    Ok(out)
}

pub fn acceptor() -> anyhow::Result<TlsAcceptor> {
    let mut identity = load_or_generate()?;
    let certs = vec![CertificateDer::from(std::mem::take(&mut identity.certificate))];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::mem::take(&mut identity.key)));
    // The local listener uses the same ring backend as our HTTPS client.
    // Post-quantum suites are not necessary for same-machine connections.
    #[expect(deprecated)]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
