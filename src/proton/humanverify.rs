//! One interactive human verification challenge for the current sign-in.
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use tokio::sync::{Mutex, oneshot};

use super::client::{ApiError, HumanVerification, HvHeaders};

const TOKEN_LIMIT: usize = 8192;
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub enum Challenge<'a> {
    Code(&'a str),
    Captcha(&'a str),
}

pub fn challenge(hv: &HumanVerification) -> Result<Challenge<'_>, ApiError> {
    if let Some(method) = hv.methods.iter().find(|m| *m == "email" || *m == "sms") {
        return Ok(Challenge::Code(method));
    }
    if hv.methods.iter().any(|m| m == "captcha") && valid_token(&hv.token) {
        return Ok(Challenge::Captcha(&hv.token));
    }
    Err(ApiError::Other("Proton offered no supported human verification method".into()))
}

pub fn headers(method: &str, value: &str) -> anyhow::Result<HvHeaders> {
    let value = value.trim();
    let valid = if method == "captcha" {
        valid_token(value)
    } else {
        value.len() == 6 && value.bytes().all(|byte| byte.is_ascii_digit())
    };
    anyhow::ensure!(valid, "invalid or missing Proton verification response");
    Ok(HvHeaders { token: value.to_string(), token_type: method.to_string() })
}

type TokenSink = Arc<Mutex<Option<oneshot::Sender<String>>>>;

pub struct Captcha {
    pub url: url::Url,
    result: oneshot::Receiver<String>,
    server: Option<tokio::task::JoinHandle<()>>,
}

impl Captcha {
    pub async fn start(token: &str) -> anyhow::Result<Self> {
        let mut secret = [0; 16];
        getrandom::fill(&mut secret).map_err(|_| anyhow::anyhow!("could not initialize verification"))?;
        let secret = hex::encode(secret);
        let mut url = url::Url::parse("https://verify.proton.me/")?;
        url.query_pairs_mut().append_pair("methods", "captcha").append_pair("embed", "1")
            .append_pair("token", token);
        let (sender, result) = oneshot::channel();
        let server = if let Ok(listener) = crate::transport::listen(0).await {
            let port = listener.local_addr()?.port();
            url.set_fragment(Some(&format!("thunderbridge={secret}&port={port}")));
            let router = Router::new()
                .route(&format!("/token/{secret}"), post(receive_token))
                .layer(DefaultBodyLimit::max(TOKEN_LIMIT))
                .with_state(Arc::new(Mutex::new(Some(sender))));
            Some(tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            }))
        } else {
            // The browser gets no callback address if a loopback socket is unavailable.
            None
        };
        Ok(Self { url, result, server })
    }

    pub async fn wait(
        mut self,
        manual: impl std::future::Future<Output = anyhow::Result<String>>,
    ) -> anyhow::Result<HvHeaders> {
        tokio::time::timeout(CHALLENGE_TIMEOUT, async {
            let response = if self.server.is_some() {
                tokio::select! {
                    from_browser = &mut self.result => from_browser?,
                    from_keyboard = manual => from_keyboard?,
                }
            } else {
                manual.await?
            };
            let response = zeroize::Zeroizing::new(response);
            headers("captcha", &response)
        }).await.map_err(|_| anyhow::anyhow!("Proton verification timed out"))?
    }
}

impl Drop for Captcha {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort();
        }
    }
}

fn valid_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= TOKEN_LIMIT && value.bytes().all(|byte| byte.is_ascii_graphic())
}

async fn receive_token(State(sink): State<TokenSink>, body: String) -> StatusCode {
    if !valid_token(body.trim()) {
        return StatusCode::BAD_REQUEST;
    }
    let Some(sender) = sink.lock().await.take() else {
        return StatusCode::GONE;
    };
    if sender.send(body).is_ok() { StatusCode::NO_CONTENT } else { StatusCode::GONE }
}

/// A plain thread can wait for user input without keeping the Tokio runtime alive
/// if the browser supplies the token first.
pub async fn read_async<R: Send + 'static>(
    receive: impl FnOnce() -> R + Send + 'static,
) -> io::Result<R> {
    let (sender, receiver) = oneshot::channel();
    std::thread::Builder::new().name("thunderbridge-input".into()).spawn(move || {
        let _ = sender.send(receive());
    })?;
    receiver.await.map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verification_page_encodes_the_challenge_as_a_single_parameter() {
        let captcha = Captcha::start("sample&embed=other").await.unwrap();
        assert_eq!(captcha.url.host_str(), Some("verify.proton.me"));
        let params: std::collections::HashMap<_, _> = captcha.url.query_pairs().collect();
        assert_eq!(params["token"], "sample&embed=other");
        assert_eq!(params["embed"], "1");
        assert!(captcha.url.fragment().unwrap().starts_with("thunderbridge="));
    }

    #[test]
    fn rejects_empty_or_malformed_verification_responses() {
        assert!(headers("email", "123456").is_ok());
        assert!(headers("sms", "").is_err());
        assert!(headers("captcha", "two\nlines").is_err());
    }
}
