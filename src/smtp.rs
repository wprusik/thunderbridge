//! Local SMTP transport. Authentication unlocks the selected account's shared session.
use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::proton::send::send_mail;
use crate::session::SessionSlot;
use crate::transport;

const MESSAGE_LIMIT: usize = 25 * 1024 * 1024;
const RECIPIENT_LIMIT: usize = 100;
const DATA_TIMEOUT: Duration = Duration::from_secs(300);

pub async fn serve(username: String, port: u16) -> anyhow::Result<()> {
    let listener = transport::listen(port).await?;
    serve_bound(listener, Arc::from(username), None, Arc::new(SessionSlot::default())).await
}

pub async fn serve_bound(
    listener: TcpListener,
    username: Arc<str>,
    tls: Option<TlsAcceptor>,
    session: Arc<SessionSlot>,
) -> anyhow::Result<()> {
    let connections = Arc::new(Semaphore::new(transport::MAX_CONNECTIONS));
    loop {
        let permit = Arc::clone(&connections).acquire_owned().await?;
        let (tcp, _) = listener.accept().await?;
        let username = Arc::clone(&username);
        let session = Arc::clone(&session);
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(acceptor) = tls {
                if let Ok(Ok(stream)) = tokio::time::timeout(transport::HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    let _ = handle(stream, &username, &session).await;
                }
            } else {
                let _ = handle(tcp, &username, &session).await;
            }
        });
    }
}

struct Conn<S: AsyncRead + AsyncWrite + Unpin> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    async fn send(&mut self, response: &str) -> io::Result<()> {
        tokio::time::timeout(transport::WRITE_TIMEOUT, async {
            self.writer.write_all(response.as_bytes()).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client write timed out"))?
    }

    async fn line(&mut self, timeout: Duration) -> io::Result<Option<String>> {
        transport::read_line(&mut self.reader, timeout, transport::LINE_LIMIT).await?
            .map(|bytes| String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SMTP command")))
            .transpose()
    }
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    username: &str,
    slot: &SessionSlot,
) -> anyhow::Result<()> {
    let (reader, writer) = split(stream);
    let mut conn = Conn { reader: BufReader::new(reader), writer };
    conn.send("220 thunderbridge SMTP ready\r\n").await?;
    let mut session = None;
    let mut recipients = Vec::new();
    let mut mail_started = false;

    loop {
        let timeout = if session.is_some() { transport::COMMAND_TIMEOUT } else { transport::AUTH_TIMEOUT };
        let Some(line) = conn.line(timeout).await? else { break };
        let line = Zeroizing::new(line);
        let cmd = line.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
        match cmd.as_str() {
            "EHLO" | "HELO" => {
                conn.send("250-thunderbridge\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n").await?;
            }
            "AUTH" if session.is_some() => conn.send("503 5.5.1 Already authenticated\r\n").await?,
            "AUTH" => {
                if let Some(password) = smtp_auth(&mut conn, &line).await?
                    && let Ok(opened) = slot.open(username, &password).await
                {
                    session = Some(opened);
                    conn.send("235 2.7.0 Authentication successful\r\n").await?;
                } else {
                    conn.send("535 5.7.8 Authentication failed\r\n").await?;
                }
            }
            "MAIL" | "RCPT" | "DATA" if session.is_none() => {
                conn.send("530 5.7.0 Authentication required\r\n").await?;
            }
            "MAIL" => {
                recipients.clear();
                mail_started = true;
                conn.send("250 2.1.0 OK\r\n").await?;
            }
            "RCPT" if !mail_started => conn.send("503 5.5.1 MAIL required\r\n").await?,
            "RCPT" if recipients.len() == RECIPIENT_LIMIT => {
                conn.send("452 4.5.3 Too many recipients\r\n").await?;
            }
            "RCPT" => {
                if let Some(address) = extract_addr(&line) {
                    if !recipients.contains(&address) {
                        recipients.push(address);
                    }
                    conn.send("250 2.1.5 OK\r\n").await?;
                } else {
                    conn.send("501 5.1.3 Invalid recipient address\r\n").await?;
                }
            }
            "DATA" if recipients.is_empty() => conn.send("503 5.5.1 RCPT required\r\n").await?,
            "DATA" => {
                conn.send("354 End data with <CR><LF>.<CR><LF>\r\n").await?;
                let data = match tokio::time::timeout(DATA_TIMEOUT, read_data(&mut conn.reader)).await {
                    Ok(Ok(data)) => data,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::InvalidData => {
                        conn.send("552 5.3.4 Message too large\r\n").await?;
                        break;
                    }
                    _ => break, // Never send a truncated message.
                };
                if let Some(session) = &session {
                    match send_mail(session, &data, &recipients).await {
                        Ok(()) => conn.send("250 2.0.0 Message sent\r\n").await?,
                        Err(_) => conn.send("554 5.0.0 Proton could not send the message\r\n").await?,
                    }
                }
                recipients.clear();
                mail_started = false;
            }
            "RSET" => {
                recipients.clear();
                mail_started = false;
                conn.send("250 2.0.0 OK\r\n").await?;
            }
            "NOOP" => conn.send("250 2.0.0 OK\r\n").await?,
            "QUIT" => {
                conn.send("221 2.0.0 Bye\r\n").await?;
                break;
            }
            _ => conn.send("502 5.5.2 Command not implemented\r\n").await?,
        }
    }
    Ok(())
}

async fn smtp_auth<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    line: &str,
) -> io::Result<Option<Zeroizing<String>>> {
    let mut words = line.split_whitespace();
    let mechanism = words.nth(1).unwrap_or("").to_ascii_uppercase();
    let encoded = match mechanism.as_str() {
        "PLAIN" => match words.next() {
            Some(data) => Zeroizing::new(data.to_string()),
            None => {
                conn.send("334 \r\n").await?;
                Zeroizing::new(conn.line(transport::AUTH_TIMEOUT).await?.unwrap_or_default())
            }
        },
        "LOGIN" => {
            if words.next().is_none() {
                conn.send("334 VXNlcm5hbWU6\r\n").await?;
                if conn.line(transport::AUTH_TIMEOUT).await?.is_none() {
                    return Ok(None);
                }
            }
            conn.send("334 UGFzc3dvcmQ6\r\n").await?;
            Zeroizing::new(conn.line(transport::AUTH_TIMEOUT).await?.unwrap_or_default())
        }
        _ => return Ok(None),
    };
    Ok(B64.decode(encoded.trim()).ok()
        .map(Zeroizing::new)
        .and_then(|bytes| {
            let password = if mechanism == "PLAIN" {
                let mut fields = bytes.split(|byte| *byte == 0);
                let authorization = fields.next()?;
                let username = fields.next()?;
                let secret = fields.next()?;
                if fields.next().is_some() || (!authorization.is_empty() && authorization != username) {
                    return None;
                }
                secret
            } else {
                &bytes[..]
            };
            std::str::from_utf8(password).ok().map(|value| Zeroizing::new(value.to_string()))
        }))
}

async fn read_data<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(line) = transport::read_line(reader, transport::AUTH_TIMEOUT, transport::LINE_LIMIT).await? {
        if line == b"." {
            return Ok(out);
        }
        let line = line.strip_prefix(b".").unwrap_or(&line);
        if line.len() + 2 > MESSAGE_LIMIT.saturating_sub(out.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SMTP message exceeds size limit"));
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SMTP DATA ended before dot"))
}

fn extract_addr(line: &str) -> Option<String> {
    let (_, address) = line.split_once('<')?;
    let (address, _) = address.split_once('>')?;
    let (local, domain) = address.rsplit_once('@')?;
    if address.len() > 254 || local.is_empty() || domain.is_empty() || address.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(address.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn receives_dot_stuffed_message_only_when_complete() {
        let mut complete = BufReader::new(&b"subject: demo\r\n\r\n..visible\r\n.\r\n"[..]);
        assert_eq!(read_data(&mut complete).await.unwrap(), b"subject: demo\r\n\r\n.visible\r\n");
        let mut partial = BufReader::new(&b"subject: demo\r\n\r\n"[..]);
        assert_eq!(read_data(&mut partial).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}
