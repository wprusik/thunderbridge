use std::io;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio::net::TcpListener;

pub const MAX_CONNECTIONS: usize = 32;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(35 * 60);
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(120);
pub const LINE_LIMIT: usize = 64 * 1024;

pub async fn listen(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await
}

pub async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
    maximum: usize,
) -> io::Result<Option<Vec<u8>>> {
    tokio::time::timeout(timeout, async {
        let mut line = Vec::new();
        loop {
            let buffer = reader.fill_buf().await?;
            if buffer.is_empty() {
                if line.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete command"));
            }
            let newline = buffer.iter().position(|&b| b == b'\n');
            let length = newline.map_or(buffer.len(), |offset| offset + 1);
            if length > maximum.saturating_sub(line.len()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            line.extend_from_slice(&buffer[..length]);
            reader.consume(length);
            if newline.is_some() {
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client read timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn keeps_binary_data_and_strips_only_line_ending() {
        let mut input = BufReader::new(&b"a\r\xFF\r\n\n"[..]);
        assert_eq!(read_line(&mut input, AUTH_TIMEOUT, 20).await.unwrap().unwrap(), b"a\r\xFF");
        assert!(read_line(&mut input, AUTH_TIMEOUT, 20).await.unwrap().unwrap().is_empty());
        assert!(read_line(&mut input, AUTH_TIMEOUT, 20).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_an_overlong_or_interrupted_command() {
        let mut long = BufReader::new(&b"abc\n"[..]);
        let mut interrupted = BufReader::new(&b"abc"[..]);
        assert_eq!(read_line(&mut long, AUTH_TIMEOUT, 3).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(read_line(&mut interrupted, AUTH_TIMEOUT, 4).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}
