//! Thunderbird-compatible IMAP server (reading + flag sync).
//!
//! Plain TCP on localhost (127.0.0.1:1143). LOGIN opens the stored session with the
//! bridge password. All system + custom folders are listed; SELECT fetches ALL of a
//! folder's messages; UIDs are persistent (uidmap.json). FETCH serves
//! metadata/ENVELOPE/body (PGP-decrypted); STORE \Seen reflects read/unread back to Proton.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::proton::messages::Message;
use crate::session::{Session, SessionSlot};
use crate::transport;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;
use crate::uidmap::UidStore;

/// State shared by every connection: the one authenticated session (so a single `Client`
/// with its serialized refresh chain owns the single-use refresh token — concurrent
/// connections no longer race and invalidate each other's tokens) plus a short-lived
/// per-folder listing cache (so Thunderbird's many overlapping SELECTs of a big folder
/// don't each re-page the entire folder from Proton's slow deep pagination).
pub(crate) struct SharedState {
    session: Arc<SessionSlot>,
    namespace: Option<String>,
    uids: std::sync::Mutex<UidStore>,
    folder_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<CachedFolder>>>>>,
}
type SharedSession = Arc<SharedState>;

/// A cached folder listing with the instant it was fetched (for TTL expiry).
struct CachedFolder {
    at: Instant,
    msgs: Arc<Vec<Msg>>,
}

impl SharedState {
    pub fn new(session: Arc<SessionSlot>, namespace: Option<String>) -> anyhow::Result<Self> {
        let uids = std::sync::Mutex::new(UidStore::load(namespace.as_deref())?);
        Ok(Self {
            session,
            namespace,
            uids,
            folder_locks: std::sync::Mutex::new(HashMap::new()),
        })
    }

    fn folder_ids(&self, label: &str) -> (u32, u32) {
        let mut uids = self.uids.lock().unwrap();
        (uids.uidvalidity(label), uids.uidnext(label))
    }
}

pub async fn serve(username: String, port: u16) -> anyhow::Result<()> {
    let listener = transport::listen(port).await?;
    let shared = SharedState::new(Arc::new(SessionSlot::default()), None)?;
    serve_bound(listener, Arc::from(username), None, Arc::new(shared)).await
}

pub async fn serve_bound(
    listener: TcpListener,
    username: Arc<str>,
    tls: Option<TlsAcceptor>,
    shared: SharedSession,
) -> anyhow::Result<()> {
    let connections = Arc::new(Semaphore::new(transport::MAX_CONNECTIONS));
    loop {
        let permit = Arc::clone(&connections).acquire_owned().await?;
        let (tcp, _) = listener.accept().await?;
        let username = Arc::clone(&username);
        let shared = Arc::clone(&shared);
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(acceptor) = tls {
                if let Ok(Ok(stream)) = tokio::time::timeout(transport::HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    let _ = handle_conn(stream, &username, shared).await;
                }
            } else {
                let _ = handle_conn(tcp, &username, shared).await;
            }
        });
    }
}
/// Loads a folder listing through the shared cache. Concurrent SELECTs of the same folder
/// serialize on a per-folder lock so only one actually re-pages Proton; a fetch newer than
/// `TTL` is served straight from memory, which is what stops Thunderbird's overlapping
/// re-SELECTs of a large folder from each triggering a fresh multi-second full load.
async fn load_folder_cached(
    shared: &SharedSession,
    s: &Session,
    label: &str,
) -> anyhow::Result<Arc<Vec<Msg>>> {
    const TTL: Duration = Duration::from_secs(300);
    let lock = {
        let mut locks = shared.folder_locks.lock().unwrap();
        locks
            .entry(label.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    };
    let mut slot = lock.lock().await;
    if let Some(cf) = slot.as_ref()
        && cf.at.elapsed() < TTL
    {
        return Ok(cf.msgs.clone());
    }
    let (loaded, complete) = load_folder(s, label, shared).await?;
    let msgs = Arc::new(loaded);
    // Only cache a complete listing; a truncated one is served once but re-fetched next time.
    if complete {
        *slot = Some(CachedFolder {
            at: Instant::now(),
            msgs: msgs.clone(),
        });
    }
    Ok(msgs)
}

/// A folder (system or custom).
#[derive(Clone)]
struct Folder {
    name: String,
    label: String,
    /// RFC 6154 SPECIAL-USE attribute (e.g. "\\All"), empty for plain folders.
    attr: String,
}

/// A message in the selected folder (persistent UID + metadata).
#[derive(Clone)]
struct Msg {
    uid: u32,
    meta: Message,
}

struct Conn<S: AsyncRead + AsyncWrite + Unpin> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    async fn send(&mut self, s: &str) -> std::io::Result<()> {
        tokio::time::timeout(transport::WRITE_TIMEOUT, async {
            self.writer.write_all(s.as_bytes()).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "client write timed out"))?
    }

    async fn shutdown(&mut self) {
        let _ = tokio::time::timeout(transport::HANDSHAKE_TIMEOUT, self.writer.shutdown()).await;
    }

    async fn read_line(&mut self, timeout: Duration) -> std::io::Result<Option<String>> {
        transport::read_line(&mut self.reader, timeout, transport::LINE_LIMIT).await?
            .map(|bytes| String::from_utf8(bytes)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid IMAP command")))
            .transpose()
    }
}
/// Proton system folders (display name -> label ID -> RFC 6154 SPECIAL-USE attribute).
/// The attribute lets Thunderbird recognize special folders (notably "\All" for All Mail)
/// instead of treating them as ordinary mailboxes.
const SYSTEM_FOLDERS: &[(&str, &str, &str)] = &[
    ("INBOX", "0", ""),
    ("Archive", "6", "\\Archive"),
    ("Sent", "7", "\\Sent"),
    ("Drafts", "8", "\\Drafts"),
    ("Spam", "4", "\\Junk"),
    ("Trash", "3", "\\Trash"),
    ("Starred", "10", "\\Flagged"),
    ("All Mail", "5", "\\All"),
];

async fn build_folders(s: &Session) -> Vec<Folder> {
    let mut folders: Vec<Folder> = SYSTEM_FOLDERS
        .iter()
        .map(|(n, l, a)| Folder {
            name: n.to_string(),
            label: l.to_string(),
            attr: a.to_string(),
        })
        .collect();
    // Custom folders/labels (best-effort).
    if let Ok(labels) = s.client.list_labels().await {
        for l in labels {
            if folders.iter().any(|f| f.name.eq_ignore_ascii_case(&l.name)) {
                continue;
            }
            folders.push(Folder {
                name: l.name,
                label: l.id,
                attr: String::new(),
            });
        }
    }
    folders
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    username: &str,
    shared: SharedSession,
) -> anyhow::Result<()> {
    let (r, w) = split(stream);
    let mut c = Conn {
        reader: BufReader::new(r),
        writer: w,
    };
    c.send("* OK thunderbridge IMAP4rev1 ready\r\n").await?;

    let mut session: Option<Arc<Session>> = None;
    let mut folders: Vec<Folder> = Vec::new();
    let mut mailbox: Vec<Msg> = Vec::new();
    let mut selected_label: Option<String> = None;

    loop {
        let timeout = if session.is_some() { transport::COMMAND_TIMEOUT } else { transport::AUTH_TIMEOUT };
        let Some(line) = c.read_line(timeout).await? else { break };
        let line = Zeroizing::new(line);
        let (tag, rest) = split_tag(&line);
        if tag.is_empty() || tag.len() > 128 || !tag.bytes().all(|b| b.is_ascii_graphic()) {
            continue;
        }
        let (cmd, args) = split_cmd(rest);
        let cmd_up = cmd.to_ascii_uppercase();
        // "UID FETCH/STORE/SEARCH" sub-command split
        let (eff_cmd, eff_args, is_uid) = if cmd_up == "UID" {
            let (sub, rst) = split_cmd(args);
            (sub.to_ascii_uppercase(), rst, true)
        } else {
            (cmd_up.clone(), args, false)
        };

        match eff_cmd.as_str() {
            "CAPABILITY" => {
                c.send("* CAPABILITY IMAP4rev1 IDLE SPECIAL-USE LIST-EXTENDED\r\n").await?;
                c.send(&format!("{tag} OK CAPABILITY completed\r\n")).await?;
            }
            "LOGIN" => {
                let pass = {
                    let toks = Zeroizing::new(tokenize(eff_args));
                    Zeroizing::new(toks.get(1).cloned().unwrap_or_default())
                };
                match shared.session.open(username, &pass).await {
                    Ok(s) => {
                        folders = build_folders(&s).await;
                        session = Some(s);
                        c.send(&format!("{tag} OK LOGIN completed\r\n")).await?;
                    }
                    Err(_) => {
                        c.send(&format!("{tag} NO [AUTHENTICATIONFAILED] Authentication failed\r\n")).await?;
                    }
                }
            }
            "LOGOUT" => {
                c.send("* BYE thunderbridge logging out\r\n").await?;
                c.send(&format!("{tag} OK LOGOUT completed\r\n")).await?;
                break;
            }
            "NOOP" | "CHECK" => {
                c.send(&format!("{tag} OK {eff_cmd} completed\r\n")).await?;
            }
            "LIST" | "LSUB" => {
                for f in &folders {
                    let attrs = if f.attr.is_empty() {
                        "\\HasNoChildren".to_string()
                    } else {
                        format!("\\HasNoChildren {}", f.attr)
                    };
                    c.send(&format!(
                        "* {eff_cmd} ({attrs}) \"/\" {}\r\n",
                        q(&f.name)
                    ))
                    .await?;
                }
                c.send(&format!("{tag} OK {eff_cmd} completed\r\n")).await?;
            }
            "SELECT" | "EXAMINE" => {
                if session.is_none() {
                    c.send(&format!("{tag} NO not authenticated\r\n")).await?;
                    continue;
                }
                let name = unquote(eff_args.trim());
                let Some(folder) = folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&name))
                    .cloned()
                else {
                    c.send(&format!("{tag} NO no such mailbox\r\n")).await?;
                    continue;
                };
                let s = session.as_ref().unwrap().clone();
                match load_folder_cached(&shared, &s, &folder.label).await {
                    Ok(msgs) => {
                        mailbox = (*msgs).clone();
                        selected_label = Some(folder.label.clone());
                        let n = mailbox.len();
                        let (uidvalidity, uidnext) = shared.folder_ids(&folder.label);
                        let unseen = mailbox.iter().filter(|m| m.meta.unread != 0).count();
                        c.send(&format!("* {n} EXISTS\r\n")).await?;
                        c.send("* 0 RECENT\r\n").await?;
                        c.send("* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n").await?;
                        c.send("* OK [PERMANENTFLAGS (\\Seen \\Flagged \\Deleted)] limited\r\n").await?;
                        c.send(&format!("* OK [UIDVALIDITY {uidvalidity}] uids\r\n")).await?;
                        c.send(&format!("* OK [UIDNEXT {uidnext}] next\r\n")).await?;
                        c.send(&format!("* OK [UNSEEN {}] first unseen\r\n", unseen)).await?;
                        let access = if eff_cmd == "EXAMINE" { "READ-ONLY" } else { "READ-WRITE" };
                        c.send(&format!("{tag} OK [{access}] {eff_cmd} completed\r\n")).await?;
                    }
                    Err(_) => {
                        c.send(&format!("{tag} NO Could not load folder\r\n")).await?;
                    }
                }
            }
            "STATUS" => {
                // STATUS "<mbox>" (items)
                let name = unquote(eff_args.split('(').next().unwrap_or("INBOX").trim());
                let Some(folder) = folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&name))
                    .cloned()
                else {
                    c.send(&format!("{tag} NO no such mailbox\r\n")).await?;
                    continue;
                };
                let label = folder.label.clone();
                // Real counts: the currently selected folder is served from memory; any other
                // folder is loaded through the shared cache (cheap after a warm load) so
                // Thunderbird sees non-zero MESSAGES/UNSEEN for folders it never keeps selected,
                // notably All Mail. `uidnext`/`uidvalidity` are read after the load so a
                // first-time STATUS reports current UIDs.
                let (n, unseen) = if Some(&label) == selected_label.as_ref() {
                    let unseen = mailbox.iter().filter(|m| m.meta.unread != 0).count();
                    (mailbox.len(), unseen)
                } else if let Some(s) = session.as_ref() {
                    match load_folder_cached(&shared, s, &label).await {
                        Ok(msgs) => {
                            let unseen = msgs.iter().filter(|m| m.meta.unread != 0).count();
                            (msgs.len(), unseen)
                        }
                        Err(_) => (0, 0),
                    }
                } else {
                    (0, 0)
                };
                let (uidvalidity, uidnext) = shared.folder_ids(&label);
                c.send(&format!(
                    "* STATUS {} (MESSAGES {n} UIDNEXT {uidnext} UIDVALIDITY {uidvalidity} UNSEEN {unseen} RECENT 0)\r\n",
                    q(&name)
                ))
                .await?;
                c.send(&format!("{tag} OK STATUS completed\r\n")).await?;
            }
            "FETCH" => {
                if session.is_none() {
                    c.send(&format!("{tag} NO not authenticated\r\n")).await?;
                    continue;
                }
                handle_fetch(&mut c, session.as_ref().unwrap(), &mailbox, eff_args, is_uid).await?;
                c.send(&format!("{tag} OK FETCH completed\r\n")).await?;
            }
            "STORE" => {
                if let (Some(s), Some(label)) = (session.as_ref(), selected_label.as_ref()) {
                    handle_store(&mut c, s, &mut mailbox, label, eff_args, is_uid).await?;
                }
                c.send(&format!("{tag} OK STORE completed\r\n")).await?;
            }
            "SEARCH" => {
                // Simple: ALL -> all seq/uid
                let ids: Vec<String> = if is_uid {
                    mailbox.iter().map(|m| m.uid.to_string()).collect()
                } else {
                    (1..=mailbox.len()).map(|i| i.to_string()).collect()
                };
                c.send(&format!("* SEARCH {}\r\n", ids.join(" "))).await?;
                c.send(&format!("{tag} OK SEARCH completed\r\n")).await?;
            }
            "CLOSE" => {
                mailbox.clear();
                selected_label = None;
                c.send(&format!("{tag} OK CLOSE completed\r\n")).await?;
            }
            "IDLE" => {
                c.send("+ idling\r\n").await?;
                loop {
                    match c.read_line(transport::COMMAND_TIMEOUT).await? {
                        Some(l) if l.trim().eq_ignore_ascii_case("DONE") => break,
                        Some(_) => {}
                        None => return Ok(()),
                    }
                }
                c.send(&format!("{tag} OK IDLE terminated\r\n")).await?;
            }
            _ => {
                c.send(&format!("{tag} BAD unknown command\r\n")).await?;
            }
        }
    }
    c.shutdown().await;
    Ok(())
}

/// Fetches ALL of a folder's messages by paging, assigns persistent UIDs, sorts by UID.
/// Returns `(messages, complete)`. `complete` is false when a mid-folder API hiccup cut the
/// paging short; the caller then serves the partial listing but must NOT cache it, so the
/// next SELECT/STATUS retries instead of pinning a truncated folder for the cache TTL.
async fn load_folder(
    s: &Session,
    label: &str,
    shared: &SharedState,
) -> anyhow::Result<(Vec<Msg>, bool)> {
    // Safety backstop only. Loading the whole folder keeps the IMAP UID set stable (a
    // sliding "newest N" window would silently drop low-UID messages with no EXPUNGE, which
    // desyncs Thunderbird). A first cold load of a few thousand messages stays under
    // Thunderbird's connection timeout, and the shared cache makes every later SELECT cheap.
    const MAX_MESSAGES: usize = 50_000;
    let mut metas: Vec<Message> = Vec::new();
    let mut page = 0;
    let mut complete = true;
    loop {
        let (total, msgs) = match s.client.list_messages(label, page, 150).await {
            Ok(v) => v,
            // Tolerate a mid-folder API hiccup: return what we already have instead of
            // failing the whole SELECT, which would leave the folder empty in the client.
            // Mark the load incomplete so it is not cached.
            Err(_) if !metas.is_empty() => {
                complete = false;
                break;
            }
            Err(e) => return Err(e.into()),
        };
        let got = msgs.len();
        metas.extend(msgs);
        if got == 0 || metas.len() >= total as usize || metas.len() >= MAX_MESSAGES {
            break;
        }
        page += 1;
    }
    // Keep only the newest MAX_MESSAGES (metas are newest-first before the time sort).
    metas.truncate(MAX_MESSAGES);
    // Ascending time (oldest first) -> persistent UID; then order by UID.
    metas.sort_by_key(|m| m.time);
    let mut uidmap = shared.uids.lock().unwrap();
    let mut out: Vec<Msg> = metas
        .into_iter()
        .map(|m| {
            let uid = uidmap.uid_for(label, &m.id);
            Msg { uid, meta: m }
        })
        .collect();
    out.sort_by_key(|m| m.uid);
    uidmap.save(shared.namespace.as_deref())?;
    Ok((out, complete))
}

/// Resolves the FETCH set (seq or uid) and returns (seq, &Msg) pairs.
fn select_targets<'a>(set: &str, is_uid: bool, mailbox: &'a [Msg]) -> Vec<(usize, &'a Msg)> {
    let highest = if is_uid { mailbox.last().map_or(0, |message| message.uid) } else { mailbox.len() as u32 };
    let endpoint = |value: &str| {
        if value == "*" { Some(highest) } else { value.parse::<u32>().ok().filter(|n| *n != 0) }
    };
    let mut ranges: Vec<_> = set.split(',').filter_map(|part| {
        let (a, b) = part.split_once(':').unwrap_or((part, part));
        let (a, b) = (endpoint(a)?, endpoint(b)?);
        Some((a.min(b), a.max(b)))
    }).collect();
    ranges.sort_unstable();
    let mut ranges = ranges.into_iter().peekable();
    mailbox.iter().enumerate().filter_map(|(index, message)| {
        let sequence = index + 1;
        let key = if is_uid { message.uid } else { sequence as u32 };
        while ranges.peek().is_some_and(|&(_, end)| end < key) {
            ranges.next();
        }
        ranges.peek().filter(|&&(start, _)| start <= key).map(|_| (sequence, message))
    }).collect()
}

async fn handle_fetch<S: AsyncRead + AsyncWrite + Unpin + Send>(
    c: &mut Conn<S>,
    session: &Session,
    mailbox: &[Msg],
    args: &str,
    is_uid: bool,
) -> anyhow::Result<usize> {
    let (set, items) = split_once_ws(args);
    let items_up = items.to_ascii_uppercase();

    let targets = select_targets(set, is_uid, mailbox);
    let count = targets.len();
    for (seq, m) in targets {
        let msg = &m.meta;
        let mut parts: Vec<String> = Vec::new();

        if is_uid || items_up.contains("UID") {
            parts.push(format!("UID {}", m.uid));
        }
        if items_up.contains("FLAGS") {
            parts.push(format!("FLAGS ({})", flags_str(msg)));
        }
        if items_up.contains("RFC822.SIZE") {
            parts.push(format!("RFC822.SIZE {}", msg.size.max(0)));
        }
        if items_up.contains("INTERNALDATE") {
            parts.push(format!("INTERNALDATE \"{}\"", rfc2822_date(msg.time)));
        }
        if items_up.contains("ENVELOPE") {
            parts.push(format!("ENVELOPE {}", envelope(msg)));
        }
        if items_up.contains("BODYSTRUCTURE") {
            parts.push("BODYSTRUCTURE (\"text\" \"html\" (\"charset\" \"utf-8\") NIL NIL \"quoted-printable\" 0 0)".to_string());
        }

        let wants_body = (items_up.contains("RFC822") && !items_up.contains("RFC822.SIZE")
            && !items_up.contains("RFC822.HEADER"))
            || items_up.contains("BODY[]")
            || items_up.contains("BODY.PEEK[]");
        let wants_header = items_up.contains("BODY[HEADER")
            || items_up.contains("BODY.PEEK[HEADER")
            || items_up.contains("RFC822.HEADER");

        if wants_body {
            let raw = build_rfc822(session, msg).await;
            let section = if items_up.contains("RFC822") && !items_up.contains("BODY") {
                "RFC822"
            } else {
                "BODY[]"
            };
            parts.push(format!("{section} {{{}}}\r\n{raw}", raw.len()));
        } else if wants_header {
            let hdr = header_block(session, msg).await;
            let section = if items_up.contains("RFC822.HEADER") {
                "RFC822.HEADER"
            } else {
                "BODY[HEADER]"
            };
            parts.push(format!("{section} {{{}}}\r\n{hdr}", hdr.len()));
        }

        c.send(&format!("* {seq} FETCH ({})\r\n", parts.join(" "))).await?;
    }
    Ok(count)
}

async fn handle_store<S: AsyncRead + AsyncWrite + Unpin + Send>(
    c: &mut Conn<S>,
    session: &Session,
    mailbox: &mut [Msg],
    _label: &str,
    args: &str,
    is_uid: bool,
) -> anyhow::Result<()> {
    // STORE <set> <+FLAGS/-FLAGS/FLAGS[.SILENT]> (<flags>)
    let (set, rest) = split_once_ws(args);
    let rest_up = rest.to_ascii_uppercase();
    let add = rest_up.starts_with("+FLAGS");
    let remove = rest_up.starts_with("-FLAGS");
    let touches_seen = rest_up.contains("\\SEEN");
    let silent = rest_up.contains(".SILENT");

    // Target message indices
    let targets: Vec<usize> = {
        let max_seq = mailbox.len();
        let max_uid = mailbox.last().map(|m| m.uid).unwrap_or(0);
        let mut idxs = Vec::new();
        for part in set.split(',') {
            let (lo, hi) = if let Some((a, b)) = part.split_once(':') {
                let hidef = if is_uid { max_uid } else { max_seq as u32 };
                let lo = a.parse::<u32>().unwrap_or(1);
                let hi = if b == "*" { hidef } else { b.parse().unwrap_or(hidef) };
                (lo.min(hi), lo.max(hi))
            } else if part == "*" {
                let v = if is_uid { max_uid } else { max_seq as u32 };
                (v, v)
            } else {
                let v = part.parse::<u32>().unwrap_or(0);
                (v, v)
            };
            for (i, m) in mailbox.iter().enumerate() {
                let key = if is_uid { m.uid } else { (i + 1) as u32 };
                if key >= lo && key <= hi {
                    idxs.push(i);
                }
            }
        }
        idxs
    };

    if touches_seen && (add || remove) {
        let ids: Vec<String> = targets.iter().map(|&i| mailbox[i].meta.id.clone()).collect();
        let res = if add {
            session.client.mark_read(&ids).await
        } else {
            session.client.mark_unread(&ids).await
        };
        if res.is_ok() {
            for &i in &targets {
                mailbox[i].meta.unread = if add { 0 } else { 1 };
            }
        }
    }

    if !silent {
        for &i in &targets {
            let m = &mailbox[i];
            let seq = i + 1;
            c.send(&format!(
                "* {seq} FETCH (UID {} FLAGS ({}))\r\n",
                m.uid,
                flags_str(&m.meta)
            ))
            .await?;
        }
    }
    Ok(())
}

fn flags_str(msg: &Message) -> String {
    if msg.unread == 0 {
        "\\Seen".to_string()
    } else {
        String::new()
    }
}

/// Converts a Proton message to RFC822: original Header + decrypted body.
/// Fetches a full message, retrying a few times so a transient API hiccup
/// (rate limit, network) doesn't produce an empty body the client would cache.
async fn fetch_full(session: &Session, id: &str) -> Option<Message> {
    for attempt in 0..3u32 {
        match session.client.get_message(id).await {
            Ok(m) => return Some(m),
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(400 * (attempt as u64 + 1)))
                    .await;
            }
        }
    }
    None
}

async fn build_rfc822(session: &Session, meta: &Message) -> String {
    let full = match fetch_full(session, &meta.id).await {
        Some(m) => m,
        None => return synth_headers(meta) + "\r\n\r\n(message unavailable)",
    };
    let body = if full.is_encrypted == 0 {
        full.body.clone()
    } else {
        session
            .keyring
            .decrypt_body(&full.body)
            .unwrap_or_else(|_| "(could not decrypt)".to_string())
    };
    if !full.header.trim().is_empty() {
        format!("{}\r\n\r\n{}", full.header.trim_end(), body)
    } else {
        format!("{}\r\n\r\n{}", synth_headers(&full), body)
    }
}

async fn header_block(session: &Session, meta: &Message) -> String {
    match fetch_full(session, &meta.id).await {
        Some(m) if !m.header.trim().is_empty() => format!("{}\r\n\r\n", m.header.trim_end()),
        Some(m) => format!("{}\r\n\r\n", synth_headers(&m)),
        None => format!("{}\r\n\r\n", synth_headers(meta)),
    }
}

fn synth_headers(m: &Message) -> String {
    let from = m
        .sender
        .as_ref()
        .map(|s| fmt_addr(&s.name, &s.address))
        .unwrap_or_default();
    let to = m
        .to_list
        .iter()
        .map(|a| fmt_addr(&a.name, &a.address))
        .collect::<Vec<_>>()
        .join(", ");
    let ct = if m.mime_type.is_empty() {
        "text/html; charset=utf-8"
    } else {
        &m.mime_type
    };
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {}\r\nDate: {}\r\nContent-Type: {ct}\r\nMIME-Version: 1.0",
        header_value(&m.subject),
        rfc2822_date(m.time),
    )
}

fn fmt_addr(name: &str, addr: &str) -> String {
    if name.is_empty() {
        header_value(addr)
    } else {
        format!("{} <{}>", header_value(name), header_value(addr))
    }
}

fn envelope(m: &Message) -> String {
    let date = q(&rfc2822_date(m.time));
    let subject = q(&m.subject);
    let sender_slice = m.sender.as_slice();
    let from = addr_list(sender_slice);
    let sender = from.clone();
    let reply_to = from.clone();
    let to = addr_list(&m.to_list);
    let cc = addr_list(&m.cc_list);
    let bcc = addr_list(&m.bcc_list);
    format!("({date} {subject} {from} {sender} {reply_to} {to} {cc} {bcc} NIL NIL)")
}

fn addr_list(list: &[crate::proton::messages::MessageAddress]) -> String {
    if list.is_empty() {
        return "NIL".to_string();
    }
    let items: Vec<String> = list
        .iter()
        .map(|a| {
            let (mbox, host) = a.address.split_once('@').unwrap_or((&a.address, ""));
            format!("({} NIL {} {})", nstr(&a.name), q(mbox), q(host))
        })
        .collect();
    format!("({})", items.join(""))
}

// ---- parsing / formatting ----

fn split_tag(line: &str) -> (&str, &str) {
    line.split_once(' ').unwrap_or((line, ""))
}
fn split_cmd(rest: &str) -> (&str, &str) {
    rest.split_once(' ').unwrap_or((rest, ""))
}
fn split_once_ws(s: &str) -> (&str, &str) {
    let s = s.trim();
    s.split_once(' ').map(|(a, b)| (a.trim(), b.trim())).unwrap_or((s, ""))
}

fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for ch in s.chars() {
        match ch {
            '"' => in_q = !in_q,
            c if c.is_whitespace() && !in_q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

fn q(s: &str) -> String {
    format!("\"{}\"", header_value(s).replace('\\', "\\\\").replace('"', "\\\""))
}

fn header_value(value: &str) -> String {
    value.replace(['\r', '\n', '\0'], " ")
}
fn nstr(s: &str) -> String {
    if s.is_empty() {
        "NIL".to_string()
    } else {
        q(s)
    }
}

fn rfc2822_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (y, mo, d) = civil_from_days(days);
    let wd = ((days % 7 + 4) % 7 + 7) % 7;
    let wdn = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][wd as usize];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(mo - 1) as usize];
    format!("{wdn}, {d:02} {mon} {y} {h:02}:{m:02}:{s:02} +0000")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
