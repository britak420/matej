//! Local browser adapter: a loopback-only HTTP surface over typed commands.
//!
//! A browser is a convenient *renderer*, never an authority. This adapter is the
//! only way a page in the user's own browser reaches the node, and it is built
//! so a hostile web page, a hostile peer's content, or another local user cannot
//! turn it into anything more than the few typed commands below:
//!
//! * **Loopback only.** [`serve_loopback`] refuses a listener that is not bound
//!   to a loopback address.
//! * **Host and Origin checks** defeat DNS rebinding and cross-site requests:
//!   `Host` must be exactly `127.0.0.1:<port>` or `localhost:<port>`; any
//!   `Origin` on a state-changing request must be exactly the adapter's origin;
//!   a `Sec-Fetch-Site` of `cross-site`/`same-site` is refused.
//! * **Single-use bootstrap token.** Launching prints a one-time URL; first use
//!   exchanges it for an `HttpOnly; SameSite=Strict` session cookie and burns the
//!   token. A second use, a wrong token, or an expired one yields nothing.
//! * **CSRF token** (per session) is required, as a header, on every POST.
//! * **No generic capability.** The command set is a closed enum: node status,
//!   read one `mininet://` link, stop. There is no fetch-URL, no file access, no
//!   shell, no arbitrary-config command, and no request can name a route.
//! * **Strict, small HTTP.** Only `GET` and `POST`; origin-form targets from a
//!   fixed route table; no `Transfer-Encoding`; one `Host`; body, header and
//!   line limits; connection closed after each response.
//! * **Safe rendering.** Content from peers is data: the bundled page writes it
//!   with `textContent` only, the server JSON-escapes it, and the CSP forbids
//!   inline script, remote loads, framing and form posts.
//!
//! What this does not give: it is not authentication against other processes
//! running as the same OS user (they can read the process, the cookie jar, or
//! the launch token); it does not make the browser trustworthy; and it has had
//! no browser-driven or fuzz testing here. TLS is not used on loopback.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crate::name::MininetLink;
use crate::{AnonError, Result};

/// Largest request head (request line + headers).
pub const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Largest request body.
pub const MAX_BODY_BYTES: usize = 4 * 1024;
/// How long a bootstrap token is valid after launch (ms).
pub const BOOTSTRAP_TTL_MS: u64 = 120_000;
/// How long a session lasts (ms).
pub const SESSION_TTL_MS: u64 = 8 * 60 * 60 * 1000;
/// Most concurrent sessions.
pub const MAX_SESSIONS: usize = 4;

const COOKIE: &str = "mn_session";
const CSRF_HEADER: &str = "x-csrf-token";

/// The only operations a page can request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Report node status.
    Status,
    /// Read one persona label or object link.
    Read(MininetLink),
    /// Global stop.
    Stop,
}

/// What the node core answers. Implemented by the application; the adapter
/// holds no node state of its own.
pub trait LocalCore: Send + Sync + 'static {
    /// One short status line.
    fn status(&self) -> String;
    /// Read a link; returns `(title, text)` items as inert data. May block on
    /// network I/O, so it takes `&self`: other requests (above all Stop) must
    /// be able to run while a read is in progress.
    fn read(&self, link: &MininetLink) -> Result<Vec<(String, String)>>;
    /// Global stop. Must act immediately and be safe to call at any time,
    /// including from another thread while `read` is blocked.
    fn stop(&self);
}

/// A parsed request. Fields are already validated by [`parse_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `GET` or `POST`.
    pub method: String,
    /// Path (no query unless the route allows it).
    pub path: String,
    /// Raw query string, if any.
    pub query: Option<String>,
    /// Lowercased header names, trimmed values; no duplicates of security headers.
    pub headers: HashMap<String, String>,
    /// Body.
    pub body: Vec<u8>,
}

/// A response to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Extra headers (security headers are always added).
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parse and validate one HTTP/1.1 request from `bytes`.
pub fn parse_request(bytes: &[u8]) -> Result<Request> {
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(AnonError::Truncated)?;
    if split > MAX_HEAD_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    let head = std::str::from_utf8(&bytes[..split]).map_err(|_| AnonError::Malformed)?;
    if !head.is_ascii() || head.contains('\0') || head.contains('\n') && head.contains("\n\n") {
        return Err(AnonError::Malformed);
    }
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(AnonError::Malformed)?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = (
        parts.next().ok_or(AnonError::Malformed)?,
        parts.next().ok_or(AnonError::Malformed)?,
        parts.next().ok_or(AnonError::Malformed)?,
    );
    if parts.next().is_some() || version != "HTTP/1.1" {
        return Err(AnonError::Malformed);
    }
    if method != "GET" && method != "POST" {
        return Err(AnonError::CapabilityDenied);
    }
    if !target.starts_with('/') || target.starts_with("//") || target.contains('\\') {
        return Err(AnonError::Malformed);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (target, None),
    };
    if path.contains('%') || path.contains("..") || path.contains('#') {
        return Err(AnonError::Malformed);
    }
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(AnonError::Malformed); // obsolete line folding
        }
        let (name, value) = line.split_once(':').ok_or(AnonError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(AnonError::Malformed);
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim().to_string();
        if headers.insert(name.clone(), value).is_some() {
            // Duplicates of any header are ambiguous; refuse them all.
            return Err(AnonError::Malformed);
        }
    }
    if headers.contains_key("transfer-encoding") || headers.contains_key("expect") {
        return Err(AnonError::CapabilityDenied);
    }
    let body = &bytes[split + 4..];
    let declared = match headers.get("content-length") {
        Some(v) => {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || v.len() > 6 {
                return Err(AnonError::Malformed);
            }
            v.parse::<usize>().map_err(|_| AnonError::Malformed)?
        }
        None => 0,
    };
    if declared > MAX_BODY_BYTES {
        return Err(AnonError::LimitExceeded);
    }
    if method == "GET" && declared != 0 {
        return Err(AnonError::Malformed);
    }
    if body.len() < declared {
        return Err(AnonError::Truncated);
    }
    if body.len() > declared {
        return Err(AnonError::TrailingBytes);
    }
    Ok(Request {
        method: method.to_string(),
        path: path.to_string(),
        query,
        headers,
        body: body.to_vec(),
    })
}

/// JSON string escaping (RFC 8259) plus `<`, `>`, `&` so output is also safe if
/// ever embedded in HTML by mistake.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn random_hex() -> Result<String> {
    Ok(mini_crypto::random_32()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

struct Session {
    id: String,
    csrf: String,
    /// Origin-scoped capability, handed to the page in the URL *fragment* (so
    /// it is never sent to any server, including another service on this
    /// host) and required as a header on every API call. A cookie alone, which
    /// the browser also sends to other ports on the same host, is not enough.
    capability: String,
    expires_at_ms: u64,
}

struct Bootstrap {
    token: String,
    expires_at_ms: u64,
    failures: u32,
}

#[derive(Default)]
struct State {
    bootstrap: Option<Bootstrap>,
    sessions: Vec<Session>,
}

/// Wrong launch-token guesses tolerated before the token is withdrawn.
const MAX_BOOTSTRAP_FAILURES: u32 = 8;
/// Most connections handled at once.
const MAX_CONNECTIONS: usize = 8;
/// Absolute time allowed to receive one HTTP request.
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
/// Most result items rendered, and most JSON bytes returned, for one read.
const MAX_SHOWN_ITEMS: usize = 256;
const MAX_RESPONSE_JSON_BYTES: usize = 1024 * 1024;

const CAPABILITY_HEADER: &str = "x-capability";

/// Adapter state: one outstanding bootstrap token and a few sessions. All
/// methods take `&self`; the small piece of mutable state is behind a mutex
/// that is never held across a call into the core.
pub struct Adapter<C: LocalCore> {
    core: Arc<C>,
    port: u16,
    state: Mutex<State>,
}

impl<C: LocalCore> Adapter<C> {
    /// A new adapter for `core` listening on loopback `port`.
    pub fn new(core: C, port: u16) -> Result<Self> {
        Self::from_arc(Arc::new(core), port)
    }

    /// As [`Self::new`], for a core the host also keeps a handle to (so it can
    /// stop it from another thread).
    pub fn from_arc(core: Arc<C>, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(AnonError::Malformed);
        }
        Ok(Self {
            core,
            port,
            state: Mutex::new(State::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Mint a fresh single-use launch URL, replacing any earlier unused token.
    pub fn launch_url(&self, now_ms: u64) -> Result<String> {
        let token = random_hex()?;
        self.lock().bootstrap = Some(Bootstrap {
            token: token.clone(),
            expires_at_ms: now_ms + BOOTSTRAP_TTL_MS,
            failures: 0,
        });
        Ok(format!(
            "http://127.0.0.1:{}/bootstrap?t={token}",
            self.port
        ))
    }

    /// The core (for the host application).
    pub fn core(&self) -> &C {
        &self.core
    }

    fn origin_ok(&self, value: &str) -> bool {
        value == format!("http://127.0.0.1:{}", self.port)
            || value == format!("http://localhost:{}", self.port)
    }

    fn host_ok(&self, value: &str) -> bool {
        value == format!("127.0.0.1:{}", self.port) || value == format!("localhost:{}", self.port)
    }

    /// The session a request belongs to: a valid cookie, and (when
    /// `need_capability`) the matching capability header. Returns the values
    /// the caller needs, copied out so the lock is not held afterwards.
    fn authenticate(
        &self,
        req: &Request,
        now_ms: u64,
        need_capability: bool,
    ) -> Option<(String, String)> {
        let cookies = req.headers.get("cookie")?;
        let id = cookies.split(';').find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == COOKIE).then_some(v)
        })?;
        let state = self.lock();
        let session = state
            .sessions
            .iter()
            .find(|s| s.expires_at_ms > now_ms && ct_eq(&s.id, id))?;
        if need_capability {
            match req.headers.get(CAPABILITY_HEADER) {
                Some(c) if ct_eq(c, &session.capability) => {}
                _ => return None,
            }
        }
        Some((session.csrf.clone(), session.capability.clone()))
    }

    /// Handle one parsed request.
    pub fn handle(&self, req: &Request, now_ms: u64) -> Response {
        // Rebinding and cross-site defences come before routing.
        match req.headers.get("host") {
            Some(h) if self.host_ok(h) => {}
            _ => return plain(421, "misdirected request"),
        }
        if let Some(site) = req.headers.get("sec-fetch-site") {
            if site != "same-origin" && site != "none" {
                return plain(403, "cross-site request refused");
            }
        }
        if req.method == "POST" {
            match req.headers.get("origin") {
                Some(o) if self.origin_ok(o) => {}
                _ => return plain(403, "origin refused"),
            }
        } else if let Some(o) = req.headers.get("origin") {
            if !self.origin_ok(o) {
                return plain(403, "origin refused");
            }
        }
        self.lock().sessions.retain(|s| s.expires_at_ms > now_ms);

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/bootstrap") => self.bootstrap_route(req, now_ms),
            ("GET", "/") => self.page(req, now_ms),
            ("GET", "/app.js") => asset("application/javascript; charset=utf-8", APP_JS),
            ("GET", "/app.css") => asset("text/css; charset=utf-8", APP_CSS),
            ("GET", "/api/session") => self.session_info(req, now_ms),
            ("POST", "/api/command") => self.command(req, now_ms),
            (_, "/bootstrap" | "/" | "/app.js" | "/app.css" | "/api/session" | "/api/command") => {
                plain(405, "method not allowed")
            }
            _ => plain(404, "not found"),
        }
    }

    fn bootstrap_route(&self, req: &Request, now_ms: u64) -> Response {
        let given = req
            .query
            .as_deref()
            .and_then(|q| q.strip_prefix("t="))
            .unwrap_or("");
        let (Ok(id), Ok(csrf), Ok(capability)) = (random_hex(), random_hex(), random_hex()) else {
            return plain(500, "internal error");
        };
        let mut state = self.lock();
        // Only a correct, unexpired token is consumed. A wrong guess does not
        // burn it (that would let any local socket client deny the owner's
        // login without knowing the token), but guesses are counted and the
        // token is withdrawn after a few: re-launch to get a new one.
        let Some(b) = state.bootstrap.as_mut() else {
            return plain(403, "invalid or used launch link");
        };
        if now_ms > b.expires_at_ms {
            state.bootstrap = None;
            return plain(403, "invalid or used launch link");
        }
        if !ct_eq(&b.token, given) {
            b.failures += 1;
            if b.failures >= MAX_BOOTSTRAP_FAILURES {
                state.bootstrap = None;
            }
            return plain(403, "invalid or used launch link");
        }
        state.bootstrap = None;
        if state.sessions.len() >= MAX_SESSIONS {
            state.sessions.remove(0);
        }
        state.sessions.push(Session {
            id: id.clone(),
            csrf,
            capability: capability.clone(),
            expires_at_ms: now_ms + SESSION_TTL_MS,
        });
        drop(state);
        let mut r = plain(303, "");
        // The capability travels in the fragment: browsers never send it to a
        // server, so another service on this host cannot observe it.
        r.headers
            .push(("Location".into(), format!("/#{capability}")));
        r.headers.push((
            "Set-Cookie".into(),
            format!("{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"),
        ));
        r
    }

    fn page(&self, req: &Request, now_ms: u64) -> Response {
        if self.authenticate(req, now_ms, false).is_none() {
            return plain(403, "open the launch link printed by the node");
        }
        asset("text/html; charset=utf-8", APP_HTML)
    }

    fn session_info(&self, req: &Request, now_ms: u64) -> Response {
        match self.authenticate(req, now_ms, true) {
            Some((csrf, _)) => json(200, &format!("{{\"csrf\":{}}}", json_escape(&csrf))),
            None => plain(403, "no session"),
        }
    }

    fn command(&self, req: &Request, now_ms: u64) -> Response {
        let Some((csrf, _)) = self.authenticate(req, now_ms, true) else {
            return plain(403, "no session");
        };
        match req.headers.get(CSRF_HEADER) {
            Some(t) if ct_eq(t, &csrf) => {}
            _ => return plain(403, "csrf token required"),
        }
        if req.headers.get("content-type").map(String::as_str)
            != Some("application/x-www-form-urlencoded")
        {
            return plain(415, "unsupported content type");
        }
        let command = match parse_command(&req.body) {
            Ok(c) => c,
            Err(_) => return plain(400, "bad command"),
        };
        // No adapter lock is held from here on: a blocked read must not stop
        // a Stop request from being served.
        match command {
            Command::Status => json(
                200,
                &format!("{{\"status\":{}}}", json_escape(&self.core.status())),
            ),
            Command::Stop => {
                self.core.stop();
                json(200, "{\"stopped\":true}")
            }
            Command::Read(link) => match self.core.read(&link) {
                Ok(items) => {
                    let mut body: Vec<String> = items
                        .iter()
                        .take(MAX_SHOWN_ITEMS)
                        .map(|(t, x)| {
                            format!(
                                "{{\"title\":{},\"text\":{}}}",
                                json_escape(t),
                                json_escape(x)
                            )
                        })
                        .collect();
                    while body.iter().map(String::len).sum::<usize>() > MAX_RESPONSE_JSON_BYTES {
                        body.pop();
                    }
                    json(200, &format!("{{\"items\":[{}]}}", body.join(",")))
                }
                // One coarse answer: absent and unapproved look the same.
                Err(_) => json(404, "{\"error\":\"not available\"}"),
            },
        }
    }
}

/// Decode one `application/x-www-form-urlencoded` value in a single pass. Only
/// `%XX` escapes are accepted; `+` is refused (no value in this protocol
/// contains a space), the result must be printable ASCII, and a decoded `%`
/// is refused so an escape cannot be smuggled through a second decoding.
fn form_decode(raw: &str) -> Result<String> {
    if raw.len() > 1024 {
        return Err(AnonError::LimitExceeded);
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let decoded = match b {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).ok_or(AnonError::Malformed)?;
                let hex = std::str::from_utf8(hex).map_err(|_| AnonError::Malformed)?;
                i += 3;
                u8::from_str_radix(hex, 16).map_err(|_| AnonError::Malformed)?
            }
            b'+' => return Err(AnonError::Malformed),
            _ => {
                i += 1;
                b
            }
        };
        if !(0x21..=0x7e).contains(&decoded) || decoded == b'%' {
            return Err(AnonError::Malformed);
        }
        out.push(decoded as char);
    }
    Ok(out)
}

fn parse_command(body: &[u8]) -> Result<Command> {
    let text = std::str::from_utf8(body).map_err(|_| AnonError::Malformed)?;
    let mut cmd = None;
    let mut link = None;
    for pair in text.split('&') {
        let (k, v) = pair.split_once('=').ok_or(AnonError::Malformed)?;
        match k {
            "op" if cmd.is_none() => cmd = Some(form_decode(v)?),
            "link" if link.is_none() => link = Some(form_decode(v)?),
            _ => return Err(AnonError::Malformed),
        }
    }
    match (cmd.as_deref(), link) {
        (Some("status"), None) => Ok(Command::Status),
        (Some("stop"), None) => Ok(Command::Stop),
        (Some("read"), Some(l)) => Ok(Command::Read(MininetLink::parse(&l)?)),
        _ => Err(AnonError::Malformed),
    }
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn secure(mut r: Response) -> Response {
    for (k, v) in [
        ("Content-Security-Policy", CSP),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("X-Frame-Options", "DENY"),
        ("Connection", "close"),
    ] {
        r.headers.push((k.into(), v.into()));
    }
    r
}

fn plain(status: u16, text: &str) -> Response {
    secure(Response {
        status,
        headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
        body: text.as_bytes().to_vec(),
    })
}

fn json(status: u16, body: &str) -> Response {
    secure(Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    })
}

fn asset(content_type: &str, body: &str) -> Response {
    secure(Response {
        status: 200,
        headers: vec![("Content-Type".into(), content_type.into())],
        body: body.as_bytes().to_vec(),
    })
}

/// Serialise a response.
pub fn write_response(r: &Response) -> Vec<u8> {
    let reason = match r.status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        _ => "Internal Server Error",
    };
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", r.status);
    for (k, v) in &r.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", r.body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&r.body);
    bytes
}

/// Serve connections on a loopback listener until `stop` returns true. Each
/// connection is handled on its own thread (bounded), so a read blocked on
/// the network never prevents a Stop request from being served. Refuses a
/// listener bound to a non-loopback address.
pub fn serve_loopback<C: LocalCore>(
    listener: &TcpListener,
    adapter: &Arc<Adapter<C>>,
    now: fn() -> u64,
    stop: impl FnMut() -> bool,
) -> Result<()> {
    serve_loopback_with(listener, adapter, now, stop, REQUEST_DEADLINE)
}

fn serve_loopback_with<C: LocalCore>(
    listener: &TcpListener,
    adapter: &Arc<Adapter<C>>,
    now: fn() -> u64,
    mut stop: impl FnMut() -> bool,
    request_deadline: std::time::Duration,
) -> Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() || addr.port() != adapter.port {
        return Err(AnonError::ProfileDenied);
    }
    // Poll, so a stop (or a supervised-process failure) ends the loop without
    // needing one more connection to arrive.
    listener.set_nonblocking(true)?;
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    while !stop() {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if active.load(std::sync::atomic::Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue; // dropped: too many in flight
        }
        active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (adapter, active) = (adapter.clone(), active.clone());
        std::thread::spawn(move || {
            let _ = handle_connection(&adapter, stream, now, request_deadline);
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
    // Give in-flight responses (notably the Stop acknowledgement) a moment.
    let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while active.load(std::sync::atomic::Ordering::SeqCst) > 0 && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(())
}

fn handle_connection<C: LocalCore>(
    adapter: &Adapter<C>,
    mut stream: std::net::TcpStream,
    now: fn() -> u64,
    request_deadline: std::time::Duration,
) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(request_deadline))?;
    stream.set_write_timeout(Some(request_deadline))?;
    // The whole request must arrive by an absolute deadline: per-read timeouts
    // alone let a client that dribbles bytes hold a worker indefinitely.
    let guard =
        crate::profile::DeadlineGuard::start(stream.try_clone()?, request_deadline, || false);
    let parsed = read_request(&mut stream);
    drop(guard);
    let response = match parsed {
        Ok(req) => adapter.handle(&req, now()),
        Err(_) => plain(400, "bad request"),
    };
    stream.write_all(&write_response(&response))?;
    Ok(())
}

fn read_request<R: Read>(stream: &mut R) -> Result<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match parse_request(&buf) {
            Ok(r) => return Ok(r),
            Err(AnonError::Truncated) => {}
            Err(e) => return Err(e),
        }
        if buf.len() > MAX_HEAD_BYTES + MAX_BODY_BYTES {
            return Err(AnonError::LimitExceeded);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(AnonError::Truncated);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

const APP_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Mininet</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body>\
<h1>Mininet</h1><p id=\"status\">connecting…</p>\
<form id=\"read\"><input id=\"link\" autocomplete=\"off\" placeholder=\"mininet://…\">\
<button type=\"submit\">Read</button></form><button id=\"stop\">Stop node</button>\
<div id=\"out\"></div><script src=\"/app.js\"></script></body></html>";

const APP_CSS: &str =
    "body{font-family:system-ui,sans-serif;max-width:48rem;margin:2rem auto;padding:0 1rem}\
input{width:70%}article{border:1px solid #888;padding:.5rem;margin:.5rem 0;white-space:pre-wrap}";

/// Page script. Every piece of peer-supplied text reaches the DOM through
/// `textContent` only; there is no `innerHTML`, `eval`, or dynamic URL. The
/// per-session capability arrives in the URL fragment, is moved into memory
/// and removed from the address bar, and is sent as a header on every call.
const APP_JS: &str = "(function(){'use strict';\
var cap=location.hash.slice(1);history.replaceState(null,'',location.pathname);var csrf='';\
function call(path,method,body){var h={'X-Capability':cap};\
if(method==='POST'){h['Content-Type']='application/x-www-form-urlencoded';h['X-CSRF-Token']=csrf;}\
return fetch(path,{method:method,credentials:'same-origin',headers:h,body:body})\
.then(function(r){return r.json().catch(function(){return {error:'unexpected response'};});},\
function(){return {error:'request failed'};});}\
function show(items){var o=document.getElementById('out');o.textContent='';\
items.forEach(function(i){var a=document.createElement('article');\
var h=document.createElement('strong');h.textContent=i.title;a.appendChild(h);\
var t=document.createElement('div');t.textContent=i.text;a.appendChild(t);o.appendChild(a);});}\
call('/api/session','GET').then(function(s){if(!s.csrf){return {status:'not signed in'};}\
csrf=s.csrf;return call('/api/command','POST','op=status');})\
.then(function(s){document.getElementById('status').textContent=s.status||s.error||'';});\
document.getElementById('read').addEventListener('submit',function(e){e.preventDefault();\
call('/api/command','POST','op=read&link='+encodeURIComponent(document.getElementById('link').value))\
.then(function(r){show(r.items||[{title:'',text:'Not available.'}]);});});\
document.getElementById('stop').addEventListener('click',function(){call('/api/command','POST','op=stop')\
.then(function(){document.getElementById('status').textContent='stopped';});});})();";

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A fake core. `read` can be made to block until the core is stopped, to
    /// prove Stop is served while a read is in flight.
    struct Core {
        stopped: AtomicBool,
        reads: Mutex<Vec<String>>,
        block_reads: bool,
    }
    impl LocalCore for Core {
        fn status(&self) -> String {
            "ok <b>x</b>".into()
        }
        fn read(&self, link: &MininetLink) -> Result<Vec<(String, String)>> {
            self.reads.lock().unwrap().push(link.to_link());
            if self.block_reads {
                for _ in 0..200 {
                    if self.stopped.load(Ordering::SeqCst) {
                        return Err(AnonError::Stopped);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
            Ok(vec![(
                "<script>alert(1)</script>".into(),
                "\"quoted\" </script> & \u{2028}".into(),
            )])
        }
        fn stop(&self) {
            self.stopped.store(true, Ordering::SeqCst);
        }
    }

    const PORT: u16 = 7001;
    const T0: u64 = 1_000;

    fn core(block_reads: bool) -> Core {
        Core {
            stopped: AtomicBool::new(false),
            reads: Mutex::new(vec![]),
            block_reads,
        }
    }

    fn adapter() -> Adapter<Core> {
        Adapter::new(core(false), PORT).unwrap()
    }

    fn get(path: &str, extra: &[(&str, &str)]) -> Request {
        let mut h = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n");
        for (k, v) in extra {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        h.push_str("\r\n");
        parse_request(h.as_bytes()).unwrap()
    }

    fn post(path: &str, extra: &[(&str, &str)], body: &str) -> Request {
        let mut h = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        h.push_str("\r\n");
        h.push_str(body);
        parse_request(h.as_bytes()).unwrap()
    }

    /// What a browser's `encodeURIComponent` produces for the characters a
    /// link contains.
    fn encode_component(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    }

    struct Login {
        cookie: String,
        capability: String,
        csrf: String,
    }

    /// Complete the bootstrap the way the page does: the capability comes from
    /// the redirect's *fragment*, the csrf token from `/api/session`.
    fn login(a: &Adapter<Core>) -> Login {
        let url = a.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let r = a.handle(&get(&format!("/bootstrap?t={token}"), &[]), T0 + 1);
        assert_eq!(r.status, 303);
        let location = r
            .headers
            .iter()
            .find(|(k, _)| k == "Location")
            .unwrap()
            .1
            .clone();
        let capability = location.strip_prefix("/#").expect(&location).to_string();
        let cookie = r
            .headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .clone();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("Domain"));
        assert!(
            !cookie.contains(&capability),
            "the capability must never travel in a cookie"
        );
        let cookie = cookie.split(';').next().unwrap().to_string();
        let s = a.handle(
            &get(
                "/api/session",
                &[("Cookie", &cookie), ("X-Capability", &capability)],
            ),
            T0 + 2,
        );
        assert_eq!(s.status, 200);
        let body = String::from_utf8(s.body).unwrap();
        let csrf = body.split('"').nth(3).unwrap().to_string();
        Login {
            cookie,
            capability,
            csrf,
        }
    }

    fn cmd(l: &Login, body: &str) -> Request {
        post(
            "/api/command",
            &[
                ("Cookie", &l.cookie),
                ("X-Capability", &l.capability),
                ("X-CSRF-Token", &l.csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body,
        )
    }

    fn some_link() -> String {
        let did = did_mini::Controller::incept_single_from_seeds(&[1; 32], &[2; 32])
            .unwrap()
            .did();
        MininetLink {
            persona: crate::name::PersonaLabel::from_did(&did).unwrap(),
            object: None,
        }
        .to_link()
    }

    #[test]
    fn the_launch_token_is_single_use_expires_and_a_wrong_guess_does_not_burn_it() {
        let a = adapter();
        let url = a.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let path = format!("/bootstrap?t={token}");
        assert_eq!(a.handle(&get(&path, &[]), T0 + 1).status, 303);
        assert_eq!(a.handle(&get(&path, &[]), T0 + 2).status, 403, "reuse");
        // Expired.
        let url = a.launch_url(T0).unwrap();
        let t2 = url.split("t=").nth(1).unwrap();
        let late = a.handle(
            &get(&format!("/bootstrap?t={t2}"), &[]),
            T0 + BOOTSTRAP_TTL_MS + 1,
        );
        assert_eq!(late.status, 403);
        // A wrong guess does NOT consume the owner's token: another local
        // process cannot lock the owner out by guessing.
        let url = a.launch_url(T0).unwrap();
        let t3 = url.split("t=").nth(1).unwrap().to_string();
        assert_eq!(a.handle(&get("/bootstrap?t=nope", &[]), T0 + 1).status, 403);
        assert_eq!(
            a.handle(&get(&format!("/bootstrap?t={t3}"), &[]), T0 + 2)
                .status,
            303
        );
        // But a run of wrong guesses withdraws it.
        let url = a.launch_url(T0).unwrap();
        let t4 = url.split("t=").nth(1).unwrap().to_string();
        for _ in 0..MAX_BOOTSTRAP_FAILURES {
            assert_eq!(a.handle(&get("/bootstrap?t=nope", &[]), T0 + 1).status, 403);
        }
        assert_eq!(
            a.handle(&get(&format!("/bootstrap?t={t4}"), &[]), T0 + 2)
                .status,
            403
        );
        // No token at all.
        assert_eq!(a.handle(&get("/bootstrap", &[]), T0).status, 403);
    }

    #[test]
    fn the_shipped_pages_form_encoding_reaches_the_core_as_the_original_link() {
        let a = adapter();
        let l = login(&a);
        assert_eq!(
            a.handle(&get("/", &[("Cookie", &l.cookie)]), T0 + 3).status,
            200
        );
        let s = a.handle(&cmd(&l, "op=status"), T0 + 4);
        assert_eq!(s.status, 200);
        assert!(String::from_utf8_lossy(&s.body).contains("\\u003cb\\u003e"));

        // Exactly what `'op=read&link='+encodeURIComponent(link)` sends.
        let link = some_link();
        let body = format!("op=read&link={}", encode_component(&link));
        assert!(body.contains("%3A%2F%2F"), "{body}");
        let r = a.handle(&cmd(&l, &body), T0 + 5);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let out = String::from_utf8(r.body).unwrap();
        assert!(
            !out.contains('<') && !out.contains('>') && !out.contains('&'),
            "{out}"
        );
        assert!(out.contains("\\u003cscript\\u003e") && out.contains("\\u2028"));
        assert_eq!(a.core().reads.lock().unwrap().as_slice(), [link]);
        assert_eq!(a.handle(&cmd(&l, "op=stop"), T0 + 6).status, 200);
        assert!(a.core().stopped.load(Ordering::SeqCst));
    }

    #[test]
    fn form_decoding_is_one_pass_bounded_and_refuses_smuggling() {
        assert_eq!(form_decode("a%2Fb").unwrap(), "a/b");
        assert_eq!(form_decode("plain-value_1.~").unwrap(), "plain-value_1.~");
        for bad in [
            "a%252Fb", // decodes to a literal %: a second decode would change it
            "a%25b", "a+b", // no spaces in this protocol
            "a%2", // truncated escape
            "a%zz", "a%", "a%00b",   // control byte
            "a%20b",   // space
            "a%C3%A9", // non-ASCII
            "\u{e9}",
        ] {
            assert!(form_decode(bad).is_err(), "{bad}");
        }
        assert_eq!(
            form_decode(&"a".repeat(1025)).unwrap_err(),
            AnonError::LimitExceeded
        );
    }

    #[test]
    fn the_command_set_is_closed_and_duplicates_are_refused() {
        let a = adapter();
        let l = login(&a);
        let link = encode_component(&some_link());
        for body in [
            "op=fetch&url=http%3A%2F%2Fexample.com".to_string(),
            "op=shell&arg=ls".to_string(),
            "op=set_profile&profile=direct".to_string(),
            "op=read".to_string(),
            "op=read&link=https%3A%2F%2Fexample.com%2F".to_string(),
            "op=read&link=mininet%3A%2F%2Fx.mininet.alt%2F".to_string(),
            "op=status&extra=1".to_string(),
            "op=status&op=stop".to_string(),
            format!("op=read&link={link}&link={link}"),
            String::new(),
            "link=mininet%3A%2F%2Fx".to_string(),
            "op=read&link=mininet%253A%252F%252Fx".to_string(),
            "op=read&link=mininet://x+y".to_string(),
        ] {
            let r = a.handle(&cmd(&l, &body), T0 + 3);
            assert_eq!(r.status, 400, "{body}");
        }
        assert!(!a.core().stopped.load(Ordering::SeqCst));
    }

    #[test]
    fn a_cookie_alone_is_not_a_capability() {
        let a = adapter();
        let l = login(&a);
        // Replaying only the cookie (what another service on this host could
        // have observed) obtains neither the csrf token nor any command.
        let cookie_only = get("/api/session", &[("Cookie", &l.cookie)]);
        assert_eq!(a.handle(&cookie_only, T0 + 3).status, 403);
        let no_cap = post(
            "/api/command",
            &[
                ("Cookie", &l.cookie),
                ("X-CSRF-Token", &l.csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&no_cap, T0 + 3).status, 403);
        let wrong_cap = post(
            "/api/command",
            &[
                ("Cookie", &l.cookie),
                ("X-Capability", "0000"),
                ("X-CSRF-Token", &l.csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&wrong_cap, T0 + 3).status, 403);
        assert!(!a.core().stopped.load(Ordering::SeqCst));
        // The page itself is static and needs only the cookie.
        assert_eq!(
            a.handle(&get("/", &[("Cookie", &l.cookie)]), T0 + 3).status,
            200
        );
    }

    #[test]
    fn dns_rebinding_wrong_host_and_cross_site_requests_are_refused() {
        let a = adapter();
        let l = login(&a);
        for host in [
            "evil.example",
            "127.0.0.1",
            "127.0.0.1:7002",
            "localhost",
            "[::1]:7001",
        ] {
            let r = parse_request(
                format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nCookie: {}\r\n\r\n",
                    l.cookie
                )
                .as_bytes(),
            )
            .unwrap();
            assert_eq!(a.handle(&r, T0 + 3).status, 421, "{host}");
        }
        let r = parse_request(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(a.handle(&r, T0).status, 421);
        assert_eq!(
            a.handle(
                &get(
                    "/",
                    &[("Cookie", &l.cookie), ("Sec-Fetch-Site", "cross-site")]
                ),
                T0 + 3
            )
            .status,
            403
        );
        assert_eq!(
            a.handle(
                &get(
                    "/",
                    &[("Cookie", &l.cookie), ("Origin", "http://evil.example")]
                ),
                T0 + 3
            )
            .status,
            403
        );
        for origin in [None, Some("http://evil.example")] {
            let mut extra = vec![
                ("Cookie", l.cookie.as_str()),
                ("X-Capability", l.capability.as_str()),
                ("X-CSRF-Token", l.csrf.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ];
            if let Some(o) = origin {
                extra.push(("Origin", o));
            }
            assert_eq!(
                a.handle(&post("/api/command", &extra, "op=stop"), T0 + 3)
                    .status,
                403
            );
        }
        assert!(!a.core().stopped.load(Ordering::SeqCst));
    }

    #[test]
    fn a_command_needs_a_session_a_csrf_token_and_the_right_content_type() {
        let a = adapter();
        let l = login(&a);
        let base = |cookie: Option<&str>, csrf: &str, ct: &str| {
            let mut extra = vec![
                ("X-Capability", l.capability.as_str()),
                ("X-CSRF-Token", csrf),
                ("Content-Type", ct),
            ];
            let origin = format!("http://127.0.0.1:{PORT}");
            let mut owned = vec![];
            if let Some(c) = cookie {
                owned.push(c.to_string());
            }
            extra.push(("Origin", origin.as_str()));
            if let Some(c) = owned.first() {
                extra.push(("Cookie", c.as_str()));
            }
            post("/api/command", &extra, "op=stop")
        };
        let ok_ct = "application/x-www-form-urlencoded";
        assert_eq!(a.handle(&base(None, &l.csrf, ok_ct), T0 + 3).status, 403);
        assert_eq!(
            a.handle(&base(Some(&l.cookie), "wrong", ok_ct), T0 + 3)
                .status,
            403
        );
        assert_eq!(
            a.handle(&base(Some(&l.cookie), &l.csrf, "text/plain"), T0 + 3)
                .status,
            415
        );
        assert_eq!(
            a.handle(
                &base(Some(&l.cookie), &l.csrf, ok_ct),
                T0 + SESSION_TTL_MS + 10
            )
            .status,
            403,
            "expired"
        );
        assert!(!a.core().stopped.load(Ordering::SeqCst));
    }

    #[test]
    fn unknown_paths_and_methods_are_refused() {
        let a = adapter();
        let l = login(&a);
        for p in [
            "/etc/passwd",
            "/api",
            "/api/command/",
            "/admin",
            "/app.js.map",
        ] {
            assert_eq!(
                a.handle(&get(p, &[("Cookie", &l.cookie)]), T0 + 3).status,
                404,
                "{p}"
            );
        }
        let r = parse_request(
            format!(
                "POST /app.js HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(a.handle(&r, T0).status, 405);
        for m in ["PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE"] {
            let raw = format!("{m} / HTTP/1.1\r\nHost: x\r\n\r\n");
            assert_eq!(
                parse_request(raw.as_bytes()).unwrap_err(),
                AnonError::CapabilityDenied
            );
        }
    }

    #[test]
    fn the_parser_rejects_smuggling_and_malformed_shapes() {
        let bad: &[&[u8]] = &[
            b"GET / HTTP/1.0\r\nHost: a\r\n\r\n",
            b"GET http://127.0.0.1:7001/ HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET //evil/ HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a/../b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a%2e%2e/b HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /\\x HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n folded: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost a\r\n\r\n",
            b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4097\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nxx",
            b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx",
            "GET /\u{e9} HTTP/1.1\r\nHost: a\r\n\r\n".as_bytes(),
        ];
        for raw in bad {
            assert!(
                parse_request(raw).is_err(),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        for raw in [
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n",
        ] {
            assert_eq!(
                parse_request(raw.as_bytes()).unwrap_err(),
                AnonError::CapabilityDenied
            );
        }
        assert_eq!(
            parse_request(b"POST / HTTP/1.1\r\nHost: a\r\n").unwrap_err(),
            AnonError::Truncated
        );
        assert!(parse_request(&vec![b'a'; MAX_HEAD_BYTES + 10]).is_err());
        let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
        long.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES));
        long.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_request(&long).unwrap_err(), AnonError::LimitExceeded);
    }

    #[test]
    fn every_response_carries_the_hardening_headers() {
        let a = adapter();
        let l = login(&a);
        for r in [
            a.handle(&get("/", &[("Cookie", &l.cookie)]), T0 + 3),
            a.handle(&get("/nope", &[]), T0 + 3),
            a.handle(&get("/app.js", &[]), T0 + 3),
        ] {
            let h: HashMap<_, _> = r.headers.iter().cloned().collect();
            let csp = &h["Content-Security-Policy"];
            assert!(csp.contains("default-src 'none'") && csp.contains("script-src 'self'"));
            assert!(csp.contains("frame-ancestors 'none'") && csp.contains("form-action 'none'"));
            assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
            assert_eq!(h["X-Content-Type-Options"], "nosniff");
            assert_eq!(h["Cache-Control"], "no-store");
            assert_eq!(h["Referrer-Policy"], "no-referrer");
        }
    }

    #[test]
    fn the_bundled_page_never_uses_html_injection_or_dynamic_code_and_keeps_the_capability_in_memory(
    ) {
        for banned in [
            "innerHTML",
            "outerHTML",
            "eval(",
            "document.write",
            "Function(",
            "insertAdjacentHTML",
            "setTimeout(\"",
            "<script>",
            "localStorage",
            "sessionStorage",
            "document.cookie",
        ] {
            assert!(!APP_JS.contains(banned), "{banned}");
        }
        assert!(!APP_HTML.contains("<script>") && !APP_HTML.contains("onclick="));
        assert!(APP_JS.contains("textContent"));
        // The capability is read from the fragment, removed from the address
        // bar, and sent as a header.
        assert!(APP_JS.contains("location.hash") && APP_JS.contains("history.replaceState"));
        assert!(APP_JS.contains("X-Capability"));
    }

    #[test]
    fn json_escaping_covers_markup_controls_and_line_separators() {
        assert_eq!(json_escape("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        let e = json_escape("<img src=x onerror=alert(1)>&\u{0}\u{7f}\u{2028}\u{2029}");
        assert!(!e.contains('<') && !e.contains('>') && !e.contains('&'));
        assert!(e.contains("\\u0000") && e.contains("\\u007f") && e.contains("\\u2028"));
    }

    #[test]
    fn a_huge_result_is_capped_in_items_and_bytes() {
        struct Big;
        impl LocalCore for Big {
            fn status(&self) -> String {
                String::new()
            }
            fn read(&self, _: &MininetLink) -> Result<Vec<(String, String)>> {
                Ok((0..5000)
                    .map(|i| (format!("t{i}"), "x".repeat(4096)))
                    .collect())
            }
            fn stop(&self) {}
        }
        let a = Adapter::new(Big, PORT).unwrap();
        let url = a.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let r = a.handle(&get(&format!("/bootstrap?t={token}"), &[]), T0 + 1);
        let cap = r.headers.iter().find(|(k, _)| k == "Location").unwrap().1[2..].to_string();
        let cookie = r
            .headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let s = a.handle(
            &get(
                "/api/session",
                &[("Cookie", &cookie), ("X-Capability", &cap)],
            ),
            T0 + 2,
        );
        let csrf = String::from_utf8(s.body)
            .unwrap()
            .split('"')
            .nth(3)
            .unwrap()
            .to_string();
        let req = post(
            "/api/command",
            &[
                ("Cookie", &cookie),
                ("X-Capability", &cap),
                ("X-CSRF-Token", &csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            &format!("op=read&link={}", encode_component(&some_link())),
        );
        let out = a.handle(&req, T0 + 3);
        assert_eq!(out.status, 200);
        assert!(
            out.body.len() <= MAX_RESPONSE_JSON_BYTES + 64,
            "{}",
            out.body.len()
        );
        assert!(
            String::from_utf8(out.body)
                .unwrap()
                .matches("\"title\"")
                .count()
                <= MAX_SHOWN_ITEMS
        );
    }

    // ---- over a real loopback socket ------------------------------------

    fn http(port: u16, raw: &str) -> String {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn fixed_now() -> u64 {
        T0 + 1
    }

    /// Start a server thread; returns (port, adapter, stop flag, join handle).
    fn serve(
        c: Core,
        request_deadline: std::time::Duration,
    ) -> (
        u16,
        Arc<Adapter<Core>>,
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let adapter = Arc::new(Adapter::new(c, port).unwrap());
        let done = Arc::new(AtomicBool::new(false));
        let (a2, flag) = (adapter.clone(), done.clone());
        let t = std::thread::spawn(move || {
            serve_loopback_with(
                &listener,
                &a2,
                fixed_now,
                || flag.load(Ordering::SeqCst),
                request_deadline,
            )
            .unwrap();
        });
        (port, adapter, done, t)
    }

    #[test]
    fn the_server_loop_serves_a_real_socket_and_stops_without_another_connection() {
        let (port, adapter, done, t) = serve(core(false), std::time::Duration::from_secs(5));
        let url = adapter.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let ok = http(
            port,
            &format!("GET /bootstrap?t={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(ok.starts_with("HTTP/1.1 303"), "{ok}");
        assert!(ok.contains("Set-Cookie: mn_session=") && ok.contains("Content-Security-Policy"));
        assert!(ok.contains("Location: /#"), "{ok}");
        let bad = http(port, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n");
        assert!(bad.starts_with("HTTP/1.1 421"), "{bad}");
        let junk = http(port, "garbage\r\n\r\n");
        assert!(junk.starts_with("HTTP/1.1 400"), "{junk}");
        done.store(true, Ordering::SeqCst);
        t.join().unwrap();

        // A listener on a non-loopback address is refused before accepting.
        if let Ok(any) = TcpListener::bind("0.0.0.0:0") {
            let p = any.local_addr().unwrap().port();
            let a = Arc::new(Adapter::new(core(false), p).unwrap());
            assert_eq!(
                serve_loopback(&any, &a, fixed_now, || false).unwrap_err(),
                AnonError::ProfileDenied
            );
        }
    }

    #[test]
    fn stop_is_served_and_effective_while_a_read_is_blocked() {
        let (port, adapter, done, t) = serve(core(true), std::time::Duration::from_secs(5));
        // Log in over the socket.
        let url = adapter.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let boot = http(
            port,
            &format!("GET /bootstrap?t={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        let cap = boot
            .lines()
            .find_map(|l| l.strip_prefix("Location: /#"))
            .unwrap()
            .trim()
            .to_string();
        let cookie = boot
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let sess = http(
            port,
            &format!(
                "GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nX-Capability: {cap}\r\n\r\n"
            ),
        );
        let csrf = sess
            .split("\"csrf\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let command = move |body: String| {
            http(
                port,
                &format!(
                    "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: {cookie}\r\nX-Capability: {cap}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
        };
        let reader = {
            let command = command.clone();
            let body = format!("op=read&link={}", encode_component(&some_link()));
            std::thread::spawn(move || command(body))
        };
        // Wait until the read is in flight, then stop from another request.
        for _ in 0..100 {
            if !adapter.core().reads.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            !adapter.core().reads.lock().unwrap().is_empty(),
            "read never started"
        );
        let started = std::time::Instant::now();
        let stopped = command("op=stop".to_string());
        assert!(stopped.contains("\"stopped\":true"), "{stopped}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // The blocked read is released by the stop, not by its own timeout.
        let read_reply = reader.join().unwrap();
        assert!(read_reply.starts_with("HTTP/1.1 404"), "{read_reply}");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        done.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn a_client_that_dribbles_its_request_is_cut_off_at_the_deadline() {
        use std::io::Write;
        let (port, _adapter, done, t) = serve(core(false), std::time::Duration::from_millis(500));
        let mut slow = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        let started = std::time::Instant::now();
        let mut cut = false;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if slow.write_all(b"X: y\r\n").is_err() {
                cut = true;
                break;
            }
        }
        assert!(cut, "the dribbling connection should have been closed");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        // And an honest client is still served meanwhile.
        let r = http(port, "GET /app.css HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n");
        assert!(
            r.starts_with("HTTP/1.1 421") || r.starts_with("HTTP/1.1 200"),
            "{r}"
        );
        done.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }
}
