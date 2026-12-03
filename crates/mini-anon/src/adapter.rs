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
pub trait LocalCore {
    /// One short status line.
    fn status(&self) -> String;
    /// Read a link; returns `(title, text)` items as inert data.
    fn read(&mut self, link: &MininetLink) -> Result<Vec<(String, String)>>;
    /// Global stop.
    fn stop(&mut self);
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
    expires_at_ms: u64,
}

/// Adapter state: one outstanding bootstrap token and a few sessions.
pub struct Adapter<C: LocalCore> {
    core: C,
    port: u16,
    bootstrap: Option<(String, u64)>,
    sessions: Vec<Session>,
}

impl<C: LocalCore> Adapter<C> {
    /// A new adapter for `core` listening on loopback `port`.
    pub fn new(core: C, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(AnonError::Malformed);
        }
        Ok(Self {
            core,
            port,
            bootstrap: None,
            sessions: Vec::new(),
        })
    }

    /// Mint a fresh single-use launch URL, replacing any earlier unused token.
    pub fn launch_url(&mut self, now_ms: u64) -> Result<String> {
        let token = random_hex()?;
        self.bootstrap = Some((token.clone(), now_ms + BOOTSTRAP_TTL_MS));
        Ok(format!(
            "http://127.0.0.1:{}/bootstrap?t={token}",
            self.port
        ))
    }

    /// Access the core (for the host application).
    pub fn core_mut(&mut self) -> &mut C {
        &mut self.core
    }

    fn origin_ok(&self, value: &str) -> bool {
        value == format!("http://127.0.0.1:{}", self.port)
            || value == format!("http://localhost:{}", self.port)
    }

    fn host_ok(&self, value: &str) -> bool {
        value == format!("127.0.0.1:{}", self.port) || value == format!("localhost:{}", self.port)
    }

    fn session_for(&self, req: &Request, now_ms: u64) -> Option<&Session> {
        let cookies = req.headers.get("cookie")?;
        let id = cookies.split(';').find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == COOKIE).then_some(v)
        })?;
        self.sessions
            .iter()
            .find(|s| s.expires_at_ms > now_ms && ct_eq(&s.id, id))
    }

    /// Handle one parsed request. Pure with respect to the network.
    pub fn handle(&mut self, req: &Request, now_ms: u64) -> Response {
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
        self.sessions.retain(|s| s.expires_at_ms > now_ms);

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

    fn bootstrap_route(&mut self, req: &Request, now_ms: u64) -> Response {
        let given = req
            .query
            .as_deref()
            .and_then(|q| q.strip_prefix("t="))
            .unwrap_or("");
        // Burn first: a wrong guess does not leave the real token available
        // for unlimited attempts, and a right one can be used exactly once.
        let Some((token, expires)) = self.bootstrap.take() else {
            return plain(403, "invalid or used launch link");
        };
        if now_ms > expires || !ct_eq(&token, given) {
            return plain(403, "invalid or used launch link");
        }
        let (Ok(id), Ok(csrf)) = (random_hex(), random_hex()) else {
            return plain(500, "internal error");
        };
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.remove(0);
        }
        self.sessions.push(Session {
            id: id.clone(),
            csrf,
            expires_at_ms: now_ms + SESSION_TTL_MS,
        });
        let mut r = plain(303, "");
        r.headers.push(("Location".into(), "/".into()));
        r.headers.push((
            "Set-Cookie".into(),
            format!("{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"),
        ));
        r
    }

    fn page(&self, req: &Request, now_ms: u64) -> Response {
        if self.session_for(req, now_ms).is_none() {
            return plain(403, "open the launch link printed by the node");
        }
        asset("text/html; charset=utf-8", APP_HTML)
    }

    fn session_info(&self, req: &Request, now_ms: u64) -> Response {
        match self.session_for(req, now_ms) {
            Some(s) => json(200, &format!("{{\"csrf\":{}}}", json_escape(&s.csrf))),
            None => plain(403, "no session"),
        }
    }

    fn command(&mut self, req: &Request, now_ms: u64) -> Response {
        let csrf = match self.session_for(req, now_ms) {
            Some(s) => s.csrf.clone(),
            None => return plain(403, "no session"),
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
                    let body: Vec<String> = items
                        .iter()
                        .map(|(t, x)| {
                            format!(
                                "{{\"title\":{},\"text\":{}}}",
                                json_escape(t),
                                json_escape(x)
                            )
                        })
                        .collect();
                    json(200, &format!("{{\"items\":[{}]}}", body.join(",")))
                }
                // One coarse answer: absent and unapproved look the same.
                Err(_) => json(404, "{\"error\":\"not available\"}"),
            },
        }
    }
}

fn parse_command(body: &[u8]) -> Result<Command> {
    let text = std::str::from_utf8(body).map_err(|_| AnonError::Malformed)?;
    let mut cmd = None;
    let mut link = None;
    for pair in text.split('&') {
        let (k, v) = pair.split_once('=').ok_or(AnonError::Malformed)?;
        match k {
            "op" if cmd.is_none() => cmd = Some(v),
            "link" if link.is_none() => link = Some(v),
            _ => return Err(AnonError::Malformed),
        }
    }
    match (cmd, link) {
        (Some("status"), None) => Ok(Command::Status),
        (Some("stop"), None) => Ok(Command::Stop),
        (Some("read"), Some(l)) => {
            // Links are plain ASCII with no percent-escapes by construction.
            if l.contains('%') || l.contains('+') {
                return Err(AnonError::BadLink);
            }
            Ok(Command::Read(MininetLink::parse(l)?))
        }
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

/// Serve connections on a loopback listener, one request each, until `stop`
/// returns true. Refuses a listener bound to a non-loopback address.
pub fn serve_loopback<C: LocalCore>(
    listener: &TcpListener,
    adapter: &mut Adapter<C>,
    now: impl Fn() -> u64,
    mut stop: impl FnMut() -> bool,
) -> Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() || addr.port() != adapter.port {
        return Err(AnonError::ProfileDenied);
    }
    // Poll, so a stop (or a supervised-process failure) ends the loop without
    // needing one more connection to arrive.
    listener.set_nonblocking(true)?;
    while !stop() {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
        let response = match read_request(&mut stream) {
            Ok(req) => adapter.handle(&req, now()),
            Err(_) => plain(400, "bad request"),
        };
        let _ = stream.write_all(&write_response(&response));
    }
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
/// `textContent` only; there is no `innerHTML`, `eval`, or dynamic URL.
const APP_JS: &str = "(function(){'use strict';var csrf='';\
function post(body){return fetch('/api/command',{method:'POST',credentials:'same-origin',\
headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':csrf},body:body})\
.then(function(r){return r.json();});}\
function show(items){var o=document.getElementById('out');o.textContent='';\
items.forEach(function(i){var a=document.createElement('article');\
var h=document.createElement('strong');h.textContent=i.title;a.appendChild(h);\
var t=document.createElement('div');t.textContent=i.text;a.appendChild(t);o.appendChild(a);});}\
fetch('/api/session',{credentials:'same-origin'}).then(function(r){return r.json();})\
.then(function(s){csrf=s.csrf;return post('op=status');})\
.then(function(s){document.getElementById('status').textContent=s.status;});\
document.getElementById('read').addEventListener('submit',function(e){e.preventDefault();\
post('op=read&link='+encodeURIComponent(document.getElementById('link').value))\
.then(function(r){show(r.items||[{title:'',text:'Not available.'}]);});});\
document.getElementById('stop').addEventListener('click',function(){post('op=stop').then(function(){\
document.getElementById('status').textContent='stopped';});});})();";

#[cfg(test)]
mod tests {
    use super::*;

    struct Core {
        stopped: bool,
        reads: Vec<String>,
    }
    impl LocalCore for Core {
        fn status(&self) -> String {
            "ok <b>x</b>".into()
        }
        fn read(&mut self, link: &MininetLink) -> Result<Vec<(String, String)>> {
            self.reads.push(link.to_link());
            Ok(vec![(
                "<script>alert(1)</script>".into(),
                "\"quoted\" </script> & \u{2028}".into(),
            )])
        }
        fn stop(&mut self) {
            self.stopped = true;
        }
    }

    const PORT: u16 = 7001;
    const T0: u64 = 1_000;

    fn adapter() -> Adapter<Core> {
        Adapter::new(
            Core {
                stopped: false,
                reads: vec![],
            },
            PORT,
        )
        .unwrap()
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

    /// Complete the bootstrap and return (cookie header value, csrf token).
    fn login(a: &mut Adapter<Core>) -> (String, String) {
        let url = a.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let r = a.handle(&get(&format!("/bootstrap?t={token}"), &[]), T0 + 1);
        assert_eq!(r.status, 303);
        let cookie = r
            .headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .clone();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("Domain"));
        let cookie = cookie.split(';').next().unwrap().to_string();
        let s = a.handle(&get("/api/session", &[("Cookie", &cookie)]), T0 + 2);
        assert_eq!(s.status, 200);
        let body = String::from_utf8(s.body).unwrap();
        let csrf = body.split('"').nth(3).unwrap().to_string();
        (cookie, csrf)
    }

    fn cmd(cookie: &str, csrf: &str, body: &str) -> Request {
        post(
            "/api/command",
            &[
                ("Cookie", cookie),
                ("X-CSRF-Token", csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body,
        )
    }

    #[test]
    fn the_launch_token_is_single_use_and_expires() {
        let mut a = adapter();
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
        // A wrong guess burns the real token too.
        let url = a.launch_url(T0).unwrap();
        let t3 = url.split("t=").nth(1).unwrap().to_string();
        assert_eq!(a.handle(&get("/bootstrap?t=nope", &[]), T0 + 1).status, 403);
        assert_eq!(
            a.handle(&get(&format!("/bootstrap?t={t3}"), &[]), T0 + 2)
                .status,
            403
        );
        // No token at all.
        assert_eq!(a.handle(&get("/bootstrap", &[]), T0).status, 403);
    }

    #[test]
    fn a_normal_session_can_read_status_and_a_link_and_stop() {
        let mut a = adapter();
        let (cookie, csrf) = login(&mut a);
        assert_eq!(
            a.handle(&get("/", &[("Cookie", &cookie)]), T0 + 3).status,
            200
        );
        let s = a.handle(&cmd(&cookie, &csrf, "op=status"), T0 + 4);
        assert_eq!(s.status, 200);
        assert!(String::from_utf8_lossy(&s.body).contains("\\u003cb\\u003e"));
        let did = did_mini::Controller::incept_single_from_seeds(&[1; 32], &[2; 32])
            .unwrap()
            .did();
        let link = MininetLink {
            persona: crate::name::PersonaLabel::from_did(&did).unwrap(),
            object: None,
        }
        .to_link();
        let r = a.handle(
            &cmd(&cookie, &csrf, &format!("op=read&link={link}")),
            T0 + 5,
        );
        assert_eq!(r.status, 200);
        let body = String::from_utf8(r.body).unwrap();
        assert!(
            !body.contains('<') && !body.contains('>') && !body.contains('&'),
            "{body}"
        );
        assert!(body.contains("\\u003cscript\\u003e") && body.contains("\\u2028"));
        assert_eq!(a.core_mut().reads, vec![link]);
        assert_eq!(
            a.handle(&cmd(&cookie, &csrf, "op=stop"), T0 + 6).status,
            200
        );
        assert!(a.core_mut().stopped);
    }

    #[test]
    fn dns_rebinding_wrong_host_and_cross_site_requests_are_refused() {
        let mut a = adapter();
        let (cookie, csrf) = login(&mut a);
        for host in [
            "evil.example",
            "127.0.0.1",
            "127.0.0.1:7002",
            "localhost",
            "[::1]:7001",
        ] {
            let r = parse_request(
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\n\r\n").as_bytes(),
            )
            .unwrap();
            assert_eq!(a.handle(&r, T0 + 3).status, 421, "{host}");
        }
        // Missing Host.
        let r = parse_request(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(a.handle(&r, T0).status, 421);
        // Cross-site fetch metadata and a foreign Origin on GET.
        assert_eq!(
            a.handle(
                &get(
                    "/",
                    &[("Cookie", &cookie), ("Sec-Fetch-Site", "cross-site")]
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
                    &[("Cookie", &cookie), ("Origin", "http://evil.example")]
                ),
                T0 + 3
            )
            .status,
            403
        );
        // POST without Origin, or with a foreign one, even with a valid session + csrf.
        let no_origin = post(
            "/api/command",
            &[
                ("Cookie", &cookie),
                ("X-CSRF-Token", &csrf),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&no_origin, T0 + 3).status, 403);
        let foreign = post(
            "/api/command",
            &[
                ("Cookie", &cookie),
                ("X-CSRF-Token", &csrf),
                ("Origin", "http://evil.example"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&foreign, T0 + 3).status, 403);
        assert!(!a.core_mut().stopped);
    }

    #[test]
    fn a_command_needs_a_session_a_csrf_token_and_the_right_content_type() {
        let mut a = adapter();
        let (cookie, csrf) = login(&mut a);
        // No cookie.
        let no_cookie = post(
            "/api/command",
            &[
                ("X-CSRF-Token", &csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&no_cookie, T0 + 3).status, 403);
        // Wrong or missing csrf.
        assert_eq!(
            a.handle(&cmd(&cookie, "wrong", "op=stop"), T0 + 3).status,
            403
        );
        let no_csrf = post(
            "/api/command",
            &[
                ("Cookie", &cookie),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&no_csrf, T0 + 3).status, 403);
        // JSON or text/plain "simple request" shapes are refused.
        let json_ct = post(
            "/api/command",
            &[
                ("Cookie", &cookie),
                ("X-CSRF-Token", &csrf),
                ("Origin", &format!("http://127.0.0.1:{PORT}")),
                ("Content-Type", "text/plain"),
            ],
            "op=stop",
        );
        assert_eq!(a.handle(&json_ct, T0 + 3).status, 415);
        // Expired session.
        assert_eq!(
            a.handle(&cmd(&cookie, &csrf, "op=stop"), T0 + SESSION_TTL_MS + 10)
                .status,
            403
        );
        assert!(!a.core_mut().stopped);
    }

    #[test]
    fn the_command_set_is_closed() {
        let mut a = adapter();
        let (cookie, csrf) = login(&mut a);
        for body in [
            "op=fetch&url=http://example.com",
            "op=shell&arg=ls",
            "op=set_profile&profile=direct",
            "op=read",
            "op=read&link=https://example.com/",
            "op=read&link=mininet://x.mininet.alt/",
            "op=status&extra=1",
            "op=status&op=stop",
            "",
            "link=mininet://x",
            "op=read&link=mininet%3A%2F%2Fx",
        ] {
            let r = a.handle(&cmd(&cookie, &csrf, body), T0 + 3);
            assert_eq!(r.status, 400, "{body}");
        }
        assert!(!a.core_mut().stopped);
    }

    #[test]
    fn unknown_paths_and_methods_are_refused() {
        let mut a = adapter();
        let (cookie, _) = login(&mut a);
        for p in [
            "/etc/passwd",
            "/api",
            "/api/command/",
            "/admin",
            "/app.js.map",
        ] {
            assert_eq!(
                a.handle(&get(p, &[("Cookie", &cookie)]), T0 + 3).status,
                404,
                "{p}"
            );
        }
        let r = parse_request(format!("POST /app.js HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nContent-Length: 0\r\n\r\n").as_bytes()).unwrap();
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
        let mut a = adapter();
        let (cookie, _) = login(&mut a);
        for r in [
            a.handle(&get("/", &[("Cookie", &cookie)]), T0 + 3),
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
    fn the_bundled_page_never_uses_html_injection_or_dynamic_code() {
        for banned in [
            "innerHTML",
            "outerHTML",
            "eval(",
            "document.write",
            "Function(",
            "insertAdjacentHTML",
            "setTimeout(\"",
            "<script>",
        ] {
            assert!(!APP_JS.contains(banned), "{banned}");
        }
        assert!(!APP_HTML.contains("<script>") && !APP_HTML.contains("onclick="));
        assert!(APP_JS.contains("textContent"));
    }

    #[test]
    fn json_escaping_covers_markup_controls_and_line_separators() {
        assert_eq!(json_escape("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        let e = json_escape("<img src=x onerror=alert(1)>&\u{0}\u{7f}\u{2028}\u{2029}");
        assert!(!e.contains('<') && !e.contains('>') && !e.contains('&'));
        assert!(e.contains("\\u0000") && e.contains("\\u007f") && e.contains("\\u2028"));
    }

    #[test]
    fn the_server_loop_serves_over_a_real_loopback_socket_and_refuses_other_binds() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut a = Adapter::new(
            Core {
                stopped: false,
                reads: vec![],
            },
            port,
        )
        .unwrap();
        let url = a.launch_url(T0).unwrap();
        let token = url.split("t=").nth(1).unwrap().to_string();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = done.clone();
        let t = std::thread::spawn(move || {
            serve_loopback(
                &listener,
                &mut a,
                || T0 + 1,
                || flag.load(std::sync::atomic::Ordering::SeqCst),
            )
            .unwrap();
        });
        let req = |raw: String| {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let ok = req(format!(
            "GET /bootstrap?t={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        ));
        assert!(ok.starts_with("HTTP/1.1 303"), "{ok}");
        assert!(ok.contains("Set-Cookie: mn_session=") && ok.contains("Content-Security-Policy"));
        let bad = req("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n".to_string());
        assert!(bad.starts_with("HTTP/1.1 421"), "{bad}");
        let junk = req("garbage\r\n\r\n".to_string());
        assert!(junk.starts_with("HTTP/1.1 400"), "{junk}");
        // The loop notices a stop with no further connection arriving.
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        t.join().unwrap();

        // A listener on a non-loopback address is refused before accepting.
        if let Ok(any) = TcpListener::bind("0.0.0.0:0") {
            let p = any.local_addr().unwrap().port();
            let mut a = Adapter::new(
                Core {
                    stopped: false,
                    reads: vec![],
                },
                p,
            )
            .unwrap();
            assert_eq!(
                serve_loopback(&any, &mut a, || 0, || false).unwrap_err(),
                AnonError::ProfileDenied
            );
        }
    }
}
