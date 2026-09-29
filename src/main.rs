// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0

//! A Claude Inference hooks endpoint that denies any request whose body
//! contains one of the strings listed in a file, and allows everything else.
//! See README.md.

use std::io::Read;
use std::io::Write;
use std::net::TcpListener;
use std::net::TcpStream;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use aho_corasick::AhoCorasick;
use aho_corasick::AhoCorasickKind;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::Hmac;
use hmac::Mac;
use sha2::Sha256;

/// Inference hooks request bodies can be up to 64 MiB.
const MAX_BODY: usize = 64 << 20;
/// The request line and headers together must fit in this many bytes.
const MAX_HEAD: usize = 32 << 10;
/// The most that one read takes from a connection.
const CHUNK: usize = 64 << 10;
/// A request must arrive in full within this long after the connection opens.
/// (The organization's verdict timeout is at most 10 s, so a slower request
/// has already failed.) Shorter under test, so the tests that wait for it are quick.
const TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
/// A signed timestamp further than this from our clock is rejected (Standard Webhooks).
const TIMESTAMP_TOLERANCE_SECS: u64 = 300;
/// Connections are served by this many threads, unless HONEYTOKENS_THREADS says
/// otherwise; others wait in the listen backlog.
const THREADS: usize = 16;
const ALLOW: &str = r#"{"action":"allow"}"#;
const DENY_REASON: &str = "This request contains a string your organization has blocked";
const NO_ECHO: &str = "--no-echo-token";
const USAGE: &str = "usage: honeytokens [--no-echo-token] <tokens-file> [listen-address]   (default 127.0.0.1:8000)
  When a request is denied, the error message the user sees names the token found; --no-echo-token leaves it out.
  Set the environment variable HONEYTOKENS_SECRET to the whsec_... signing secret (or to the new and the old one, separated by a space, while rotating).
  Set HONEYTOKENS_THREADS to change how many requests are handled at once (default 16). See README.md.";

/// What every request is checked against: the signing keys, then the tokens.
struct Screener {
    matcher: AhoCorasick,
    tokens: Vec<String>,
    /// Usually one; the new and the old one while the secret is being rotated.
    keys: Vec<Vec<u8>>,
    /// Whether a deny's reason names the token found (off with --no-echo-token).
    echo: bool,
}

impl Screener {
    /// `lines`: one token per line; blank lines and lines starting with `#`
    /// are ignored, surrounding whitespace is trimmed. `secrets`: the `whsec_...`
    /// signing secret from the Inference hooks settings page, or several separated by spaces.
    fn new(lines: &str, secrets: &str) -> Result<Screener, String> {
        // Tokens are matched byte for byte in the JSON text, so a token may not contain
        // anything a JSON encoder might escape: " and \ (all do), / < > & (some do), and
        // control and non-ASCII characters. 8 bytes or more, because shorter strings turn
        // up in ordinary text by chance; 256 or fewer, so that the deny reason, which
        // Anthropic cuts at 500 characters, always carries the whole token.
        let plain = |b: u8| b.is_ascii_graphic() && !b"\"\\/<>&".contains(&b);
        let mut tokens = Vec::new();
        for (i, line) in lines.lines().map(str::trim).enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !(8..=256).contains(&line.len()) || !line.bytes().all(plain) {
                return Err(format!(
                    "tokens file line {}: a token must be 8 to 256 characters, all printable ASCII, with no spaces and none of these: \" \\ / < > &",
                    i + 1
                ));
            }
            tokens.push(line.to_string());
        }
        if tokens.is_empty() {
            return Err(
                "the tokens file has no tokens: put one token per line (blank lines and lines starting with # are skipped)"
                    .into(),
            );
        }
        // The library's defaults (a quick pre-scan, and a slower matcher above 100 tokens)
        // make some text, such as base64 or hex, search several times slower. The fast
        // matcher set here costs memory instead: up to about 0.5 KB per character of token text.
        let matcher = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::DFA))
            .prefilter(false)
            .build(&tokens)
            .map_err(|e| e.to_string())?;
        // Every secret listed must be good: a mistyped one is refused, not skipped.
        let decode = |secret: &str| {
            let key = B64.decode(secret.strip_prefix("whsec_")?).ok()?;
            (!key.is_empty()).then_some(key)
        };
        let keys = secrets
            .split_whitespace()
            .map(decode)
            .collect::<Option<Vec<_>>>()
            .filter(|keys| !keys.is_empty())
            .ok_or("HONEYTOKENS_SECRET is not set, or holds something other than whsec_ followed by the base64 key (or two of those, separated by a space)")?;
        Ok(Screener {
            matcher,
            tokens,
            keys,
            echo: true,
        })
    }

    /// The index in `tokens` of the first token found in `body`, if any.
    fn scan(&self, body: &[u8]) -> Option<usize> {
        self.matcher.find(body).map(|m| m.pattern().as_usize())
    }

    /// The deny reply for `tokens[i]`. Its reason names the token when `echo` is true; the
    /// token goes into the JSON as it is, because `new` accepts no character that needs
    /// escaping. reference_id says which token was found, counting from 1, and never the
    /// token's value.
    fn deny(&self, i: usize, echo: bool) -> String {
        let reason = if echo {
            format!("{DENY_REASON}: {}", self.tokens[i])
        } else {
            format!("{DENY_REASON}.")
        };
        format!(
            r#"{{"action":"deny","deny_reason":"{reason}","reference_id":"canary-{}"}}"#,
            i + 1
        )
    }

    /// Standard Webhooks check: `signatures` holds space-separated `v1,<base64>`
    /// values; one must be the HMAC-SHA256 of `{id}.{timestamp}.{body}` under one of
    /// our keys, and `timestamp` must be within tolerance of `now` (both Unix seconds).
    /// Keys are tried in order and the body is hashed once per key tried, so list the
    /// current secret first.
    fn verify(&self, id: &str, timestamp: &str, signatures: &str, body: &[u8], now: u64) -> bool {
        let Ok(signed_at) = timestamp.parse::<u64>() else {
            return false;
        };
        if now.abs_diff(signed_at) > TIMESTAMP_TOLERANCE_SECS {
            return false;
        }
        self.keys.iter().any(|key| {
            let expected = mac(key, id, timestamp, body);
            signatures
                .split_whitespace()
                .filter_map(|s| s.strip_prefix("v1,"))
                .filter_map(|s| B64.decode(s).ok())
                .any(|sig| expected.clone().verify_slice(&sig).is_ok()) // constant-time compare
        })
    }
}

fn mac(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let echo = !args.iter().any(|a| a == NO_ECHO);
    args.retain(|a| a != NO_ECHO);
    if args.iter().any(|a| a.starts_with("--")) {
        fail(USAGE);
    }
    let (path, addr) = match args.as_slice() {
        [path] => (path.as_str(), "127.0.0.1:8000"),
        [path, addr] => (path.as_str(), addr.as_str()),
        _ => fail(USAGE),
    };
    let secrets = std::env::var("HONEYTOKENS_SECRET").unwrap_or_default();
    let threads = match std::env::var("HONEYTOKENS_THREADS") {
        Err(std::env::VarError::NotPresent) => THREADS,
        set => set
            .ok()
            .and_then(|n| n.parse().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| fail("HONEYTOKENS_THREADS must be a whole number, 1 or more")),
    };
    let tokens = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    let mut screener = Screener::new(&tokens, &secrets).unwrap_or_else(|e| fail(&e));
    screener.echo = echo;
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| fail(&format!("{addr}: {e}")));
    let n = screener.tokens.len();
    let plural = if n == 1 { "" } else { "s" };
    let shown = if echo {
        "are shown the token found"
    } else {
        "are not shown the token (--no-echo-token)"
    };
    eprintln!("honeytokens: {n} token{plural}, listening on {addr}, threads: {threads}; denied users {shown}");
    serve(listener, &screener, threads);
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2)
}

/// Accepts connections forever on `threads` threads, one request per connection.
fn serve(listener: TcpListener, screener: &Screener, threads: usize) {
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                match listener.accept() {
                    Ok((stream, _)) => handle(stream, screener),
                    // Most likely out of file descriptors; wait for some to close.
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            });
        }
    });
}

/// Reads one request, answers it, and closes the connection.
fn handle(mut stream: TcpStream, screener: &Screener) {
    let started = Instant::now();
    let deadline = started + TIMEOUT;
    let _ = stream.set_write_timeout(Some(TIMEOUT));
    // Headers: read until the blank line, and never past MAX_HEAD. A connection that
    // does not get that far is dropped without an answer.
    let mut head = Vec::new();
    let head_len = loop {
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let full = head.len() >= MAX_HEAD;
        if full || !read_some(&mut stream, &mut head, MAX_HEAD, deadline) {
            let why = if full {
                "dropped: headers over 32 KiB"
            } else {
                "dropped: closed or stalled before the headers ended"
            };
            log(started, None, head.len(), why);
            return;
        }
    };
    // Whatever came after the blank line is the start of the body.
    let mut body = head.split_off(head_len);
    let (status, reply, hit) = answer(&mut stream, &head, &mut body, deadline, screener);
    // The log gets the first line of our answer, but a deny with its token left out.
    match hit {
        Some(i) => log(started, Some(status), body.len(), &screener.deny(i, false)),
        None => log(
            started,
            Some(status),
            body.len(),
            reply.lines().next().unwrap_or_default(),
        ),
    }
    respond(&mut stream, status, &reply);
}

/// The status and reply for the request whose headers are `head`, and which token was
/// found when the reply is a deny. The method, the length and the 64 MiB cap are judged
/// from the headers, before waiting for the rest of `body`; the signature is checked
/// before the body is scanned.
fn answer(
    stream: &mut TcpStream,
    head: &[u8],
    body: &mut Vec<u8>,
    deadline: Instant,
    screener: &Screener,
) -> (u16, String, Option<usize>) {
    let refuse = |status, why: &str| (status, format!("{why}\n"), None);
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    // The parser must find the end of the headers where we did.
    if request.parse(head) != Ok(httparse::Status::Complete(head.len())) {
        return refuse(400, "malformed request");
    }
    // The values of every header called `name`.
    let all = |name: &'static str| {
        let named = move |h: &&httparse::Header| h.name.eq_ignore_ascii_case(name);
        request.headers.iter().filter(named).map(|h| h.value)
    };
    // The first of them as text: "" when there is none, or it is not UTF-8.
    let first =
        |name| std::str::from_utf8(all(name).next().unwrap_or_default()).unwrap_or_default();
    if request.method != Some("POST") {
        return refuse(405, "POST only");
    }
    if all("transfer-encoding").next().is_some() {
        return refuse(
            411,
            "Transfer-Encoding is not accepted; send Content-Length",
        );
    }
    // A compressed body would be verified and searched as compressed bytes, so a
    // token inside it would be missed.
    if all("content-encoding").any(|v| !v.is_empty() && !v.eq_ignore_ascii_case(b"identity")) {
        return refuse(
            415,
            "Content-Encoding is not accepted; send the body uncompressed",
        );
    }
    // One Content-Length of plain digits, or several that agree; anything else is
    // refused, not guessed.
    let length = first("content-length");
    if length.is_empty()
        || !length.bytes().all(|b| b.is_ascii_digit())
        || all("content-length").any(|v| v != length.as_bytes())
    {
        return refuse(
            411,
            "Content-Length missing, not a number, or repeated with different values",
        );
    }
    // All digits, so parsing fails only when the number is too big for a usize.
    let length = length.parse().unwrap_or(usize::MAX);
    if length > MAX_BODY {
        return refuse(413, "body over 64 MiB");
    }
    // Body: exactly Content-Length bytes; reads stop there.
    body.reserve(length.saturating_sub(body.len()));
    while body.len() < length {
        if !read_some(stream, body, length, deadline) {
            return refuse(
                400,
                "body ended or stalled before Content-Length bytes arrived",
            );
        }
    }
    let body = &body[..length];
    let (id, timestamp, signatures) = (
        first("webhook-id"),
        first("webhook-timestamp"),
        first("webhook-signature"),
    );
    if !screener.verify(id, timestamp, signatures, body, unix_now()) {
        return refuse(401, "signature or timestamp missing or wrong\ncheck that HONEYTOKENS_SECRET is the current signing secret and that this server's clock is within 5 minutes of the correct time");
    }
    match screener.scan(body) {
        None => (200, ALLOW.into(), None),
        Some(i) => (200, screener.deny(i, screener.echo), Some(i)),
    }
}

/// One line on stderr per connection: the status sent (`-` when the connection was
/// dropped unanswered), the bytes received (of the body, when there was an answer),
/// the time taken, and `what` happened. Never the transcript or a token value.
/// Silent under test.
fn log(started: Instant, status: Option<u16>, bytes: usize, what: &str) {
    if cfg!(test) {
        return;
    }
    let status = status.map_or("-".to_string(), |s| s.to_string());
    let _ = writeln!(
        std::io::stderr(),
        "{status} {bytes}B {}us {what}",
        started.elapsed().as_micros(),
    );
}

/// One read into `buf`, never growing it past `limit` bytes, before `deadline`;
/// false once the connection has closed, failed, or run out of time. (True with
/// nothing read when a signal interrupted the read: the caller just reads again.)
fn read_some(stream: &mut TcpStream, buf: &mut Vec<u8>, limit: usize, deadline: Instant) -> bool {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
        return false;
    }
    let mut chunk = [0u8; CHUNK];
    let room = limit.saturating_sub(buf.len()).min(CHUNK);
    match stream.read(&mut chunk[..room]) {
        Ok(n) if n > 0 => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => true,
        _ => false,
    }
}

/// Writes the whole response; the connection closes when the caller returns.
/// After a refusal (any status but 200) it then reads and discards whatever
/// still arrives, for up to a second, because closing with unread bytes would
/// reset the connection and lose the response.
fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        _ => "Error",
    };
    let kind = if status == 200 {
        "application/json"
    } else {
        "text/plain"
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    if status != 200 {
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut sink = Vec::new();
        while read_some(stream, &mut sink, CHUNK, deadline) {
            sink.clear();
        }
    }
}

#[cfg(test)]
mod tests;
