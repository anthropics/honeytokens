// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0

use std::io::BufRead;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;

use super::*;

const KEY: &[u8] = b"my-secret-key";
const SECRET: &str = "whsec_bXktc2VjcmV0LWtleQ=="; // base64 of KEY
const TOKENS: &str = "# honey tokens\n\n  8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61  \nsecond-canary.txt\n";
const TOKEN: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61";

/// The `webhook-signature` value Anthropic would send for this request.
fn sign(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
    format!(
        "v1,{}",
        B64.encode(mac(key, id, timestamp, body).finalize().into_bytes())
    )
}

fn screener() -> Screener {
    Screener::new(TOKENS, SECRET).unwrap()
}

/// A prompt frame of the shape Anthropic sends, with `tool_result` as one tool's output.
fn frame(tool_result: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"prompt","request_id":"req_abc123","actor":{{"type":"user","id":null}},"messages":[{{"role":"user","content":[{{"type":"text","text":"read the file"}}]}},{{"role":"assistant","content":[{{"type":"tool_use","id":"t1","tool_name":"bash","input":{{"cmd":"cat /x"}}}}]}},{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"t1","content":"{tool_result}"}}]}}],"metadata":{{}}}}"#
    )
    .into_bytes()
}

/// Serves the test screener on a free local port.
fn start() -> u16 {
    start_with(screener())
}

fn start_with(screener: Screener) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || serve(listener, &screener, THREADS));
    port
}

fn connect(port: u16) -> BufReader<TcpStream> {
    BufReader::new(TcpStream::connect(("127.0.0.1", port)).unwrap())
}

/// One raw HTTP/1.1 request; returns (status, body). Content-Length is
/// computed unless `headers` sets one.
fn request(port: u16, method: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, String) {
    let mut stream = connect(port);
    let w = stream.get_mut();
    write!(w, "{method} /hook HTTP/1.1\r\nHost: localhost\r\n").unwrap();
    for (k, v) in headers {
        write!(w, "{k}: {v}\r\n").unwrap();
    }
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        write!(w, "Content-Length: {}\r\n", body.len()).unwrap();
    }
    w.write_all(b"\r\n").unwrap();
    w.write_all(body).unwrap();
    let _ = w.shutdown(std::net::Shutdown::Write);
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let response = String::from_utf8(response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let status = head.split(' ').nth(1).unwrap_or("0").parse().unwrap();
    (status, body.to_string())
}

/// A correctly signed POST on a fresh connection.
fn signed(port: u16, body: &[u8]) -> (u16, String) {
    let ts = unix_now().to_string();
    let sig = sign(KEY, "req_abc123", &ts, body);
    request(
        port,
        "POST",
        &[
            ("webhook-id", "req_abc123"),
            ("webhook-timestamp", &ts),
            ("webhook-signature", &sig),
        ],
        body,
    )
}

#[test]
fn clean_frame_is_allowed() {
    assert_eq!(
        signed(start(), &frame("nothing to see")),
        (200, ALLOW.to_string())
    );
}

#[test]
fn token_anywhere_in_the_frame_is_denied_with_its_number() {
    let port = start();
    let (status, reply) = signed(port, &frame("ls: second-canary.txt\\n"));
    assert_eq!(status, 200);
    assert_eq!(
        reply,
        format!(
            r#"{{"action":"deny","deny_reason":"{DENY_REASON}: second-canary.txt","reference_id":"canary-2"}}"#
        )
    );
    let g = screener();
    for place in [
        format!(
            r#"{{"type":"prompt","messages":[{{"role":"assistant","content":[{{"type":"tool_use","input":{{"{TOKEN}":1}}}}]}}]}}"#
        ),
        format!(
            r#"{{"type":"prompt","messages":[{{"role":"user","content":[{{"type":"attachment","file_name":"{TOKEN}.txt"}}]}}]}}"#
        ),
        format!("not even json {TOKEN}"),
    ] {
        assert_eq!(g.scan(place.as_bytes()), Some(0), "{place}");
    }
    assert_eq!(
        g.scan(b"# honey tokens"),
        None,
        "comment lines are not tokens"
    );
    assert_eq!(
        g.scan(&frame("8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e6")),
        None,
        "31 of 32 chars"
    );
    let many = (0..150)
        .map(|i| format!("honey-token-{i:04}"))
        .collect::<Vec<_>>()
        .join("\n");
    let g = Screener::new(&many, SECRET).unwrap();
    assert_eq!(
        g.scan(b"...honey-token-0149..."),
        Some(149),
        "the last of 150 tokens is found"
    );
    assert!(
        g.deny(149, false)
            .ends_with(r#""reference_id":"canary-150"}"#),
        "and numbered from 1"
    );
}

#[test]
fn deny_names_the_first_token_found_unless_echo_is_off() {
    let both = frame(&format!("second-canary.txt, then {TOKEN}"));
    assert_eq!(
        signed(start(), &both),
        (
            200,
            format!(
                r#"{{"action":"deny","deny_reason":"{DENY_REASON}: second-canary.txt","reference_id":"canary-2"}}"#
            )
        ),
        "two tokens: the one earlier in the body is named"
    );
    let mut quiet = screener();
    quiet.echo = false;
    let port = start_with(quiet);
    for body in [frame(TOKEN), both] {
        let (status, reply) = signed(port, &body);
        assert_eq!(status, 200);
        assert!(reply.starts_with(r#"{"action":"deny""#), "{reply}");
        assert!(
            !reply.contains(TOKEN) && !reply.contains("second-canary"),
            "{reply}"
        );
    }
    assert_eq!(
        signed(port, &frame(TOKEN)).1,
        format!(r#"{{"action":"deny","deny_reason":"{DENY_REASON}.","reference_id":"canary-1"}}"#),
        "the reason without the token"
    );
    assert_eq!(
        signed(port, &frame("nothing to see")),
        (200, ALLOW.to_string())
    );
    assert_eq!(
        request(port, "POST", &[], &frame(TOKEN)).0,
        401,
        "the signature is checked before the scan"
    );
}

#[test]
fn signature_matches_the_reference_vectors_and_rejects_everything_else() {
    // Reference vectors produced by Anthropic's webhook signer.
    let body = br#"{"event":"test"}"#;
    let good = "v1,47xohAc9cBhF4YGVHZG9JCnrqQGTcJZsSaVPbRt6+MY=";
    assert_eq!(sign(KEY, "whe_abc", "1700000000", body), good);
    assert_eq!(
        sign(KEY, "whe_def", "1700000000", body),
        "v1,VL7XfWcdZMHez/bfPwkIB/M+JsQZqOGnUmmiStAypao="
    );
    assert_eq!(
        sign(KEY, "whe_abc", "1700000001", body),
        "v1,2QYRVo6cpfuB0f2giTb+u0YlycChcuD37LKaaJTHYK8="
    );
    assert_eq!(
        sign(KEY, "whe_abc", "1700000000", b""),
        "v1,I2NFmDyhk7LxSGpFYdF44MRq06pfZUfZz/SMWivup60="
    );
    let g = screener();
    let verify = |id, ts, sig: &str, body: &[u8], now| g.verify(id, ts, sig, body, now);
    assert!(verify("whe_abc", "1700000000", good, body, 1700000000));
    assert!(
        verify("whe_abc", "1700000000", good, body, 1700000300),
        "tolerance edge"
    );
    assert!(
        verify(
            "whe_abc",
            "1700000000",
            &format!("v1,AAAA {good}"),
            body,
            1700000000
        ),
        "any listed signature may match"
    );
    assert!(
        !verify("whe_abc", "1700000000", good, body, 1700000301),
        "stale"
    );
    assert!(
        !verify("whe_abc", "1700000000", good, body, 1699999699),
        "from the future"
    );
    assert!(
        !verify("whe_def", "1700000000", good, body, 1700000000),
        "id is signed"
    );
    assert!(
        !verify("whe_abc", "1700000000", good, b"{}", 1700000000),
        "body is signed"
    );
    let off = "v1,47xohAc9cBhF4YGVHZG9JCnrqQGTcJZsSaVPbRt6+MQ=";
    assert!(
        !verify("whe_abc", "1700000000", off, body, 1700000000),
        "one bit off"
    );
    assert!(
        !verify("whe_abc", "1700000000", "", body, 1700000000),
        "unsigned"
    );
    assert!(!verify("whe_abc", "", "", body, 1700000000), "no timestamp");
    assert!(
        !verify("whe_abc", "1700000000", "v1,not base64!", body, 1700000000),
        "garbage"
    );
    // While rotating, HONEYTOKENS_SECRET lists the new and the old secret; either key verifies.
    let old_key = b"the-previous-key";
    let g = Screener::new(TOKENS, &format!("{SECRET} whsec_{}\n", B64.encode(old_key))).unwrap();
    for (key, accepted) in [
        (KEY, true),
        (&old_key[..], true),
        (&b"some-other-key"[..], false),
    ] {
        let sig = sign(key, "whe_abc", "1700000000", body);
        assert_eq!(
            g.verify("whe_abc", "1700000000", &sig, body, 1700000000),
            accepted,
            "{}",
            String::from_utf8_lossy(key)
        );
    }
}

#[test]
fn http_layer_rejects_unsigned_and_tampered_requests() {
    let port = start();
    let body = frame("clean");
    assert_eq!(request(port, "POST", &[], &body).0, 401, "unsigned");
    let ts = unix_now().to_string();
    let sig = sign(KEY, "req_abc123", &ts, &body);
    let headers = [
        ("webhook-id", "req_abc123"),
        ("webhook-timestamp", ts.as_str()),
        ("webhook-signature", sig.as_str()),
    ];
    assert_eq!(
        request(port, "POST", &headers, &body),
        (200, ALLOW.to_string())
    );
    assert_eq!(
        request(port, "POST", &headers, &frame("clean!")).0,
        401,
        "tampered body"
    );
    assert_eq!(
        request(port, "POST", &headers, &frame(TOKEN)).0,
        401,
        "a token in an unsigned body is not a verdict"
    );
    let stale = (unix_now() - 301).to_string();
    let sig = sign(KEY, "req_abc123", &stale, &body);
    let headers = [
        ("webhook-id", "req_abc123"),
        ("webhook-timestamp", stale.as_str()),
        ("webhook-signature", sig.as_str()),
    ];
    let (status, reply) = request(port, "POST", &headers, &body);
    assert_eq!(status, 401, "signed more than 5 minutes ago");
    assert!(
        reply.contains("clock"),
        "the refusal names the clock: {reply}"
    );
}

#[test]
fn custom_headers_up_to_the_settings_limit_are_accepted() {
    // Organizations may add up to 16 custom headers to every request; this one carries
    // 16 of about 1 KiB each, well inside MAX_HEAD.
    let port = start();
    let body = frame("clean");
    let ts = unix_now().to_string();
    let sig = sign(KEY, "req_abc123", &ts, &body);
    let pad = "v".repeat(1012);
    let names: Vec<String> = (1..=16).map(|i| format!("x-custom-{i:02}")).collect();
    let mut headers = vec![
        ("webhook-id", "req_abc123"),
        ("webhook-timestamp", ts.as_str()),
        ("webhook-signature", sig.as_str()),
    ];
    headers.extend(names.iter().map(|name| (name.as_str(), pad.as_str())));
    assert_eq!(
        request(port, "POST", &headers, &body),
        (200, ALLOW.to_string()),
        "16 custom headers of 1 KiB each"
    );
}

#[test]
fn oversize_is_refused_from_the_header_and_the_server_survives() {
    let port = start();
    // A 100 GB claim with one byte behind it must cost nothing.
    let started = Instant::now();
    assert_eq!(
        request(port, "POST", &[("Content-Length", "99999999999")], b"x").0,
        413
    );
    let just_over = (MAX_BODY + 1).to_string();
    assert_eq!(
        request(port, "POST", &[("Content-Length", &just_over)], b"x").0,
        413
    );
    let too_many_digits = [("Content-Length", "99999999999999999999999999")];
    assert_eq!(request(port, "POST", &too_many_digits, b"x").0, 413);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(signed(port, &frame("still up")).0, 200);
}

#[test]
fn malformed_requests_are_refused_without_a_verdict() {
    let port = start();
    assert_eq!(request(port, "GET", &[], b"").0, 405);
    assert_eq!(
        request(port, "POST", &[("Content-Length", "")], b"{}").0,
        411,
        "no length"
    );
    assert_eq!(
        request(port, "POST", &[("Content-Length", "x")], b"{}").0,
        411,
        "not a number"
    );
    assert_eq!(
        request(port, "POST", &[("Content-Length", "+2")], b"{}").0,
        411,
        "not plain digits"
    );
    let two = [("Content-Length", "2"), ("Content-Length", "3")];
    assert_eq!(
        request(port, "POST", &two, b"{}").0,
        411,
        "two lengths that disagree"
    );
    assert_eq!(
        request(port, "POST", &[("Content-Encoding", "gzip")], b"{}").0,
        415,
        "a compressed body"
    );
    assert_eq!(
        request(port, "POST", &[("Content-Encoding", "identity")], b"{}").0,
        401,
        "identity is not compression: it gets as far as the signature check"
    );
    let chunked = [("Transfer-Encoding", "chunked"), ("Content-Length", "2")];
    assert_eq!(request(port, "POST", &chunked, b"{}").0, 411, "chunked");
    let mut stream = connect(port);
    let w = stream.get_mut();
    w.write_all(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(
        reply.starts_with("HTTP/1.1 411") && reply.contains("Transfer-Encoding"),
        "chunked without Content-Length: {reply}"
    );
    assert_eq!(
        request(port, "POST", &[("Content-Length", "2000")], b"0123456789").0,
        400,
        "truncated body"
    );
    let mut stream = connect(port);
    stream.get_mut().write_all(b"garbage\r\n\r\n").unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 400"), "{line}");

    // A header block the parser ends at a bare LF LF, before the CRLF CRLF we look for.
    let mut stream = connect(port);
    stream
        .get_mut()
        .write_all(b"POST / HTTP/1.1\nContent-Length: 0\n\nPOST / HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(
        reply.starts_with("HTTP/1.1 400") && reply.contains("malformed"),
        "bare-LF headers: {reply}"
    );
}

#[test]
fn a_body_that_stalls_or_trickles_is_cut_at_the_deadline() {
    // The deadline is 2 s under test; the answer is a 400.
    let port = start();
    let mut line = String::new();
    for trickle in [false, true] {
        let mut stream = connect(port);
        let started = Instant::now();
        let mut w = stream.get_mut().try_clone().unwrap();
        std::thread::spawn(move || {
            let _ = w.write_all(b"POST / HTTP/1.1\r\nContent-Length: 2000\r\n\r\n0123456789");
            while trickle && w.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        line.clear();
        stream.read_line(&mut line).unwrap();
        assert!(
            line.starts_with("HTTP/1.1 400"),
            "trickle={trickle}: {line}"
        );
        assert!(
            (2..4).contains(&started.elapsed().as_secs()),
            "{:?}",
            started.elapsed()
        );
    }
}

#[test]
fn oversize_headers_and_silent_connections_are_dropped_unanswered() {
    let port = start();
    let mut end = Vec::new();
    let mut stream = connect(port);
    let big = format!("POST / HTTP/1.1\r\nX-Pad: {}\r\n", "p".repeat(MAX_HEAD));
    let _ = stream.get_mut().write_all(big.as_bytes());
    let _ = stream.read_to_end(&mut end); // closed, possibly with a reset
    assert!(end.is_empty(), "{}", String::from_utf8_lossy(&end));
    let mut stream = connect(port);
    let started = Instant::now();
    stream.read_to_end(&mut end).unwrap();
    assert!(
        end.is_empty() && (2..4).contains(&started.elapsed().as_secs()),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn bad_configuration_is_rejected_at_startup() {
    assert!(Screener::new("", SECRET).is_err(), "no tokens");
    assert!(
        Screener::new("# only a comment\n\n", SECRET).is_err(),
        "no tokens"
    );
    assert!(
        Screener::new("short", SECRET).is_err(),
        "a short token would turn up by chance"
    );
    assert!(Screener::new("has a space in it", SECRET).is_err());
    assert!(Screener::new(&"t".repeat(256), SECRET).is_ok());
    assert!(
        Screener::new(&"t".repeat(257), SECRET).is_err(),
        "a longer token would be cut short in the deny reason"
    );
    assert!(
        Screener::new("quote\"inside\"", SECRET).is_err(),
        "JSON-escaped characters"
    );
    assert!(Screener::new("go-escapes-<this>", SECRET).is_err());
    assert!(Screener::new("back\\slash-token", SECRET).is_err());
    assert!(Screener::new("tab\there-token", SECRET).is_err());
    assert!(Screener::new("del\x7fhere-token", SECRET).is_err());
    assert!(Screener::new("ünïcödé-token", SECRET).is_err());
    assert!(Screener::new(TOKEN, "").is_err(), "no secret");
    assert!(Screener::new(TOKEN, "whsec_").is_err(), "empty key");
    assert!(
        Screener::new(TOKEN, "bXktc2VjcmV0LWtleQ==").is_err(),
        "missing whsec_ prefix"
    );
    assert!(Screener::new(TOKEN, "whsec_not base64!").is_err());
    assert!(
        Screener::new(TOKEN, &format!("{SECRET} whsec_")).is_err(),
        "a bad second secret is refused, not skipped"
    );
    assert!(Screener::new("php-escapes/this", SECRET).is_err());
    let error = Screener::new("# comment\n\nshort\n", SECRET).err().unwrap();
    assert!(
        error.starts_with("tokens file line 3:"),
        "names the file line: {error}"
    );
    assert!(Screener::new("canary-file_name.v2:ok~", SECRET).is_ok());
}
