# honeytokens

Reference implementation. Not maintained and not accepting contributions.

honeytokens is a small server for Claude's
[Inference hooks](https://platform.claude.com/docs/en/manage-claude/inference-hooks-endpoint)
API. Once it is connected, Anthropic sends it the transcript of every governed
inference request before the model sees it. If the transcript contains any
string from a list you provide, honeytokens answers `deny` and the request is
blocked. Otherwise it answers `allow`.

It is built for honey tokens. You plant fake secrets somewhere an agent should
never look, such as outside its sandbox, and list them here. If one of them ever
turns up in a request, something read a file it should not have, and the request
stops there.

The whole thing is one Rust file of about 400 lines, plus tests. It has five
dependencies and no async runtime, so it is quick to read and to audit.

## Build and run

```
cargo build --release
HONEYTOKENS_SECRET='whsec_...' ./target/release/honeytokens tokens.txt
```

You need Rust 1.75 or newer. If your system's Rust is older,
[rustup](https://rustup.rs) will install a current one.

There are four things you can set:

- `HONEYTOKENS_SECRET` is the signing secret (`whsec_...`) from the Inference
  hooks settings page. It is required, and a request that is not signed with it
  gets a `401`. While you are rotating the secret it can hold two values; see
  [Rotating the secret](#rotating-the-secret).
- `HONEYTOKENS_THREADS` is how many requests are handled at once, 16 by default.
  Memory grows with it, because each request being handled can hold a body of up
  to 64 MiB. It only sets capacity: whatever the number, anyone who can reach the
  port can open that many connections. What protects the port is the allowlist
  in [Putting it on the internet](#putting-it-on-the-internet).
- `--no-echo-token` keeps the matched token out of the error message the user
  sees. [How it works](#how-it-works) explains the trade-off.
- A listen address can follow the tokens file, as in
  `honeytokens tokens.txt 0.0.0.0:8000`. Without one, the server listens on
  `127.0.0.1:8000`. Only change it if your TLS proxy runs on a different machine,
  and in that case make sure nothing else can reach the port: traffic between the
  proxy and honeytokens is not encrypted, and the allowlist described below
  protects only the proxy.

The URL path does not matter. honeytokens answers on any path.

### The tokens file

Put one token on each line. Blank lines and lines that start with `#` are
ignored, and spaces around a token are trimmed. To change the list, edit the
file and restart the server.

A token has to be 8 to 256 characters of printable ASCII, with no spaces and
none of `" \ / < > &`. Those are the characters a JSON encoder might escape, and
honeytokens looks for each token exactly as you wrote it, so the server refuses
to start if a token contains one. Matching is case-sensitive.

A request is denied if a token appears anywhere in it, so choose strings that
would never occur by accident. A long random string is ideal: for example,
`openssl rand -hex 16 >> tokens.txt` adds a 32-character one. An ordinary word,
however long, would block legitimate traffic.

## Putting it on the internet

Anthropic will only call a public `https://` URL on port 443 that has a
certificate from a public CA. It does not follow redirects, and it does not
allow tunnel services. honeytokens speaks plain HTTP, so it needs a
TLS-terminating proxy in front of it. The proxy must also turn away everything
that does not come from Anthropic's address range, `160.79.106.0/24`. This
`Caddyfile` does both:

```
hooks.example.com {
    @others not remote_ip 160.79.106.0/24
    respond @others 403
    reverse_proxy 127.0.0.1:8000
}
```

Do not leave the allowlist out. honeytokens handles 16 requests at a time unless
you change `HONEYTOKENS_THREADS`, so anyone who can reach the port can tie it up
just by opening that many connections and sending nothing. A request that gets
stuck behind them counts as a webhook failure. With the default failure
handling, "Allow the request", a failed request goes to the model unscreened.
Enough failures also trip the
[circuit breaker](https://platform.claude.com/docs/en/manage-claude/inference-hooks-configuration#circuit-breaker),
which stops screening altogether until it is reset. So only Anthropic's range
should be able to reach the port.

The allowlist is an extra layer and not a replacement for the signature check,
which is always on. That range carries other traffic from Anthropic besides
Inference hooks, so a connection from it is not proof of a genuine request.

Request bodies can be as large as 64 MiB. Caddy passes them through untouched.
nginx does not: its default `client_max_body_size` is 1 MB, so a large
transcript would be rejected before honeytokens ever saw it, and Anthropic would
count that as a webhook failure too. If you use nginx, raise that limit and give
it the same allowlist:

```
client_max_body_size 64m;
allow 160.79.106.0/24;
deny all;
```

## Connecting it to your organization

In claude.ai, open Organization settings → Data and privacy and find the
Inference hooks section.

1. Turn on "Allow for your organization". This unlocks the Inference hooks
   settings page, where the rest of the steps happen. "Enforce verdicts" stays
   off until step 5.
2. Save your endpoint URL. The first save shows the signing secret once, so copy
   it. (If the organization already had an endpoint, generate a secret under
   "Request signing" instead.)
3. Start honeytokens with that secret in `HONEYTOKENS_SECRET`.
4. Press "Test connection". It should report an allow verdict.
5. Turn on "Enforce verdicts".

### Rotating the secret

"Rotate secret" takes effect immediately, but requests signed with the old
secret can keep arriving for about a minute. To accept both, restart honeytokens
as soon as you have rotated, with the new secret first and the old one after it:

```
HONEYTOKENS_SECRET='whsec_new... whsec_old...'
```

Take the old secret out the next time you restart.

That still leaves a short gap. Between pressing "Rotate secret" and that
restart, honeytokens does not know the new secret yet, so requests signed with
it get a `401`. Your organization's failure handling treats each of those as a
webhook failure, and if it is set to "Block the request", those users are
blocked. To avoid that, turn "Enforce verdicts" off first and wait a minute for
the change to take effect. Then rotate, restart honeytokens, and turn "Enforce
verdicts" back on. Keep in mind that prompts are not screened while it is off.

## How it works

For each request, honeytokens checks the
[Standard Webhooks](https://www.standardwebhooks.com/) signature and then
searches the raw body for every token at once. If it finds nothing it replies
`{"action":"allow"}`. Otherwise it replies with a deny:

```
{"action":"deny","deny_reason":"This request contains a string your organization has blocked: <token>","reference_id":"canary-2"}
```

The user sees `deny_reason` in their error message, and by default it includes
the token that was found. That is deliberate. Claude Code repeats API errors
into the conversation, so when a subagent's request is denied, the error lands
in the parent agent's transcript with the token in it. The parent's next request
then contains the token too, and it is denied as well. Without the token in the
message, only the subagent would be stopped and the parent would carry on. The
cost is that the token appears wherever the error is shown or logged, so anyone
who reads it learns which string is the honey token. `--no-echo-token` leaves
the token out.

honeytokens logs one line per connection to stderr, and never logs token values
or transcript contents. With the default 16 threads it can use up to about
1.5 GiB of memory, since each thread can be holding a body of up to 64 MiB. It
needs only a few MiB when idle, and the ceiling scales with
`HONEYTOKENS_THREADS`.

## Tests

```
cargo test
```

As a rough guide to speed: on a shared 2.6 GHz machine, with 16 tokens of 32
random lowercase letters and digits, a signed 4 MB transcript is answered in
about 15 ms on a single connection, or about 250 to 300 MB/s, largely content
agnostic.
