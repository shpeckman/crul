# crul — agent guide

Crystal HTTP client that impersonates browser TLS/HTTP2/HTTP3 fingerprints (port of Python curl_cffi, on libcurl-impersonate). Module `Crul`. README.md is an overview; `guides/` documents the public API in full (requests.md has the options table).

## Install and require

```yaml
dependencies:
  crul:
    github: shpeckman/crul
```

- `shards install` runs `scripts/install.sh` (postinstall): downloads `libcurl-impersonate-v<version>.<arch>-linux-<gnu|musl>.tar.gz` from github.com/lexiforest/curl-impersonate releases into `lib/crul/ext/`. Needs `curl` or `wget`, `sha256sum` or `shasum`, and `tar`. Fails when the archive does not match the SHA-256 pinned in the script; a new `VERSION` needs new checksums. Skips when `ext/VERSION` matches.
- Linux only: x86_64, i386, aarch64, arm (gnueabihf), riscv64, loongarch64. Other OSes fail in postinstall.
- Re-run manually: `sh lib/crul/scripts/install.sh`.
- `require "crul"`.
- Links dynamically to `ext/libcurl-impersonate.so` with an rpath to that absolute directory. A binary moved to another machine needs the library on its loader path (`LD_LIBRARY_PATH` or system lib dir). Set `CRUL_RPATH` when building to replace that directory, e.g. `CRUL_RPATH='$ORIGIN/../lib/crul'`.
- `packager.json` packages the `crul` program with the library in `lib/crul/` (`packager build . --output dist`). `scripts/build-program.sh` builds that program for x86_64 and aarch64 (`PACKAGER_PLATFORM`) with a pinned Zig as C compiler: it links OpenSSL, gc, PCRE2 and zlib statically from the sources pinned in `scripts/sources.txt` (built into `static/`, git-ignored) and fails when the program needs another shared library or a glibc newer than 2.17. `scripts/update-sources.py` updates the pins (`--check` only reports); a weekly workflow opens an issue when one is outdated.
- libcurl-impersonate bundles BoringSSL with hidden symbols; it coexists with Crystal's OpenSSL.
- Requires Crystal >= 1.23 (uses `Fiber::ExecutionContext::Isolated`). No `-Dpreview_mt` needed.

## Usage essentials

```crystal
Crul.get(url, impersonate: "chrome")                    # one-off, temporary session
Crul::Session.open(impersonate: "chrome") { |s| s.get(url) }
s = Crul::Session.new(**options); ...; s.close          # must close
s.request("PATCH", url, json: data)
s.get(url) { |response| IO.copy(response.body_io, io) } # streaming
s.websocket(url) # => Crul::WebSocket, then on_message/send/run/close
s.websocket(url).receive(timeout: 5.seconds) # => String | Bytes | Nil (nil once closed), no handlers needed
```

- Request methods: `get post put patch delete head options trace query request websocket`; every option of the `guides/requests.md` table can be passed per session or per request.
- Session-only: `Session.new(max_clients: n)` caps concurrent connections; `Session.new(guard: ->(address : Socket::IPAddress) { Bool })` is called before every new or reused connection (each resolved address, redirects included; with a proxy, the proxy's address) and `false` refuses it; when all addresses are refused the request raises `BlockedAddressError` (`#address`), never retried. Runs on a background thread (session's or a WebSocket's), one call at a time per session: must not block; an exception it raises fails the request. A guarded session accepts only http/https/ws/wss URLs (else `InvalidURL`), ignores `cache`, and does not show the guard its connection to the `doh_url` resolver. Block private ranges with the `internet` example of `guides/requests.md`: `loopback?`/`private?`/`link_local?` alone miss `0.0.0.0`, `::`, IPv4-mapped IPv6 and special-use ranges such as 100.64.0.0/10. `Session#upkeep` pings idle HTTP/2 connections (call periodically). Websocket-only: `websocket(url, max_message_size: bytes, autoclose: true, receive_retry: Retry | Int32 | nil)` (default 4 MiB; `autoclose: false` leaves the peer's close frame unanswered until `close`; `receive_retry` retries failed receives with `Retry` delays).
- `follow_redirects:` Bool or `Crul::Follow::All | ObeyCode | FirstOnly | Safe` (`Safe` refuses redirects to private/internal IPs on new connections, raising `ConnectionError`). `debug: true` writes a `curl --verbose`-style trace to STDERR.
- Options beyond the basics: `proxies: {"https" => url, "all://host" => url}` (lookup `scheme://host`, `all://host`, `scheme`, `all`; not together with `proxy`), `trust_env` (default true: libcurl honors `*_proxy` env vars; with `verify: true` the first existing file of `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` is the CA bundle, else libcurl's default or the first existing well-known system bundle; the packaged program falls back to its own `share/crul/cacert.pem`), `interface`, `dns` (String or Array), `doh_url`, `referer`, `max_recv_speed` (bytes/s), `cert` (path, `{cert, key}` or `{cert, key, password}`), `accept_encoding`, `default_encoding` (default "utf-8"), `quote` (default `""`: percent-encode invalid URL characters; String adds characters to encode; `false` leaves URL untouched), `discard_cookies`, `cache`.
- `cache: Crul::FileCache.new(path, expires: span, methods: {"GET"}, ignored_params: [...])` or `cache: 1.hour` (FileCache in `Dir.tempdir/crul_cache`). Custom store: subclass `Crul::Cache`, implement `get(key) : Entry?`, `set(key, entry)`, `delete(key)`, `clear`; `Cache#key(method, url, body)` gives a request's key.
- Body args are mutually exclusive by precedence: `json` > `form` > `body` > `multipart`.
- `impersonate:` accepts a target string (`Crul::TARGETS`, aliases in `TARGET_ALIASES`), the name of a stored fingerprint, or a `Crul::Fingerprint` (JSON::Serializable, curl_cffi fingerprint field names).
- Stored fingerprints: `fingerprints.json` (curl_cffi format) in `$IMPERSONATE_CONFIG_DIR` | `$XDG_CONFIG_HOME/impersonate` | `~/.config/impersonate`; `Fingerprint#save(name)`, `.load(name)`, `.load?`, `.stored`, `.delete`, `#differences(other)`.
- Capture (separate require `crul/capture`): `Capture.open { |c| c.browser("firefox") }`, `c.url(name)` + `c.fingerprint(name)` for other devices, `c.verify(fp)` → differing field names, `Capture.import([trackme_json])`. Needs `openssl` CLI; Firefox capture needs `certutil`. Skipped values in `c.warnings`. HTTP/3: `Capture.new(http3: true)` (needs `quic-capture` on PATH, built with `go build -o quic-capture ./tools/quic-capture`, Go >= 1.26; `ArgumentError` if missing), then `browser(b, http3: true)` / `fingerprint(name, http3: true)` fill `http3_*`/`quic_*`; `verify` checks them when `quic_transport_parameters` is set; `http3: true` on a capture without it raises `ArgumentError`. Remote devices reach HTTP/3 only via `Alt-Svc`, which Chromium ignores for locally installed CAs.
- `ja3:`, `akamai:`, `perk:`, `extra_fp: Crul::ExtraFingerprint.new(...)` apply after `impersonate`; `http_version:` applies last.
- `retry:` Int32 or `Crul::Retry.new(count, delay:, jitter:, backoff: :linear | :exponential)`; retries only `RequestError`, except `BlockedAddressError`. A streamed `IO` body must be rewindable to retry.
- `curl_options: {Crul::Opt::VERBOSE => true}` sets raw libcurl options last.
- Low level: `Crul::Curl` (`setopt`, `getinfo`, `impersonate`, `on_body`, `on_header`, `perform`, `reset`, `close`); `Opt`, `Info`, `Code` enums cover all libcurl-impersonate options/infos/codes.

## Command line

`shards build` → `bin/crul`:

- `METHOD URL [ITEM...]` (get post put patch delete head options trace query), HTTPie items: `Name:Value` header, `Name;` empty header, `k==v` query, `k=v` data (JSON string; form field with `--form`), `k:=json` raw JSON, `k@path` file (multipart; bare `@path` → field `file`), `+k=v` cookie. URL without scheme → https (http for a port ≠ 443); `:8080/x` → `http://localhost:8080/x`. Flags: `-j/--json` (default), `-f/--form`, `--multipart`, `--headers`, `--body`, `-v`, `-q`, `-p/--print HBhb`, `-d/--download`, `-o/--output FILE`, `-a/--auth USER:PASS`, `-i/--impersonate TARGET` (default chrome), `--proxy`, `--timeout SECONDS`, `--no-verify`, `--no-follow`, `--max-redirects N`, `--http1.1|--http2|--http3|--http3-only`.
- `run FILE [--no-session] [flags]`: sends `.http` file requests (`###` separators, `[METHOD] URL [HTTP/x]`, headers, blank line, body; `#`/`//` comments; `< path` include relative to the file; `> ...` handler lines ignored), one shared session by default.
- `doctor`: versions, platform, fingerprint store path and count.
- `fingerprint capture BROWSER [-n NAME] [--headed] [--http3] | serve NAME [-b ADDR] [-p PORT] [-H HOST] | import NAME FILE... | tls-client PROFILE... | wreq PLATFORM PROFILE... | list | show NAME | rm NAME... | verify NAME... [--http3]` (`-t SECONDS` timeout, default 60; `--http3` needs `quic-capture` on PATH); the `fingerprint` prefix may be omitted. `tls-client`/`wreq` need `tls-client-capture` / `wreq-capture` on PATH, built from the shard's `tools/tls-client` (Go) and `tools/wreq` (Rust).
- Exit 0 ok, 1 failed request, 4xx/5xx response or unverified fingerprint, 2 usage. Errors print `Error: <message>` on stderr.

## Outputs

- `Response`: `status_code`, `status`, `status_message`, `headers` (HTTP::Headers, final response only), `body` (decoded with `encoding`), `encoding` (charset or `default_encoding`; settable), `body_bytes`, `body_io`, `json`, `json(T)`, `cookies`, `url`, `http_version`, `history` (Array(Response), one per redirect hop: status, headers, url, no body), `redirect_count`, `redirect_url`, `elapsed`, `primary_ip`, `primary_port`, `local_ip`, `local_port`, `download_size`, `upload_size`, `header_size`, `request_size`, `success?`, `redirect?`, `raise_for_status`.
- `Session#cookies` → `CookieJar`, Enumerable(HTTP::Cookie) scoped by domain and path: `[]`, `[]?`, `get(name, domain = nil, path = nil)`, `[]=` (no domain), `set(name, value, domain = nil, path = "/", *, secure, http_only, expires)`, `<<(HTTP::Cookie)`, `update(Hash | Enumerable(HTTP::Cookie))`, `delete(name, domain = nil, path = nil)`, `clear(domain = nil, path = nil)`, `to_h(domain = nil, path = nil)`.
- `WebSocket`: `on_open`, `on_message`, `on_binary`, `on_ping`, `on_pong`, `on_close(code, reason)`, `on_error(exception)`, `send(String | Bytes)`, `send_json(value)`, `ping`, `pong`, `run`, `receive(timeout = nil)`, `close(code, message)`, `terminate` (drop without close handshake), `closed?`, `close_code`, `close_reason`.

## Errors

- Base `Crul::Error` (`#code : Code?`). Transfer failures raise a `RequestError` subclass mapped from the libcurl code: `DNSError`, `ConnectionError`, `BlockedAddressError` (`#address`, session `guard:` refused), `SSLError`, `CertificateVerifyError`, `TimeoutError`, `ProxyError`, `TooManyRedirects`, `InvalidURL`, `IncompleteRead`, `InterfaceError`, `UnrewindableBodyError`.
- Message format: `Failed to perform, curl: (<code>) <detail>. See https://curl.se/libcurl/c/libcurl-errors.html for more details.`
- `ImpersonateError`: unknown target (`Impersonating <target> is not supported`), malformed ja3/akamai/perk, `Fingerprint not found: <name>`, invalid fingerprint store or TrackMe document.
- `Capture#fingerprint`/`#browser` raise `TimeoutError` (`No capture of <name> within <span>: n of m connections[, n of m HTTP/3 connections]`); `Capture.find_browser` raises `ArgumentError` (`Browser not found`).
- `HTTPError` (`#response`): only with `raise_for_status: true` or `Response#raise_for_status`; message `<code> Client Error: <reason> for url: <url>` (Server Error for 5xx).
- `WebSocketError`: handshake failure (`#cause` holds the reason, e.g. `BlockedAddressError`, `TimeoutError`), message over `max_message_size` (connection closed with `MessageTooBig`); `WebSocketClosed`: send after close, peer dropped without close frame; `WebSocketTimeout`: `receive(timeout:)` got no message in time (`No WebSocket message received in time`).
- `CookieConflict` (`There are multiple cookies with name <name>`): `jar[name]`/`get(name)` matched several domains/paths with different values; pass domain/path.
- Using a closed session raises `Error` ("Session is closed").

## Gotchas

- Default `timeout` is 30 s for the whole transfer; streamed responses use it as connect timeout and maximum stall instead. `max_time:` limits the whole request in both cases (also a streamed body read slowly), all `retry` attempts and delays together, and a WebSocket's handshake; the shorter of `timeout` and `max_time` wins. Zero `max_time` means no limit; negative fails at once with `TimeoutError` (WebSockets: `WebSocketError` with that `cause`).
- `Accept-Encoding: gzip, deflate, br, zstd` is sent and bodies are decoded transparently, except when impersonating a `Fingerprint` whose headers lack Accept-Encoding.
- Header with empty value sends an empty header (`Name;`); user headers replace impersonated defaults of the same name.
- Each `Session` owns one background thread; each `WebSocket` owns another. Close them.
- The streaming block's response is closed when the block returns; reading `body_io` afterwards fails. Leaving the block early cancels the transfer.
- `WebSocket#close(code, message)` sends unsendable codes (1004-1006, 1015, unassigned, outside 1000-4999) as 1011 `InternalServerError` and cuts the reason to 123 bytes on a UTF-8 boundary.
- `WebSocket#close` blocks up to 5 s waiting for the peer's close frame and drops data frames received meanwhile. `close_code` is `nil` while open, the peer's code after close, `AbnormalClosure` (1006) if the peer dropped or timed out; a close frame without status gives `NoStatusReceived` (1005). Peer dropping after our close is not an error.
- `WebSocket#run` blocks until close; call `close` from a handler or another fiber. Messages from `run` handlers are dispatched on the calling fiber.
- Cookies without a domain (set via `cookies:` option or `jar["k"] = "v"`) go to every host. Response cookies are domain/path scoped; cookies set during redirects are kept. `discard_cookies: true` leaves the jar untouched.
- Cache: only methods in `Cache#methods` (GET by default), non-streamed, with no `IO`/multipart body, in a session without `guard:`; only 2xx/3xx stored; `expires` zero = never expires. Cached hits update the jar and honor `raise_for_status`.
- `WebSocket`: read with either `run` or `receive`, from one fiber at a time.
- `quote` defaults to percent-encoding characters a URL may not contain (spaces → `%20`); pass `quote: false` to send URLs verbatim.
- Only Linux release binaries are fetched; no Windows/macOS support.
