# curl_impersonate — agent guide

Crystal HTTP client that impersonates browser TLS/HTTP2/HTTP3 fingerprints (port of Python curl_cffi, on libcurl-impersonate). Module `CurlImpersonate`. README.md documents the public API in full.

## Install and require

```yaml
dependencies:
  curl_impersonate:
    github: shpeckman/curl_impersonate
```

- `shards install` runs `scripts/install.sh` (postinstall): downloads `libcurl-impersonate-v<version>.<arch>-linux-<gnu|musl>.tar.gz` from github.com/lexiforest/curl-impersonate releases into `lib/curl_impersonate/ext/`. Needs `curl` or `wget`, and `tar`. Skips when `ext/VERSION` matches.
- Linux only: x86_64, i386, aarch64, arm (gnueabihf), riscv64, loongarch64. Other OSes fail in postinstall.
- Re-run manually: `sh lib/curl_impersonate/scripts/install.sh`.
- `require "curl_impersonate"`.
- Links dynamically to `ext/libcurl-impersonate.so` with an rpath to that absolute directory. A binary moved to another machine needs the library on its loader path (`LD_LIBRARY_PATH` or system lib dir).
- libcurl-impersonate bundles BoringSSL with hidden symbols; it coexists with Crystal's OpenSSL.
- Requires Crystal >= 1.23 (uses `Fiber::ExecutionContext::Isolated`). No `-Dpreview_mt` needed.

## Usage essentials

```crystal
CurlImpersonate.get(url, impersonate: "chrome")                 # one-off, temporary session
CurlImpersonate::Session.open(impersonate: "chrome") { |s| s.get(url) }
s = CurlImpersonate::Session.new(**options); ...; s.close        # must close
s.request("PATCH", url, json: data)
s.get(url) { |response| IO.copy(response.body_io, io) }          # streaming
s.websocket(url) # => CurlImpersonate::WebSocket, then on_message/send/run/close
```

- Request methods: `get post put patch delete head options request websocket`; every option of the README table can be passed per session or per request.
- Body args are mutually exclusive by precedence: `json` > `form` > `body` > `multipart`.
- `impersonate:` accepts a target string (`CurlImpersonate::TARGETS`, aliases in `TARGET_ALIASES`), the name of a stored fingerprint, or a `CurlImpersonate::Fingerprint` (JSON::Serializable, curl_cffi fingerprint field names).
- Stored fingerprints: `fingerprints.json` (curl_cffi format) in `$IMPERSONATE_CONFIG_DIR` | `$XDG_CONFIG_HOME/impersonate` | `~/.config/impersonate`; `Fingerprint#save(name)`, `.load(name)`, `.load?`, `.stored`, `.delete`, `#differences(other)`.
- Capture (separate require `curl_impersonate/capture`): `Capture.open { |c| c.browser("firefox") }`, `c.url(name)` + `c.fingerprint(name)` for other devices, `c.verify(fp)` → differing field names, `Capture.import([trackme_json])`. Needs `openssl` CLI; Firefox capture needs `certutil`. Skipped values in `c.warnings`.
- `ja3:`, `akamai:`, `perk:`, `extra_fp: CurlImpersonate::ExtraFingerprint.new(...)` apply after `impersonate`; `http_version:` applies last.
- `retry:` Int32 or `CurlImpersonate::Retry.new(count, delay:, jitter:, backoff: :linear | :exponential)`; retries only `RequestError`. A streamed `IO` body must be rewindable to retry.
- `curl_options: {CurlImpersonate::Opt::VERBOSE => true}` sets raw libcurl options last.
- Low level: `CurlImpersonate::Curl` (`setopt`, `getinfo`, `impersonate`, `on_body`, `on_header`, `perform`, `reset`, `close`); `Opt`, `Info`, `Code` enums cover all libcurl-impersonate options/infos/codes.

## Command line

`shards build` → `bin/curl_impersonate fingerprint capture BROWSER [-n NAME] [--headed] | serve NAME [-b ADDR] [-p PORT] [-H HOST] | import NAME FILE... | tls-client PROFILE... | wreq PLATFORM PROFILE... | list | show NAME | rm NAME... | verify NAME...` (`-t SECONDS` timeout, default 60). Exit 0 ok, 1 failure or unverified, 2 usage. `tls-client`/`wreq` need `tls-client-capture` / `wreq-capture` on PATH, built from the shard's `tools/tls-client` (Go) and `tools/wreq` (Rust).

## Outputs

- `Response`: `status_code`, `status`, `status_message`, `headers` (HTTP::Headers, final response only), `body` (charset-decoded String), `body_bytes`, `body_io`, `json`, `json(T)`, `cookies`, `url`, `http_version`, `redirect_count`, `redirect_url`, `elapsed`, `primary_ip`, `success?`, `redirect?`, `raise_for_status`.
- `Session#cookies` → `CookieJar` (`[]`, `[]?`, `[]=`, `<<`, `delete`, `clear`, `to_h`, Enumerable(HTTP::Cookie)).

## Errors

- Base `CurlImpersonate::Error` (`#code : Code?`). Transfer failures raise a `RequestError` subclass mapped from the libcurl code: `DNSError`, `ConnectionError`, `SSLError`, `CertificateVerifyError`, `TimeoutError`, `ProxyError`, `TooManyRedirects`, `InvalidURL`, `IncompleteRead`, `InterfaceError`, `UnrewindableBodyError`.
- Message format: `Failed to perform, curl: (<code>) <detail>. See https://curl.se/libcurl/c/libcurl-errors.html for more details.`
- `ImpersonateError`: unknown target (`Impersonating <target> is not supported`), malformed ja3/akamai/perk, `Fingerprint not found: <name>`, invalid fingerprint store or TrackMe document.
- `Capture#fingerprint`/`#browser` raise `TimeoutError` (`No capture of <name> within <span>: n of m connections`); `Capture.find_browser` raises `ArgumentError` (`Browser not found`).
- `HTTPError` (`#response`): only with `raise_for_status: true` or `Response#raise_for_status`; message `<code> Client Error: <reason> for url: <url>` (Server Error for 5xx).
- `WebSocketError`: handshake failure; `WebSocketClosed`: send after close, peer dropped without close frame.
- Using a closed session raises `Error` ("Session is closed").

## Gotchas

- Default `timeout` is 30 s for the whole transfer; streamed responses use it as connect timeout and maximum stall instead.
- `Accept-Encoding: gzip, deflate, br, zstd` is sent and bodies are decoded transparently, except when impersonating a `Fingerprint` whose headers lack Accept-Encoding.
- Header with empty value sends an empty header (`Name;`); user headers replace impersonated defaults of the same name.
- Each `Session` owns one background thread; each `WebSocket` owns another. Close them.
- The streaming block's response is closed when the block returns; reading `body_io` afterwards fails. Leaving the block early cancels the transfer.
- `WebSocket#close` blocks up to 5 s waiting for the peer's close frame and drops data frames received meanwhile. `close_code` is `nil` while open, the peer's code after close, `AbnormalClosure` (1006) if the peer dropped or timed out; a close frame without status gives `NoStatusReceived` (1005). Peer dropping after our close is not an error.
- `WebSocket#run` blocks until close; call `close` from a handler or another fiber. Messages from `run` handlers are dispatched on the calling fiber.
- Cookies without a domain (set via `cookies:` option or `jar["k"] = "v"`) go to every host.
- Only Linux release binaries are fetched; no Windows/macOS support.
