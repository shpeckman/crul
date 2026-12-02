# curl_impersonate

HTTP client for Crystal that impersonates the TLS, HTTP/2 and HTTP/3 fingerprints of real browsers. It is a port of the Python library [curl_cffi](https://github.com/lexiforest/curl_cffi) and is built on [libcurl-impersonate](https://github.com/lexiforest/curl-impersonate).

- Browser impersonation: Chrome, Edge, Safari, Firefox and Tor targets, or a custom fingerprint (JA3, Akamai, full `Fingerprint`)
- Sessions with cookies, connection reuse, retries and a base URL
- Concurrent requests from many fibers
- Streaming downloads and uploads
- Multipart forms
- WebSockets with the session's fingerprint
- Raw access to libcurl easy handles

Linux only (x86_64, i386, aarch64, arm, riscv64, loongarch64; glibc or musl).

## Installation

Add the dependency to `shard.yml`:

```yaml
dependencies:
  curl_impersonate:
    github: shpeckman/curl_impersonate
```

Run `shards install`. The postinstall script downloads the libcurl-impersonate release that matches the shard into `ext/`; `curl` or `wget` and `tar` must be available. Binaries link against that library through an rpath, so keep the `lib/curl_impersonate/ext` directory next to the project or install the library on the system path.

## Usage

```crystal
require "curl_impersonate"

response = CurlImpersonate.get("https://tls.browserleaks.com/json", impersonate: "chrome")
response.status_code      # => 200
response.json["ja3n_hash"] # => "..."
```

### Sessions

A `Session` keeps cookies, connections and TLS sessions between requests. Options given to `Session.new` apply to every request; the same options given to a request override them for that request, except `headers`, `params`, `cookies` and `curl_options`, which are merged.

```crystal
CurlImpersonate::Session.open(impersonate: "safari", base_url: "https://example.com") do |session|
  session.post("/login", form: {"user" => "me", "password" => "secret"})
  puts session.cookies.to_h
  puts session.get("/account", params: {"tab" => "orders"}).body
end
```

A session without a block must be closed with `Session#close`. Requests block only the calling fiber; one session serves many fibers at once.

### Request bodies

Each request takes at most one body:

| Argument    | Type                                 | Default `Content-Type`              |
| ----------- | ------------------------------------ | ----------------------------------- |
| `body`      | `String`, `Bytes` or `IO` (streamed) | `application/octet-stream`          |
| `form`      | `Hash(String, String)`, `URI::Params`| `application/x-www-form-urlencoded` |
| `json`      | any value with `#to_json`            | `application/json`                  |
| `multipart` | `CurlImpersonate::Multipart`         | `multipart/form-data`               |

```crystal
form = CurlImpersonate::Multipart.new
  .add("title", "report")
  .add_file("file", "report.pdf", content_type: "application/pdf")
session.post("/upload", multipart: form)
```

### Options

| Option             | Type                                        | Default    | Description |
| ------------------ | ------------------------------------------- | ---------- | ----------- |
| `impersonate`      | `String`, `Fingerprint`                     | none       | Browser target (see `CurlImpersonate::TARGETS` and `TARGET_ALIASES`) or a custom fingerprint |
| `default_headers`  | `Bool`                                      | `true`     | Sends the browser's default headers with `impersonate` |
| `ja3`              | `String`                                    | none       | TLS fingerprint as a JA3 string |
| `akamai`           | `String`                                    | none       | HTTP/2 fingerprint as an Akamai string |
| `perk`             | `String`                                    | none       | HTTP/3 fingerprint: `settings\|pseudo_header_order\|quic_transport_parameters` |
| `extra_fp`         | `ExtraFingerprint`                          | none       | Fingerprint details that `ja3` and `akamai` do not cover |
| `base_url`         | `String`                                    | none       | URL that relative request URLs resolve against |
| `params`           | `Hash(String, String)`, `URI::Params`       | none       | Query parameters appended to the URL |
| `headers`          | `Hash(String, String)`, `HTTP::Headers`     | none       | Request headers; they replace impersonated headers of the same name, and an empty value sends an empty header |
| `cookies`          | `Hash(String, String)`                      | none       | Cookies; on a session they seed the jar |
| `auth`             | `{String, String}`                          | none       | User name and password for basic authentication |
| `proxy`            | `String`                                    | none       | Proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`, ...) |
| `proxy_auth`       | `{String, String}`                          | none       | Proxy user name and password |
| `timeout`          | `Time::Span`                                | 30 seconds | Whole-transfer timeout; for streamed responses, the connect timeout and the longest stall |
| `connect_timeout`  | `Time::Span`                                | none       | Connect timeout |
| `follow_redirects` | `Bool`                                      | `true`     | Follows redirects |
| `max_redirects`    | `Int32`                                     | 30         | Maximum redirects to follow |
| `verify`           | `Bool`, `String`                            | `true`     | Verifies certificates; a `String` is the path of a CA bundle |
| `http_version`     | `HttpVersion`                               | target's   | HTTP version to use |
| `retry`            | `Int32`, `Retry`                            | 0          | Retries of requests that fail with a `RequestError` |
| `raise_for_status` | `Bool`                                      | `false`    | Raises `HTTPError` for 4xx and 5xx responses |
| `curl_options`     | `Hash(Opt, Bool \| Int \| String \| ...)`   | none       | Raw libcurl options, set last |

```crystal
retry = CurlImpersonate::Retry.new(3, delay: 500.milliseconds, jitter: 100.milliseconds, backoff: :exponential)
session = CurlImpersonate::Session.new(impersonate: "chrome", retry: retry, raise_for_status: true)
```

### Impersonation targets

`impersonate` takes a versioned target such as `"chrome136"`, `"safari184_ios"` or `"firefox144"`, or an alias that follows the newest version: `chrome`, `chrome_android`, `edge`, `safari`, `safari_ios`, `safari_beta`, `safari_ios_beta`, `firefox`, `tor`. `CurlImpersonate::TARGETS` lists the versioned targets. An unknown target raises `ImpersonateError`.

### Custom fingerprints

```crystal
CurlImpersonate.get(
  "https://tls.browserleaks.com/json",
  ja3: "771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0",
  akamai: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
  extra_fp: CurlImpersonate::ExtraFingerprint.new(tls_grease: true, tls_permute_extensions: true),
)
```

JA3: `TLSVersion,Ciphers,Extensions,Curves,PointFormats` with decimal IDs joined by `-`. The TLS version is one of `769`–`772` (TLS 1.0–1.3) and the only accepted point format is `0`. A trailing padding extension (`21`) is dropped. With `tls_permute_extensions`, the extension order is left to the TLS library.

Akamai: `settings|window_update|streams|pseudo_header_order`, where settings are `id:value` pairs joined by `;` or `,`, `streams` is `0` for none, and the pseudo-header order uses `m`, `a`, `s`, `p`.

A `Fingerprint` describes a complete client, as JSON with the field names of curl_cffi's fingerprint files:

```crystal
fingerprint = CurlImpersonate::Fingerprint.from_json(File.read("chrome.json"))
session = CurlImpersonate::Session.new(impersonate: fingerprint)
```

### Stored fingerprints

Fingerprints saved with `Fingerprint#save(name)` live in `fingerprints.json` in the config directory: `$IMPERSONATE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/impersonate`, else `~/.config/impersonate`. The file uses curl_cffi's format, so files from curl_cffi work too. A stored name works as `impersonate` target; built-in targets take precedence.

```crystal
fingerprint.save("my-chrome")
CurlImpersonate.get(url, impersonate: "my-chrome")
CurlImpersonate::Fingerprint.stored    # => {"my-chrome" => #<CurlImpersonate::Fingerprint ...>}
CurlImpersonate::Fingerprint.load("my-chrome")
CurlImpersonate::Fingerprint.delete("my-chrome")
```

### Capturing fingerprints

`require "curl_impersonate/capture"` adds `CurlImpersonate::Capture`, a local HTTPS server that records the TLS ClientHello and the HTTP/2 settings, priority and headers of clients that connect to it, and turns them into a `Fingerprint`. It needs the `openssl` command to create its CA and certificate, kept in `capture/` under the config directory.

```crystal
require "curl_impersonate/capture"

CurlImpersonate::Capture.open do |capture|
  capture.browser("firefox").save("firefox")       # headless local browser
  puts capture.url("phone")                        # open this on another device...
  capture.fingerprint("phone").save("phone")       # ...and wait for it
  capture.verify(CurlImpersonate::Fingerprint.load("firefox")) # => [] when reproduced
end
```

- `#browser` runs `chrome`, `chromium`, `firefox`, `edge`, `brave`, `opera` or an executable path headless with a temporary profile. Firefox needs `certutil` (NSS tools).
- `#fingerprint(name, connections: 2)` waits for two connections to `#url(name)` so it can tell whether the client permutes its TLS extensions. Pages that load first time request themselves again.
- Other devices must trust `#ca_certificate` or accept the certificate warning; pass `bind: "0.0.0.0", hostname: "<lan-ip>"` to `.new`.
- `#verify` impersonates a fingerprint against the capture and returns the fields libcurl-impersonate did not reproduce.
- Values libcurl-impersonate cannot send (some ciphers, groups, signature algorithms, extensions) are skipped and listed in `#warnings`.
- `Capture.import(documents)` reads TrackMe JSON, as returned by `https://tls.peet.ws/api/all`, one document per connection.
- HTTP/3 is not captured.

### Command line

`shards build` builds `bin/curl_impersonate`:

```
curl_impersonate fingerprint capture BROWSER [-n NAME] [--headed]
curl_impersonate fingerprint serve NAME [-b ADDRESS] [-p PORT] [-H HOST]
curl_impersonate fingerprint import NAME FILE...
curl_impersonate fingerprint tls-client PROFILE...
curl_impersonate fingerprint wreq PLATFORM PROFILE...
curl_impersonate fingerprint list | show NAME | rm NAME... | verify NAME...
```

`serve` prints a URL for phones and other devices on the LAN and saves the first device that opens it. `tls-client` and `wreq` replay the profiles of [bogdanfinn/tls-client](https://github.com/bogdanfinn/tls-client) and [wreq-util](https://github.com/0x676e67/wreq-util) against a capture; build their helpers from `tools/` (`go build -o tls-client-capture ./tools/tls-client`, `cargo build --release --manifest-path tools/wreq/Cargo.toml`) and put `tls-client-capture` / `wreq-capture` on `PATH`. tls-client profiles carry no HTTP headers, so those fingerprints have none. `verify` exits with 1 when a fingerprint is not reproduced; usage errors exit with 2.

### Responses

```crystal
response = session.get("/data")
response.status_code    # => 200
response.status         # => HTTP::Status::OK
response.headers["Content-Type"]
response.body           # decoded with the response charset
response.body_bytes
response.json           # JSON::Any
response.json(MyType)   # any JSON::Serializable type
response.cookies        # cookies set by this response
response.url            # final URL after redirects
response.http_version   # => CurlImpersonate::HttpVersion::V2
response.elapsed
response.raise_for_status
```

### Streaming

The block forms of the request methods yield before the body arrives; read it from `Response#body_io`. The transfer pauses while the reader falls behind, and stops when the block returns.

```crystal
session.get("https://example.com/large.bin") do |response|
  File.open("large.bin", "w") { |file| IO.copy(response.body_io, file) }
end
```

An `IO` passed as `body` is uploaded in chunks as it is read.

### Cookies

`Session#cookies` is a `CookieJar`:

```crystal
session.cookies["token"] = "abc"
session.cookies["token"]?    # => "abc"
session.cookies << HTTP::Cookie.new("lang", "en", domain: "example.com")
session.cookies.each { |cookie| puts cookie.name }
session.cookies.delete("token")
session.cookies.clear
```

Cookies without a domain are sent to every host.

### WebSockets

```crystal
ws = session.websocket("wss://echo.example.com")
ws.on_message do |message|
  puts message
  ws.close
end
ws.on_binary { |bytes| puts bytes.size }
ws.on_close { |code, reason| puts code }
ws.send("hello")
ws.run
```

`WebSocket#run` dispatches messages until the connection closes. `#send`, `#ping`, `#pong` and `#close` may be called from any fiber. libcurl answers pings automatically.

`WebSocket#close` waits up to five seconds for the peer's close frame; messages arriving in the meantime are dropped. `#close_code` and `#close_reason` then hold what the peer sent, or `CloseCode::AbnormalClosure` when the connection ended without a close frame.

### Errors

All errors inherit `CurlImpersonate::Error`; `Error#code` is the libcurl result code.

```
Error
├── RequestError
│   ├── ConnectionError
│   │   ├── DNSError
│   │   └── SSLError
│   │       └── CertificateVerifyError
│   ├── HTTPError                 (#response)
│   │   └── IncompleteRead
│   ├── ImpersonateError
│   ├── InterfaceError
│   ├── InvalidURL
│   ├── ProxyError
│   ├── TimeoutError
│   ├── TooManyRedirects
│   └── UnrewindableBodyError
└── WebSocketError
    └── WebSocketClosed
```

### libcurl easy handles

`CurlImpersonate::Curl` exposes libcurl directly. Every option and info of libcurl-impersonate is available through the `Opt` and `Info` enums.

```crystal
curl = CurlImpersonate::Curl.new
curl.impersonate("chrome")
curl.setopt(CurlImpersonate::Opt::URL, "https://example.com")
curl.on_body { |bytes| STDOUT.write(bytes) }
curl.perform
curl.getinfo(CurlImpersonate::Info::RESPONSE_CODE) # => 200
curl.close
```

## License

MIT. libcurl-impersonate and its bundled libraries carry their own licenses; see `ext/LICENSE*` after installation.
