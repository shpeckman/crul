# Requests

## Sessions

A `Session` keeps cookies, connections and TLS sessions between requests. Options given to `Session.new` apply to every request; the same options given to a request override them for that request, except `headers`, `params`, `cookies`, `proxies` and `curl_options`, which are merged.

```crystal
CurlImpersonate::Session.open(impersonate: "safari", base_url: "https://example.com") do |session|
  session.post("/login", form: {"user" => "me", "password" => "secret"})
  puts session.cookies.to_h
  puts session.get("/account", params: {"tab" => "orders"}).body
end
```

A session without a block must be closed with `Session#close`. Requests block only the calling fiber; one session serves many fibers at once. `Session.new(max_clients: 10)` caps the connections open at once; further requests wait for a free one.

`guard:` is called with every address the session is about to connect to, after DNS resolution and on redirects, and again when a request reuses a connection; returning `false` refuses the connection. A request whose addresses are all refused raises `BlockedAddressError` and is not retried. An exception raised by the guard fails the request. Through a proxy the guard sees the proxy's address. The guard must not block; it runs on a background thread (the session's or a WebSocket's), one call at a time per session.

```crystal
# Public addresses only.
internet = ->(address : Socket::IPAddress) do
  if v6 = Socket::IPAddress.parse_v6_fields?(address.address)
    # 2000::/3 without 2001::/23, 2001:db8::/32, 2002::/16 and 3fff::/20.
    case {v6[0], v6[1]}
    when {0x2001, 0...0x200}, {0x2001, 0xdb8}, {0x2002, _}, {0x3fff, 0...0x1000} then false
    else                                                                              v6[0] & 0xe000 == 0x2000
    end
  elsif v4 = Socket::IPAddress.parse_v4_fields?(address.address)
    # Shared, protocol, documentation, 6to4 relay and benchmark ranges.
    case {v4[0], v4[1], v4[2]}
    when {100, 64..127, _}, {192, 0, 0}, {192, 0, 2}, {192, 88, 99}, {198, 18..19, _}, {198, 51, 100}, {203, 0, 113}
      false
    else
      0 < v4[0] < 224 && !address.loopback? && !address.private? && !address.link_local?
    end
  else
    false
  end
end

CurlImpersonate::Session.open(guard: internet) do |session|
  session.get("http://127.0.0.1/") # raises CurlImpersonate::BlockedAddressError
end
```

A session with a guard:

- sends only `http`, `https`, `ws` and `wss` URLs; others, such as `file://`, raise `InvalidURL`;
- ignores the `cache` option, since a stored response may come from an address the guard refuses;
- does not show the guard its connection to the `doh_url` resolver, so take that URL from trusted configuration only.

The module methods (`CurlImpersonate.get(url, **options)` and the others) send one request through a temporary session.

## Request methods

`get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `trace` and `query`, plus `request(method, url)` for any other method:

```crystal
session.request("PROPFIND", "/files", headers: {"Depth" => "1"})
```

## Request bodies

Each request takes at most one body:

| Argument    | Type                                 | Default `Content-Type`              |
| ----------- | ------------------------------------ | ----------------------------------- |
| `body`      | `String`, `Bytes` or `IO` (streamed) | `application/octet-stream`          |
| `form`      | `Hash(String, String)`, `URI::Params`| `application/x-www-form-urlencoded` |
| `json`      | any value with `#to_json`            | `application/json`                  |
| `multipart` | `CurlImpersonate::Multipart`         | `multipart/form-data`               |

When several are given, `json` wins over `form`, `form` over `body` and `body` over `multipart`.

```crystal
form = CurlImpersonate::Multipart.new
  .add("title", "report")
  .add_file("file", "report.pdf", content_type: "application/pdf")
session.post("/upload", multipart: form)
```

## Options

| Option             | Type                                        | Default    | Description |
| ------------------ | ------------------------------------------- | ---------- | ----------- |
| `impersonate`      | `String`, `Fingerprint`                     | none       | Browser target or custom fingerprint; see [Impersonation](impersonation.md) |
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
| `proxy`            | `String`                                    | none       | Proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`, ...) for every request |
| `proxies`          | `Hash(String, String)`                      | none       | Proxy per target, keyed `"scheme://host"`, `"all://host"`, `"scheme"` or `"all"`, first match in that order; excludes `proxy` |
| `proxy_auth`       | `{String, String}`                          | none       | Proxy user name and password |
| `trust_env`        | `Bool`                                      | `true`     | Uses the `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy` environment variables when no proxy is given, and the CA bundle of `SSL_CERT_FILE`, `CURL_CA_BUNDLE` or `REQUESTS_CA_BUNDLE` (first existing file) when `verify` is `true` |
| `timeout`          | `Time::Span`                                | 30 seconds | Timeout of each attempt; for streamed responses, the connect timeout and the longest stall. The shorter of `timeout` and `max_time` applies |
| `connect_timeout`  | `Time::Span`                                | none       | Connect timeout |
| `max_time`         | `Time::Span`                                | none       | Limit on the whole request, including retries, their delays and a streamed body; for WebSockets, on the handshake. Zero means no limit, a negative span fails at once |
| `follow_redirects` | `Bool`, `Follow`                            | `true`     | Follows redirects; a `Follow` picks the policy, see below |
| `max_redirects`    | `Int32`                                     | 30         | Maximum redirects to follow |
| `verify`           | `Bool`, `String`                            | `true`     | Verifies certificates; a `String` is the path of a CA bundle |
| `cert`             | `String`, `{cert, key}`, `{cert, key, password}` | none  | Client certificate: PEM file path, with a separate key file and the key's password |
| `interface`        | `String`                                    | none       | Network interface, local IP address or host name to send from |
| `dns`              | `String`, `Array(String)`                   | system's   | DNS servers (`"1.1.1.1"`, `"[::1]:53"`) |
| `doh_url`          | `String`                                    | none       | DNS-over-HTTPS resolver URL; the session's `guard:` does not see the connection to it |
| `referer`          | `String`                                    | none       | `Referer` header |
| `max_recv_speed`   | `Int`                                       | none       | Download limit in bytes per second |
| `accept_encoding`  | `String`                                    | see below  | `Accept-Encoding` header and the encodings decoded |
| `default_encoding` | `String`                                    | `"utf-8"`  | Charset of `Response#body` when the response names none |
| `quote`            | `String`, `Bool`                            | `""`       | Percent-encodes characters URLs may not contain; the characters of a `String` are encoded as well; `false` sends the URL as given |
| `discard_cookies`  | `Bool`                                      | `false`    | Keeps the session's cookie jar unchanged by responses; see [Cookies](cookies.md) |
| `cache`            | `Cache`, `Time::Span`                       | none       | Response cache; see [Caching](caching.md). Ignored by sessions with a `guard:` |
| `http_version`     | `HttpVersion`                               | target's   | HTTP version to use |
| `retry`            | `Int32`, `Retry`                            | 0          | Retries of requests that fail with a `RequestError`, except `BlockedAddressError` |
| `raise_for_status` | `Bool`                                      | `false`    | Raises `HTTPError` for 4xx and 5xx responses |
| `debug`            | `Bool`                                      | `false`    | Writes libcurl's connection, header and data trace to `STDERR` in the style of `curl --verbose` |
| `curl_options`     | `Hash(Opt, Bool \| Int \| String \| ...)`   | none       | Raw libcurl options, set last; see [libcurl easy handles](libcurl.md) |

```crystal
retry = CurlImpersonate::Retry.new(3, delay: 500.milliseconds, jitter: 100.milliseconds, backoff: :exponential)
session = CurlImpersonate::Session.new(impersonate: "chrome", retry: retry, raise_for_status: true)
session.get("https://example.com", proxies: {"https" => "socks5h://127.0.0.1:9050", "all://intranet" => "http://gw:3128"})
```

A retried request with a streamed `IO` body must be rewindable; otherwise it raises `UnrewindableBodyError`.

`follow_redirects` takes a `CurlImpersonate::Follow`:

| `Follow`    | Behavior |
|-------------|----------|
| `All`       | Follows every redirect and keeps a custom method, such as `PUT`, on each hop (same as `true`) |
| `ObeyCode`  | Drops a custom method after a 301, 302 or 303 |
| `FirstOnly` | Uses a custom method on the first request only |
| `Safe`      | Refuses redirects to private or internal IP addresses and raises `ConnectionError`; checked when a redirect opens a new connection |

```crystal
session.get(url, follow_redirects: CurlImpersonate::Follow::Safe)
```

`Session#upkeep` keeps idle connections of a session open, sending an HTTP/2 PING on each connection not kept alive in the last minute; call it periodically when a session waits long between requests.

`accept_encoding` defaults to `gzip, deflate, br, zstd`, except when impersonating a `Fingerprint` whose headers lack `Accept-Encoding`. Bodies in those encodings are decoded transparently.

## Responses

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
response.history        # one Response per redirect, with status, headers and URL
response.encoding       # charset used by #body; assignable
response.elapsed
response.primary_ip     # also primary_port, local_ip, local_port
response.download_size  # also upload_size, header_size, request_size
response.raise_for_status
```

`Response#headers` holds the headers of the final response only; those of the redirects are in `#history`.

## Streaming

The block forms of the request methods yield before the body arrives; read it from `Response#body_io`. The transfer pauses while the reader falls behind, and stops when the block returns.

```crystal
session.get("https://example.com/large.bin") do |response|
  File.open("large.bin", "w") { |file| IO.copy(response.body_io, file) }
end
```

The response is closed when the block returns, so read `body_io` inside it. Streamed responses bypass the cache. An `IO` passed as `body` is uploaded in chunks as it is read.

## Errors

All errors inherit `CurlImpersonate::Error`; `Error#code` is the libcurl result code. Failed transfers raise the `RequestError` subclass that matches the libcurl code, with the message `Failed to perform, curl: (<code>) <detail>. ...`.

```
Error
├── RequestError
│   ├── ConnectionError
│   │   ├── BlockedAddressError   (#address)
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
├── CookieConflict
└── WebSocketError
    ├── WebSocketClosed
    └── WebSocketTimeout
```

`HTTPError` is raised only with `raise_for_status: true` or `Response#raise_for_status`. Using a closed session raises `Error`.
