# crul

HTTP client for Crystal that impersonates the TLS, HTTP/2 and HTTP/3 fingerprints of real browsers. It is a port of the Python library [curl_cffi](https://github.com/lexiforest/curl_cffi) and is built on [libcurl-impersonate](https://github.com/lexiforest/curl-impersonate).

- Browser impersonation: Chrome, Edge, Safari, Firefox and Tor targets, or a custom fingerprint (JA3, Akamai, full `Fingerprint`)
- Fingerprint capture from local browsers and other devices
- Sessions with scoped cookies, connection reuse, retries, proxies and a base URL
- Concurrent requests from many fibers
- Streaming downloads and uploads, multipart forms
- Response cache
- WebSockets with the session's fingerprint
- HTTPie-style command line with `.http` file support
- Raw access to libcurl easy handles

Linux only (x86_64, i386, aarch64, arm, riscv64, loongarch64; glibc or musl).

## Installation

Add the dependency to `shard.yml`:

```yaml
dependencies:
  crul:
    github: shpeckman/crul
```

Run `shards install`. The postinstall script downloads the libcurl-impersonate release that matches the shard into `ext/`; `curl` or `wget` and `tar` must be available. Binaries link against that library through an rpath, so keep the `lib/crul/ext` directory next to the project or install the library on the system path.

### Command line only

On x86_64 Linux with glibc 2.34 or newer (Debian 12, Ubuntu 22.04, RHEL 9), this installs the latest release of the `crul` program and the library it needs to `~/.local`:

```sh
curl -fsSL https://github.com/shpeckman/crul/releases/latest/download/install.sh | sh
```

End the command with `| sh -s -- --force` to upgrade, or `| sh -s -- --prefix DIRECTORY` to install elsewhere.

HTTPS requests need the CA certificates of the system, usually the `ca-certificates` package. On RHEL and its relatives, name their location if requests fail with `error adding trust anchors`:

```sh
export SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt
```

`packager build . --output dist` builds archives and a `.run` installer of the `crul` program with [Packager](https://github.com/shpeckman/Packager). They contain the library, so the installed program does not need the shard:

```sh
sh dist/crul-*.run --prefix ~/.local
```

## Usage

```crystal
require "crul"

response = Crul.get("https://tls.browserleaks.com/json", impersonate: "chrome")
response.status_code       # => 200
response.json["ja3n_hash"] # => "..."

Crul::Session.open(impersonate: "safari", base_url: "https://example.com") do |session|
  session.post("/login", json: {user: "me", password: "secret"})
  puts session.get("/account", params: {"tab" => "orders"}).body
end
```

```
$ crul get example.com/api q==1 X-Token:abc
```

## Guides

- [Requests](guides/requests.md): sessions, bodies, options, responses, streaming, errors
- [Impersonation](guides/impersonation.md): targets, JA3/Akamai strings, fingerprint files, the store, capture
- [Cookies](guides/cookies.md): the scoped cookie jar
- [Caching](guides/caching.md): `FileCache` and custom stores
- [WebSockets](guides/websockets.md): handlers, `receive`, limits, closing
- [Command line](guides/cli.md): requests, `.http` files, `doctor`, fingerprint commands
- [libcurl easy handles](guides/libcurl.md): raw `Curl` access

The API reference is generated with `crystal docs`.

## License

MIT. libcurl-impersonate and its bundled libraries carry their own licenses; see `ext/LICENSE*` after installation.
