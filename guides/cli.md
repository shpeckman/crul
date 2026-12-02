# Command line

`shards build` builds `bin/curl_impersonate`:

```
curl_impersonate METHOD URL [ITEM...] [options]  Send a request
curl_impersonate run FILE [options]              Send the requests of an .http file
curl_impersonate fingerprint COMMAND [options]   Capture and manage stored fingerprints
curl_impersonate doctor                          Print versions and paths
```

Every command takes `--help`. Request commands exit with 1 when a request fails or the response is 4xx or 5xx, and with 2 on usage errors; errors are printed as `Error: <message>` on stderr.

## Requests

Requests are written in the style of HTTPie:

```
curl_impersonate get example.com/api q==1 X-Token:abc
curl_impersonate post :8080/users name=bob age:=30 +session=xyz
curl_impersonate post example.com/upload --form title=report file@report.pdf
curl_impersonate get example.com/big.iso -o big.iso
```

| Item          | Meaning |
| ------------- | ------- |
| `Name:Value`  | Header |
| `Name;`       | Header with an empty value |
| `name==value` | Query parameter |
| `name=value`  | Data field: a JSON string, or a form field with `--form` |
| `name:=json`  | Raw JSON field |
| `name@path`   | File upload, sent as multipart; `@path` uses the field name `file` |
| `+name=value` | Cookie |

Methods: `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `trace`, `query`. A URL without a scheme gets `https`, or `http` when it names a port other than 443; `:8080/path` means `http://localhost:8080/path`. Data fields are sent as a JSON object unless `--form` or `--multipart` is given.

| Option | Effect |
| ------ | ------ |
| `-j`, `--json` / `-f`, `--form` / `--multipart` | Body encoding of data fields |
| `--headers`, `--body`, `-v`, `--verbose`, `-q`, `--quiet` | Prints response headers, response body, everything, nothing |
| `-p`, `--print HBhb` | Prints request headers (`H`), request body (`B`), response headers (`h`), response body (`b`); default `hb` on a terminal, else `b` |
| `-d`, `--download` / `-o`, `--output FILE` | Saves the body to the file the response names, or to `FILE` |
| `-a`, `--auth USER:PASSWORD` | Basic authentication |
| `-i`, `--impersonate TARGET` | Target or stored fingerprint (default `chrome`) |
| `--proxy URL`, `--timeout SECONDS`, `--no-verify`, `--no-follow`, `--max-redirects N` | Transport options |
| `--http1.1`, `--http2`, `--http3`, `--http3-only` | HTTP version |

JSON responses are pretty-printed; image bodies are not printed, only their type and size.

## .http files

`curl_impersonate run FILE` sends the requests of an `.http` file, blocks separated by `###`, in one session (`--no-session` for one each), with the same options as requests:

```http
### Log in
POST https://example.com/login
Content-Type: application/json

{"user": "me"}

### Fetch the account; the session keeps the login cookie
GET https://example.com/account
```

- A request line is `[METHOD] URL [HTTP-version]`; without a method it is `GET`.
- Header lines follow the request line, then a blank line and the body.
- Lines starting with `#` or `//` are comments.
- `< path` includes a file, relative to the `.http` file, into the body.
- Response handler lines (`> ...`, `<> ...`) end the body and are ignored.

`run` exits with 1 when any request fails or answers 4xx or 5xx.

## Doctor

`curl_impersonate doctor` prints the Crystal, libcurl and shard versions, the platform and the fingerprint store location and count.

## Fingerprints

```
curl_impersonate fingerprint capture BROWSER [-n NAME] [--headed] [--http3]
curl_impersonate fingerprint serve NAME [-b ADDRESS] [-p PORT] [-H HOST]
curl_impersonate fingerprint import NAME FILE...
curl_impersonate fingerprint tls-client PROFILE...
curl_impersonate fingerprint wreq PLATFORM PROFILE...
curl_impersonate fingerprint list | show NAME | rm NAME... | verify NAME... [--http3]
```

- `capture` runs a local browser headless (or `--headed`) against a [capture](impersonation.md#capturing-fingerprints) and stores its fingerprint.
- `serve` prints a URL for phones and other devices on the LAN and saves the first device that opens it.
- `import` reads TrackMe JSON files, one per connection.
- `tls-client` and `wreq` replay the profiles of [bogdanfinn/tls-client](https://github.com/bogdanfinn/tls-client) and [wreq-util](https://github.com/0x676e67/wreq-util) against a capture; build their helpers from `tools/` (`go build -o tls-client-capture ./tools/tls-client`, `cargo build --release --manifest-path tools/wreq/Cargo.toml`) and put `tls-client-capture` / `wreq-capture` on `PATH`. tls-client profiles carry no HTTP headers, so those fingerprints have none.
- `verify` exits with 1 when a fingerprint is not reproduced.
- `--http3` also captures (`capture`) or checks (`verify`) the HTTP/3 and QUIC fields; it needs `quic-capture` on `PATH` (`go build -o quic-capture ./tools/quic-capture`).

`-t SECONDS` sets the capture timeout (default 60). The `fingerprint` prefix may be left out.
