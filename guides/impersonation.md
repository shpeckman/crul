# Impersonation

## Targets

`impersonate` takes a versioned target such as `"chrome136"`, `"safari184_ios"` or `"firefox144"`, or an alias that follows the newest version: `chrome`, `chrome_android`, `edge`, `safari`, `safari_ios`, `safari_beta`, `safari_ios_beta`, `firefox`, `tor`. `CurlImpersonate::TARGETS` lists the versioned targets and `TARGET_ALIASES` the aliases. An unknown target raises `ImpersonateError`.

```crystal
CurlImpersonate.get("https://tls.browserleaks.com/json", impersonate: "safari_ios")
```

With `default_headers: false`, the target sets the TLS and HTTP/2 fingerprint but not the browser's headers.

## Custom fingerprints

```crystal
CurlImpersonate.get(
  "https://tls.browserleaks.com/json",
  ja3: "771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0",
  akamai: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
  extra_fp: CurlImpersonate::ExtraFingerprint.new(tls_grease: true, tls_permute_extensions: true),
)
```

`ja3`, `akamai`, `perk` and `extra_fp` apply after `impersonate`, and `http_version` applies last. Malformed strings raise `ImpersonateError`.

JA3: `TLSVersion,Ciphers,Extensions,Curves,PointFormats` with decimal IDs joined by `-`. The TLS version is one of `769`–`772` (TLS 1.0–1.3) and the only accepted point format is `0`. A trailing padding extension (`21`) is dropped. With `tls_permute_extensions`, the extension order is left to the TLS library.

Akamai: `settings|window_update|streams|pseudo_header_order`, where settings are `id:value` pairs joined by `;` or `,`, `streams` is `0` for none, and the pseudo-header order uses `m`, `a`, `s`, `p`.

Perk (HTTP/3): `settings|pseudo_header_order|quic_transport_parameters`.

## Fingerprint files

A `Fingerprint` describes a complete client, as JSON with the field names of curl_cffi's fingerprint files:

```crystal
fingerprint = CurlImpersonate::Fingerprint.from_json(File.read("chrome.json"))
session = CurlImpersonate::Session.new(impersonate: fingerprint)
fingerprint.differences(other) # => names of the fields that differ
```

## Stored fingerprints

Fingerprints saved with `Fingerprint#save(name)` live in `fingerprints.json` in the config directory: `$IMPERSONATE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/impersonate`, else `~/.config/impersonate`. The file uses curl_cffi's format, so files from curl_cffi work too. A stored name works as `impersonate` target; built-in targets take precedence.

```crystal
fingerprint.save("my-chrome")
CurlImpersonate.get(url, impersonate: "my-chrome")
CurlImpersonate::Fingerprint.stored    # => {"my-chrome" => #<CurlImpersonate::Fingerprint ...>}
CurlImpersonate::Fingerprint.load("my-chrome")
CurlImpersonate::Fingerprint.load?("missing") # => nil
CurlImpersonate::Fingerprint.delete("my-chrome")
```

`Fingerprint.load` raises `ImpersonateError` (`Fingerprint not found: <name>`) for an unknown name.

## Capturing fingerprints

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

- `#browser` runs `chrome`, `chromium`, `firefox`, `edge`, `brave`, `opera` or an executable path headless with a temporary profile. Firefox needs `certutil` (NSS tools). An unknown browser raises `ArgumentError`.
- `#fingerprint(name, connections: 2)` waits for two connections to `#url(name)` so it can tell whether the client permutes its TLS extensions. Pages that load first time request themselves again. It raises `TimeoutError` when the client does not connect in time.
- Other devices must trust `#ca_certificate` or accept the certificate warning; pass `bind: "0.0.0.0", hostname: "<lan-ip>"` to `.new`.
- `#verify` impersonates a fingerprint against the capture and returns the fields libcurl-impersonate did not reproduce.
- Values libcurl-impersonate cannot send (some ciphers, groups, signature algorithms, extensions) are skipped and listed in `#warnings`.
- `Capture.import(documents)` reads TrackMe JSON, as returned by `https://tls.peet.ws/api/all`, one document per connection.
- With `.new(http3: true)` the capture also serves HTTP/3 over UDP on the same port number. `#browser(name, http3: true)` starts the browser a second time with HTTP/3 forced and fills the `http3_*` and `quic_*` fields; `#fingerprint(name, http3: true)` waits for HTTP/3 connections too; `#verify` checks those fields when the fingerprint has QUIC transport parameters. It needs the `quic-capture` helper on `PATH`: `go build -o quic-capture ./tools/quic-capture` (Go 1.26 or later). Other devices only switch to HTTP/3 through `Alt-Svc`, which browsers such as Chromium ignore for certificates from a locally installed CA.

The [command line](cli.md#fingerprints) wraps capture, import and the store.
