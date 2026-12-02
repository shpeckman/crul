# libcurl easy handles

`CurlImpersonate::Curl` exposes libcurl directly. Every option, info and result code of libcurl-impersonate is available through the `Opt`, `Info` and `Code` enums.

```crystal
curl = CurlImpersonate::Curl.new
curl.impersonate("chrome")
curl.setopt(CurlImpersonate::Opt::URL, "https://example.com")
curl.on_header { |line| STDOUT.write(line) }
curl.on_body { |bytes| STDOUT.write(bytes) }
curl.perform
curl.getinfo(CurlImpersonate::Info::RESPONSE_CODE) # => 200
curl.reset
curl.close
```

`Curl#perform` raises the matching `RequestError` when the transfer fails. `Curl.version` returns the libcurl version string.

Sessions take raw options as well, set after all others:

```crystal
session = CurlImpersonate::Session.new(curl_options: {CurlImpersonate::Opt::VERBOSE => true})
```
