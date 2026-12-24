# libcurl easy handles

`Crul::Curl` exposes libcurl directly. Every option, info and result code of libcurl-impersonate is available through the `Opt`, `Info` and `Code` enums.

```crystal
curl = Crul::Curl.new
curl.impersonate("chrome")
curl.setopt(Crul::Opt::URL, "https://example.com")
curl.on_header { |line| STDOUT.write(line) }
curl.on_body { |bytes| STDOUT.write(bytes) }
curl.perform
curl.getinfo(Crul::Info::RESPONSE_CODE) # => 200
curl.reset
curl.close
```

`Curl#perform` raises the matching `RequestError` when the transfer fails. `Curl.version` returns the libcurl version string.

Sessions take raw options as well, set after all others:

```crystal
session = Crul::Session.new(curl_options: {Crul::Opt::VERBOSE => true})
```
