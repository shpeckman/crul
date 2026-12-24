require "file_utils"
require "./spec_helper"
require "../src/crul/capture"

private def echo(response : Crul::Response) : JSON::Any
  response.json
end

private def failure(&) : Exception?
  yield
  nil
rescue ex
  ex
end

describe Crul::Session do
  session = Crul::Session.new(impersonate: "chrome", base_url: TestServer.address)

  it "sends impersonated requests with params" do
    response = session.get("/echo", params: {"q" => "1"})
    response.status_code.should eq 200
    response.success?.should be_true
    json = echo(response)
    json["query"].should eq "q=1"
    json["headers"]["User-Agent"].as_s.should contain "Chrome"
  end

  it "encodes json, form and raw bodies" do
    json = echo(session.post("/echo", json: {a: 1}))
    json["body"].should eq %({"a":1})
    json["headers"]["Content-Type"].should eq "application/json"

    form = echo(session.post("/echo", form: {"a" => "1 2"}))
    form["body"].should eq "a=1+2"
    form["headers"]["Content-Type"].should eq "application/x-www-form-urlencoded"

    raw = echo(session.put("/echo", body: "raw"))
    raw["method"].should eq "PUT"
    raw["body"].should eq "raw"
  end

  it "streams IO uploads" do
    payload = "y" * 200_000
    json = echo(session.post("/echo", body: IO::Memory.new(payload)))
    json["body"].as_s.size.should eq payload.size
  end

  it "sends multipart forms" do
    form = Crul::Multipart.new.add("field", "value").add("file", Bytes[1, 2, 3], filename: "a.bin")
    json = echo(session.post("/echo", multipart: form))
    json["headers"]["Content-Type"].as_s.should start_with "multipart/form-data"
    json["body"].as_s.should contain "value"
  end

  it "merges and removes headers" do
    json = echo(session.get("/echo", headers: {"X-Test" => "1"}))
    json["headers"]["X-Test"].should eq "1"
  end

  it "keeps cookies in the jar" do
    jar_session = Crul::Session.new(base_url: TestServer.address)
    jar_session.get("/set-cookie")
    jar_session.cookies["sid"].should eq "abc"
    jar_session.cookies["extra"] = "1"
    echo(jar_session.get("/echo"))["headers"]["Cookie"].as_s.should contain "sid=abc"
    jar_session.cookies.clear
    echo(jar_session.get("/echo"))["headers"]["Cookie"]?.should be_nil
  ensure
    jar_session.try &.close
  end

  it "deletes cookies by name" do
    jar_session = Crul::Session.new(base_url: TestServer.address)
    jar_session.get("/set-cookie")
    jar_session.cookies << HTTP::Cookie.new("sid", "other", path: "/", domain: ".example.com")
    jar_session.cookies << HTTP::Cookie.new("keep", "1", path: "/", domain: ".example.com")
    jar_session.cookies["sid"] = "manual"
    jar_session.cookies.count(&.name.==("sid")).should eq 3
    jar_session.cookies.delete("sid")
    jar_session.cookies["sid"]?.should be_nil
    jar_session.cookies.to_h.should eq({"keep" => "1"})
    echo(jar_session.get("/echo"))["headers"]["Cookie"]?.should be_nil
    jar_session.get("/set-cookie")
    jar_session.cookies["sid"].should eq "abc"
  ensure
    jar_session.try &.close
  end

  it "follows redirects" do
    response = session.get("/redirect")
    response.url.should end_with "/echo"
    response.redirect_count.should eq 1
  end

  it "follows redirects in the requested mode" do
    echo(session.request("PUT", "/redirect", follow_redirects: Crul::Follow::All))["method"].should eq "PUT"
    echo(session.request("PUT", "/redirect", follow_redirects: Crul::Follow::ObeyCode))["method"].should eq "GET"
    session.get("/redirect", follow_redirects: false).status_code.should eq 302
    # Safe mode checks new connections only, so it needs a session without one to localhost.
    Crul::Session.open(base_url: TestServer.address, follow_redirects: Crul::Follow::Safe) do |safe|
      expect_raises(Crul::ConnectionError, /internal IP/) { safe.get("/redirect-away") }
    end
    session.get("/redirect-away").status_code.should eq 200
  end

  it "reports debug messages" do
    curl = Crul::Curl.new
    types = Set(Crul::Curl::DebugType).new
    curl.setopt(Crul::Opt::URL, TestServer.url("/echo"))
    curl.on_debug { |type, _| types << type }
    curl.perform
    curl.close
    types.should contain Crul::Curl::DebugType::HeaderOut
    types.should contain Crul::Curl::DebugType::HeaderIn
  end

  it "trusts the CA bundle named by the environment" do
    dir = Path[Dir.tempdir] / "crul-ca-#{Random::Secure.hex(4)}"
    ca, certificate, key = Crul::Capture::Certificate.ensure(dir, "127.0.0.1")
    context = OpenSSL::SSL::Context::Server.new
    context.certificate_chain = certificate
    context.private_key = key
    server = HTTP::Server.new { |ctx| ctx.response.print "secure" }
    address = server.bind_tls("127.0.0.1", 0, context)
    spawn server.listen
    url = "https://127.0.0.1:#{address.port}/"
    previous = ENV["SSL_CERT_FILE"]?
    begin
      ENV["SSL_CERT_FILE"] = ca
      Crul.get(url).body.should eq "secure"
      expect_raises(Crul::CertificateVerifyError) { Crul.get(url, trust_env: false) }
      ENV["SSL_CERT_FILE"] = (dir / "missing.pem").to_s
      expect_raises(Crul::CertificateVerifyError) { Crul.get(url) }
    ensure
      previous ? (ENV["SSL_CERT_FILE"] = previous) : ENV.delete("SSL_CERT_FILE")
      server.close
      FileUtils.rm_rf(dir)
    end
  end

  it "looks for the CA bundle of the system when the default is missing" do
    bundle = File.tempname("crul-ca", ".pem")
    missing = "#{bundle}.missing"
    File.write(bundle, "")
    begin
      Crul::Session.system_ca_bundle(missing, [missing, bundle]).should eq bundle
      Crul::Session.system_ca_bundle(nil, [bundle]).should eq bundle
      Crul::Session.system_ca_bundle(bundle, [__FILE__]).should be_nil
      Crul::Session.system_ca_bundle(missing, [missing]).should be_nil
      Crul::Session.packaged_ca_bundle = bundle
      Crul::Session.system_ca_bundle(missing, [missing]).should eq bundle
      Crul::Session.system_ca_bundle(missing, [__FILE__]).should eq __FILE__
      Crul::Session.system_ca_bundle(bundle, [missing]).should be_nil
      Crul::Session.packaged_ca_bundle = missing
      Crul::Session.system_ca_bundle(missing, [missing]).should be_nil
    ensure
      Crul::Session.packaged_ca_bundle = nil
      File.delete(bundle)
    end
  end

  it "keeps idle connections alive" do
    Crul::Session.open(base_url: TestServer.address) do |own|
      own.get("/echo")
      own.upkeep
      own.get("/echo").status_code.should eq 200
    end
  end

  it "raises for error statuses on request" do
    error = expect_raises(Crul::HTTPError) { session.get("/status", params: {"code" => "503"}, raise_for_status: true) }
    error.response.try(&.status_code).should eq 503
  end

  it "decodes the body using the declared charset" do
    session.get("/latin1").body.should eq "café"
  end

  it "streams response bodies" do
    size = 0
    session.get("/big") do |response|
      buffer = Bytes.new(4096)
      while (read = response.body_io.read(buffer)) > 0
        size += read
      end
    end
    size.should eq 1_000_000
  end

  it "stops a stream closed early" do
    session.get("/big") { |response| response.body_io.read(Bytes.new(16)) }
    session.get("/echo").status_code.should eq 200
  end

  it "times out" do
    expect_raises(Crul::TimeoutError) { session.get("/slow", timeout: 0.2.seconds) }
  end

  it "runs requests concurrently" do
    results = Channel(Int32).new
    5.times { spawn { results.send(session.get("/echo").status_code) } }
    Array.new(5) { results.receive }.should eq [200] * 5
  end

  it "rejects requests after close" do
    closed = Crul::Session.new
    closed.close
    expect_raises(Crul::Error) { closed.get(TestServer.url("/echo")) }
  end
end

describe Crul do
  it "sends one-off requests" do
    Crul.get(TestServer.url("/echo")).status_code.should eq 200
  end
end

describe "Crul::Session options" do
  session = Crul::Session.new(base_url: TestServer.address)
  echo = ->(response : Crul::Response) { JSON.parse(response.body) }

  it "reports transfer details and redirect history" do
    response = session.get("/chain")
    response.url.should end_with "/echo"
    response.history.map(&.status_code).should eq [302, 302]
    response.history.first.url.should end_with "/chain"
    response.history.first.headers["Location"].should eq "/redirect"
    response.primary_port.should be > 0
    response.local_port.should be > 0
    response.header_size.should be > 0
    response.download_size.should eq response.body_bytes.size
    session.cookies["hop"].should eq "1"
  end

  it "sends trace and query requests" do
    echo.call(session.trace("/echo"))["method"].should eq "TRACE"
    json = echo.call(session.query("/echo", body: "q=1"))
    json["method"].should eq "QUERY"
    json["body"].should eq "q=1"
  end

  it "applies referer, accept_encoding and default_encoding" do
    response = session.get("/echo", referer: "https://example.com/", accept_encoding: "gzip", default_encoding: "iso-8859-1")
    headers = echo.call(response)["headers"]
    headers["Referer"].should eq "https://example.com/"
    headers["Accept-Encoding"].should eq "gzip"
    response.encoding.should eq "iso-8859-1"
  end

  it "quotes request URLs" do
    echo.call(session.get("/echo?q=a b"))["query"].should eq "q=a%20b"
    echo.call(session.get("/echo?q=a,b", quote: ","))["query"].should eq "q=a%2Cb"
  end

  it "selects proxies by scheme and host" do
    proxied = Crul::Session.new(proxies: {"http" => TestServer.address})
    JSON.parse(proxied.get("http://example.invalid/echo").body)["method"].should eq "GET"
    response = proxied.get("http://example.invalid/echo", proxies: {"all://example.invalid" => TestServer.address, "http" => "http://127.0.0.1:1"})
    response.status_code.should eq 200
  ensure
    proxied.try &.close
  end

  it "refuses connections its guard rejects, also after redirects" do
    guarded = Crul::Session.new(base_url: TestServer.address, guard: ->(address : Socket::IPAddress) { address.loopback? })
    guarded.get("/echo").status_code.should eq 200
    blocking = Crul::Session.new(base_url: TestServer.address, guard: ->(address : Socket::IPAddress) { false })
    error = expect_raises(Crul::BlockedAddressError, "Refused to connect to 127.0.0.1") { blocking.get("/echo") }
    error.address.try(&.address).should eq "127.0.0.1"
    error.code.should eq Crul::Code::COULDNT_CONNECT
    seen = [] of String
    first = Crul::Session.new(base_url: TestServer.address, guard: ->(address : Socket::IPAddress) { seen << address.address; seen.size == 1 })
    expect_raises(Crul::BlockedAddressError) { first.get("/redirect-away") }
    seen.size.should be > 1
  ensure
    guarded.try &.close
    blocking.try &.close
    first.try &.close
  end

  it "limits the whole request with max_time, also when streaming" do
    expect_raises(Crul::TimeoutError) { session.get("/slow", max_time: 0.3.seconds) { } }
    expect_raises(Crul::TimeoutError) { session.get("/slow", max_time: 0.3.seconds) }
  end

  it "sends nothing when max_time is negative" do
    hits = session.get("/count").body.to_i
    expect_raises(Crul::TimeoutError) { session.get("/count", max_time: -1.second) }
    expect_raises(Crul::TimeoutError) { session.get("/count", max_time: -1.second) { } }
    session.get("/count", max_time: 0.seconds).body.to_i.should eq(hits + 1)
  end

  it "applies the shorter of timeout and max_time" do
    elapsed = Time.measure do
      expect_raises(Crul::TimeoutError) { session.get("/slow", timeout: 0.3.seconds, max_time: 10.seconds) }
    end
    elapsed.should be < 1.5.seconds
  end

  it "limits all attempts together with max_time" do
    retry = Crul::Retry.new(5, delay: 0.1.seconds)
    elapsed = Time.measure do
      expect_raises(Crul::TimeoutError) { session.get("/slow", max_time: 0.5.seconds, retry: retry) }
    end
    elapsed.should be < 1.5.seconds
  end

  it "reports a failed connection to an allowed address as such" do
    port = closed_port
    guard = ->(address : Socket::IPAddress) { address.address != "127.0.0.2" }
    Crul::Session.open(guard: guard) do |guarded|
      {"127.0.0.2,127.0.0.1", "127.0.0.1,127.0.0.2"}.each_with_index do |addresses, index|
        host = "mixed#{index}.test"
        error = expect_raises(Crul::ConnectionError) do
          guarded.get("http://#{host}:#{port}/", curl_options: resolve(host, port, addresses))
        end
        error.should_not be_a(Crul::BlockedAddressError)
      end
    end
  end

  it "sends nothing once its guard raised" do
    port = URI.parse(TestServer.address).port.not_nil!
    guard = ->(address : Socket::IPAddress) { address.address == "127.0.0.2" ? raise("guard failed") : true }
    hits = session.get("/count").body.to_i
    Crul::Session.open(guard: guard) do |guarded|
      expect_raises(Exception, "guard failed") do
        guarded.post("http://raising.test:#{port}/count", body: "x", curl_options: resolve("raising.test", port, "127.0.0.2,127.0.0.1"))
      end
    end
    session.get("/count").body.to_i.should eq(hits + 1)
  end

  it "does not retry a connection its guard refused" do
    calls = Atomic(Int32).new(0)
    guard = ->(_address : Socket::IPAddress) { calls.add(1); false }
    Crul::Session.open(guard: guard, retry: Crul::Retry.new(3, delay: 1.second)) do |guarded|
      elapsed = Time.measure do
        expect_raises(Crul::BlockedAddressError) { guarded.get(TestServer.url("/echo")) }
      end
      elapsed.should be < 0.9.seconds
    end
    calls.get.should eq(1)
  end

  it "refuses URLs without a network connection when guarded" do
    Crul::Session.open(guard: ->(_address : Socket::IPAddress) { true }) do |guarded|
      expect_raises(Crul::InvalidURL) { guarded.get("file:///etc/hostname") }
    end
  end

  it "bypasses the cache when guarded" do
    path = File.tempname("crul_guard")
    cache = Crul::FileCache.new(path, expires: 1.hour)
    url = TestServer.url("/echo")
    Crul::Session.open(cache: cache, &.get(url))
    Crul::Session.open(cache: cache, guard: ->(_address : Socket::IPAddress) { false }) do |guarded|
      expect_raises(Crul::BlockedAddressError) { guarded.get(url) }
    end
  ensure
    FileUtils.rm_rf(path) if path
  end

  it "checks reused connections" do
    allow = Atomic(Int32).new(1)
    guard = ->(_address : Socket::IPAddress) { allow.get == 1 }
    url = TestServer.url("/echo")
    Crul::Session.open(guard: guard) do |guarded|
      guarded.get(url)
      allow.set(0)
      expect_raises(Crul::BlockedAddressError, "Refused to connect to 127.0.0.1") { guarded.get(url) }
    end
  end

  it "raises what its guard raises for a reused connection and stays usable" do
    fail = Atomic(Int32).new(0)
    guard = ->(_address : Socket::IPAddress) { fail.get == 0 || raise IndexError.new("guard failed") }
    url = TestServer.url("/count")
    Crul::Session.open(guard: guard) do |guarded|
      hits = guarded.get(url).body.to_i
      fail.set(1)
      expect_raises(IndexError, "guard failed") { guarded.get(url) }
      fail.set(0)
      guarded.get(url).body.to_i.should eq(hits + 1)
    end
  end

  it "calls its guard from one thread at a time" do
    active = Atomic(Int32).new(0)
    calls = Atomic(Int32).new(0)
    overlaps = Atomic(Int32).new(0)
    guard = ->(_address : Socket::IPAddress) do
      calls.add(1)
      overlaps.add(1) if active.add(1) > 0
      sleep 100.milliseconds
      active.sub(1)
      true
    end
    Crul::Session.open(guard: guard) do |guarded|
      done = Channel(Exception?).new(2)
      # Each handshake runs on its WebSocket's own thread.
      2.times { spawn { done.send(failure { guarded.websocket(TestServer.ws_url).close }) } }
      2.times { done.receive.should be_nil }
    end
    calls.get.should eq(2)
    overlaps.get.should eq(0)
  end

  it "keeps the guide's internet guard to public addresses" do
    # Same proc as in guides/requests.md.
    internet = ->(address : Socket::IPAddress) do
      if v6 = Socket::IPAddress.parse_v6_fields?(address.address)
        case {v6[0], v6[1]}
        when {0x2001, 0...0x200}, {0x2001, 0xdb8}, {0x2002, _}, {0x3fff, 0...0x1000} then false
        else                                                                              v6[0] & 0xe000 == 0x2000
        end
      elsif v4 = Socket::IPAddress.parse_v4_fields?(address.address)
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
    %w[0.0.0.0 0.1.2.3 127.0.0.1 10.0.0.1 172.16.0.1 192.168.0.1 169.254.169.254 100.64.0.1 100.127.255.255
      224.0.0.1 255.255.255.255 :: ::1 ::127.0.0.1 ::ffff:127.0.0.1 ::ffff:10.0.0.1 ::ffff:169.254.169.254
      64:ff9b::a00:1 fc00::1 fd00::1 fe80::1 fec0::1 ff02::1
      192.0.0.192 192.0.2.1 192.88.99.1 198.18.0.1 198.19.255.1 198.51.100.1 203.0.113.1
      2001::1 2001:1ff::1 2001:db8::1 2002:7f00:1:: 2002:a9fe:a9fe:: 3fff::1].each do |text|
      {text, internet.call(Socket::IPAddress.new(text, 80))}.should eq({text, false})
    end
    %w[93.184.216.34 100.63.0.1 100.128.0.1 192.0.1.1 198.17.0.1 198.20.0.1 2001:200::1 2001:4860:4860::8888 2606:4700::1111].each do |text|
      {text, internet.call(Socket::IPAddress.new(text, 80))}.should eq({text, true})
    end
  end

  it "limits concurrent connections" do
    limited = Crul::Session.new(base_url: TestServer.address, max_clients: 1)
    results = Channel(Int32).new
    3.times { spawn { results.send(limited.get("/echo").status_code) } }
    Array.new(3) { results.receive }.should eq [200, 200, 200]
  ensure
    limited.try &.close
  end
end

describe Crul::CookieJar do
  it "scopes cookies by domain and path" do
    Crul::Session.open(base_url: TestServer.address) do |session|
      session.get("/scoped/set-cookie")
      session.cookies.get("scoped", path: "/scoped").should eq "1"
      session.cookies.get("scoped", path: "/").should be_nil
      JSON.parse(session.get("/echo").body)["headers"]["Cookie"]?.should be_nil
      JSON.parse(session.get("/scoped/echo").body)["headers"]["Cookie"].should eq "scoped=1"
    end
  end

  it "raises on conflicting names and picks by domain" do
    Crul::Session.open do |session|
      session.cookies.set("id", "1", domain: "a.example")
      session.cookies.set("id", "2", domain: "b.example")
      expect_raises(Crul::CookieConflict) { session.cookies["id"] }
      session.cookies.get("id", domain: "a.example").should eq "1"
      session.cookies.delete("id", domain: "a.example")
      session.cookies["id"].should eq "2"
      session.cookies.clear(domain: "b.example")
      session.cookies["id"]?.should be_nil
    end
  end

  it "updates, discards and expires cookies" do
    Crul::Session.open(base_url: TestServer.address) do |session|
      session.cookies.update({"a" => "1"})
      session.cookies.update([HTTP::Cookie.new("b", "2", domain: "127.0.0.1")])
      session.cookies.to_h.should eq({"b" => "2", "a" => "1"})
      session.get("/set-cookie", discard_cookies: true)
      session.cookies["sid"]?.should be_nil
      session.get("/set-cookie")
      session.cookies["sid"].should eq "abc"
      session.get("/expire-cookie")
      session.cookies["sid"]?.should be_nil
    end
  end
end

describe Crul::FileCache do
  it "answers repeated requests from the cache until they expire" do
    directory = File.tempname("crul_cache")
    cache = Crul::FileCache.new(directory, expires: 1.second)
    Crul::Session.open(base_url: TestServer.address, cache: cache) do |session|
      first = session.get("/count").body
      session.cookies.clear
      session.get("/count").body.should eq first
      session.cookies["counted"].should eq "1"
      session.get("/count", params: {"x" => "1"}).body.should_not eq first
      session.post("/count").body.should_not eq first
      Dir.children(directory).size.should eq 2
      sleep 1.1.seconds
      session.get("/count").body.should_not eq first
      cache.clear
      Dir.children(directory).should be_empty
    end
  ensure
    FileUtils.rm_rf(directory) if directory
  end

  it "ignores the named query parameters" do
    cache = Crul::FileCache.new(File.tempname("crul_cache"), ignored_params: ["ts"])
    cache.key("get", "http://a/x?ts=1&b=2").should eq cache.key("GET", "http://a/x?b=2&ts=3#top")
    cache.key("GET", "http://a/x?b=2").should_not eq cache.key("GET", "http://a/x?b=3")
  end
end
