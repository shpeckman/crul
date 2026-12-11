require "file_utils"
require "./spec_helper"
require "../src/curl_impersonate/capture"

private def echo(response : CurlImpersonate::Response) : JSON::Any
  response.json
end

describe CurlImpersonate::Session do
  session = CurlImpersonate::Session.new(impersonate: "chrome", base_url: TestServer.address)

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
    form = CurlImpersonate::Multipart.new.add("field", "value").add("file", Bytes[1, 2, 3], filename: "a.bin")
    json = echo(session.post("/echo", multipart: form))
    json["headers"]["Content-Type"].as_s.should start_with "multipart/form-data"
    json["body"].as_s.should contain "value"
  end

  it "merges and removes headers" do
    json = echo(session.get("/echo", headers: {"X-Test" => "1"}))
    json["headers"]["X-Test"].should eq "1"
  end

  it "keeps cookies in the jar" do
    jar_session = CurlImpersonate::Session.new(base_url: TestServer.address)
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
    jar_session = CurlImpersonate::Session.new(base_url: TestServer.address)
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
    echo(session.request("PUT", "/redirect", follow_redirects: CurlImpersonate::Follow::All))["method"].should eq "PUT"
    echo(session.request("PUT", "/redirect", follow_redirects: CurlImpersonate::Follow::ObeyCode))["method"].should eq "GET"
    session.get("/redirect", follow_redirects: false).status_code.should eq 302
    # Safe mode checks new connections only, so it needs a session without one to localhost.
    CurlImpersonate::Session.open(base_url: TestServer.address, follow_redirects: CurlImpersonate::Follow::Safe) do |safe|
      expect_raises(CurlImpersonate::ConnectionError, /internal IP/) { safe.get("/redirect-away") }
    end
    session.get("/redirect-away").status_code.should eq 200
  end

  it "reports debug messages" do
    curl = CurlImpersonate::Curl.new
    types = Set(CurlImpersonate::Curl::DebugType).new
    curl.setopt(CurlImpersonate::Opt::URL, TestServer.url("/echo"))
    curl.on_debug { |type, _| types << type }
    curl.perform
    curl.close
    types.should contain CurlImpersonate::Curl::DebugType::HeaderOut
    types.should contain CurlImpersonate::Curl::DebugType::HeaderIn
  end

  it "trusts the CA bundle named by the environment" do
    dir = Path[Dir.tempdir] / "curl_impersonate-ca-#{Random::Secure.hex(4)}"
    ca, certificate, key = CurlImpersonate::Capture::Certificate.ensure(dir, "127.0.0.1")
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
      CurlImpersonate.get(url).body.should eq "secure"
      expect_raises(CurlImpersonate::CertificateVerifyError) { CurlImpersonate.get(url, trust_env: false) }
      ENV["SSL_CERT_FILE"] = (dir / "missing.pem").to_s
      expect_raises(CurlImpersonate::CertificateVerifyError) { CurlImpersonate.get(url) }
    ensure
      previous ? (ENV["SSL_CERT_FILE"] = previous) : ENV.delete("SSL_CERT_FILE")
      server.close
      FileUtils.rm_rf(dir)
    end
  end

  it "keeps idle connections alive" do
    CurlImpersonate::Session.open(base_url: TestServer.address) do |own|
      own.get("/echo")
      own.upkeep
      own.get("/echo").status_code.should eq 200
    end
  end

  it "raises for error statuses on request" do
    error = expect_raises(CurlImpersonate::HTTPError) { session.get("/status", params: {"code" => "503"}, raise_for_status: true) }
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
    expect_raises(CurlImpersonate::TimeoutError) { session.get("/slow", timeout: 0.2.seconds) }
  end

  it "runs requests concurrently" do
    results = Channel(Int32).new
    5.times { spawn { results.send(session.get("/echo").status_code) } }
    Array.new(5) { results.receive }.should eq [200] * 5
  end

  it "rejects requests after close" do
    closed = CurlImpersonate::Session.new
    closed.close
    expect_raises(CurlImpersonate::Error) { closed.get(TestServer.url("/echo")) }
  end
end

describe CurlImpersonate do
  it "sends one-off requests" do
    CurlImpersonate.get(TestServer.url("/echo")).status_code.should eq 200
  end
end

describe "CurlImpersonate::Session options" do
  session = CurlImpersonate::Session.new(base_url: TestServer.address)
  echo = ->(response : CurlImpersonate::Response) { JSON.parse(response.body) }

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
    proxied = CurlImpersonate::Session.new(proxies: {"http" => TestServer.address})
    JSON.parse(proxied.get("http://example.invalid/echo").body)["method"].should eq "GET"
    response = proxied.get("http://example.invalid/echo", proxies: {"all://example.invalid" => TestServer.address, "http" => "http://127.0.0.1:1"})
    response.status_code.should eq 200
  ensure
    proxied.try &.close
  end

  it "refuses connections its guard rejects, also after redirects" do
    guarded = CurlImpersonate::Session.new(base_url: TestServer.address, guard: ->(address : Socket::IPAddress) { address.loopback? })
    guarded.get("/echo").status_code.should eq 200
    blocking = CurlImpersonate::Session.new(base_url: TestServer.address, guard: ->(address : Socket::IPAddress) { false })
    error = expect_raises(CurlImpersonate::BlockedAddressError, "Refused to connect to 127.0.0.1") { blocking.get("/echo") }
    error.address.try(&.address).should eq "127.0.0.1"
    error.code.should eq CurlImpersonate::Code::COULDNT_CONNECT
    seen = [] of String
    first = CurlImpersonate::Session.new(base_url: TestServer.address, guard: ->(address : Socket::IPAddress) { seen << address.address; seen.size == 1 })
    expect_raises(CurlImpersonate::BlockedAddressError) { first.get("/redirect-away") }
    seen.size.should be > 1
  ensure
    guarded.try &.close
    blocking.try &.close
    first.try &.close
  end

  it "limits the whole request with max_time, also when streaming" do
    expect_raises(CurlImpersonate::TimeoutError) { session.get("/slow", max_time: 0.3.seconds) { } }
    expect_raises(CurlImpersonate::TimeoutError) { session.get("/slow", max_time: 0.3.seconds) }
  end

  it "limits concurrent connections" do
    limited = CurlImpersonate::Session.new(base_url: TestServer.address, max_clients: 1)
    results = Channel(Int32).new
    3.times { spawn { results.send(limited.get("/echo").status_code) } }
    Array.new(3) { results.receive }.should eq [200, 200, 200]
  ensure
    limited.try &.close
  end
end

describe CurlImpersonate::CookieJar do
  it "scopes cookies by domain and path" do
    CurlImpersonate::Session.open(base_url: TestServer.address) do |session|
      session.get("/scoped/set-cookie")
      session.cookies.get("scoped", path: "/scoped").should eq "1"
      session.cookies.get("scoped", path: "/").should be_nil
      JSON.parse(session.get("/echo").body)["headers"]["Cookie"]?.should be_nil
      JSON.parse(session.get("/scoped/echo").body)["headers"]["Cookie"].should eq "scoped=1"
    end
  end

  it "raises on conflicting names and picks by domain" do
    CurlImpersonate::Session.open do |session|
      session.cookies.set("id", "1", domain: "a.example")
      session.cookies.set("id", "2", domain: "b.example")
      expect_raises(CurlImpersonate::CookieConflict) { session.cookies["id"] }
      session.cookies.get("id", domain: "a.example").should eq "1"
      session.cookies.delete("id", domain: "a.example")
      session.cookies["id"].should eq "2"
      session.cookies.clear(domain: "b.example")
      session.cookies["id"]?.should be_nil
    end
  end

  it "updates, discards and expires cookies" do
    CurlImpersonate::Session.open(base_url: TestServer.address) do |session|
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

describe CurlImpersonate::FileCache do
  it "answers repeated requests from the cache until they expire" do
    directory = File.tempname("curl_impersonate_cache")
    cache = CurlImpersonate::FileCache.new(directory, expires: 1.second)
    CurlImpersonate::Session.open(base_url: TestServer.address, cache: cache) do |session|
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
    cache = CurlImpersonate::FileCache.new(File.tempname("curl_impersonate_cache"), ignored_params: ["ts"])
    cache.key("get", "http://a/x?ts=1&b=2").should eq cache.key("GET", "http://a/x?b=2&ts=3#top")
    cache.key("GET", "http://a/x?b=2").should_not eq cache.key("GET", "http://a/x?b=3")
  end
end
