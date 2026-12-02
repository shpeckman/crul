require "./spec_helper"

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
