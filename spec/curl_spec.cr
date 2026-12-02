require "./spec_helper"

describe CurlImpersonate::Curl do
  it "performs a transfer and reports info" do
    curl = CurlImpersonate::Curl.new
    body = IO::Memory.new
    curl.setopt(CurlImpersonate::Opt::URL, TestServer.url("/echo"))
    curl.on_body { |bytes| body.write(bytes) }
    curl.perform
    curl.getinfo(CurlImpersonate::Info::RESPONSE_CODE).should eq 200
    JSON.parse(body.to_s)["method"].should eq "GET"
  ensure
    curl.try &.close
  end

  it "rejects values of the wrong kind" do
    curl = CurlImpersonate::Curl.new
    expect_raises(ArgumentError) { curl.setopt(CurlImpersonate::Opt::URL, 1) }
  ensure
    curl.try &.close
  end

  it "raises the mapped error class" do
    curl = CurlImpersonate::Curl.new
    curl.setopt(CurlImpersonate::Opt::URL, "http://nonexistent.invalid/")
    error = expect_raises(CurlImpersonate::DNSError) { curl.perform }
    error.code.should eq CurlImpersonate::Code::COULDNT_RESOLVE_HOST
  ensure
    curl.try &.close
  end

  it "resolves impersonation aliases and rejects unknown targets" do
    curl = CurlImpersonate::Curl.new
    curl.impersonate("chrome")
    expect_raises(CurlImpersonate::ImpersonateError) { curl.impersonate("netscape4") }
  ensure
    curl.try &.close
  end

  it "returns the libcurl version" do
    CurlImpersonate::Curl.version.should contain "IMPERSONATE"
  end
end
