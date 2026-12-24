require "./spec_helper"

describe Crul::Curl do
  it "performs a transfer and reports info" do
    curl = Crul::Curl.new
    body = IO::Memory.new
    curl.setopt(Crul::Opt::URL, TestServer.url("/echo"))
    curl.on_body { |bytes| body.write(bytes) }
    curl.perform
    curl.getinfo(Crul::Info::RESPONSE_CODE).should eq 200
    JSON.parse(body.to_s)["method"].should eq "GET"
  ensure
    curl.try &.close
  end

  it "rejects values of the wrong kind" do
    curl = Crul::Curl.new
    expect_raises(ArgumentError) { curl.setopt(Crul::Opt::URL, 1) }
  ensure
    curl.try &.close
  end

  it "raises the mapped error class" do
    curl = Crul::Curl.new
    curl.setopt(Crul::Opt::URL, "http://nonexistent.invalid/")
    error = expect_raises(Crul::DNSError) { curl.perform }
    error.code.should eq Crul::Code::COULDNT_RESOLVE_HOST
  ensure
    curl.try &.close
  end

  it "resolves impersonation aliases and rejects unknown targets" do
    curl = Crul::Curl.new
    curl.impersonate("chrome")
    expect_raises(Crul::ImpersonateError) { curl.impersonate("netscape4") }
  ensure
    curl.try &.close
  end

  it "returns the libcurl version" do
    Crul::Curl.version.should contain "IMPERSONATE"
  end
end
