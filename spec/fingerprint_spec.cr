require "./spec_helper"

describe CurlImpersonate::Fingerprint do
  it "applies a custom fingerprint with its headers" do
    fingerprint = CurlImpersonate::Fingerprint.from_json(%({"tls_version": "1.2", "headers": {"User-Agent": "Custom/1.0"}}))
    CurlImpersonate::Session.open do |session|
      response = session.get(TestServer.url("/echo"), impersonate: fingerprint)
      response.json["headers"]["User-Agent"].should eq "Custom/1.0"
    end
  end

  it "rejects malformed ja3 strings" do
    expect_raises(CurlImpersonate::ImpersonateError) do
      CurlImpersonate.get(TestServer.url("/echo"), ja3: "771,1,2")
    end
  end

  it "accepts ja3, akamai and extra fingerprints" do
    response = CurlImpersonate.get(
      TestServer.url("/echo"),
      ja3: "771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0",
      akamai: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
      extra_fp: CurlImpersonate::ExtraFingerprint.new(tls_grease: true, tls_permute_extensions: true),
    )
    response.status_code.should eq 200
  end
end
