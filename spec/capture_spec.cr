require "./spec_helper"
require "../src/curl_impersonate/cli"

# Points the fingerprint store and capture certificates at a temporary directory.
private def with_config_dir(&)
  directory = File.tempname("curl_impersonate-config")
  previous = ENV["IMPERSONATE_CONFIG_DIR"]?
  ENV["IMPERSONATE_CONFIG_DIR"] = directory
  begin
    yield directory
  ensure
    previous ? (ENV["IMPERSONATE_CONFIG_DIR"] = previous) : ENV.delete("IMPERSONATE_CONFIG_DIR")
    FileUtils.rm_rf(directory)
  end
end

private def trackme : String
  File.read("#{__DIR__}/fixtures/trackme_curl.json")
end

private def cli(*arguments : String) : {Int32, String, String}
  output, error = IO::Memory.new, IO::Memory.new
  status = CurlImpersonate::CLI.run(arguments.to_a, output, error)
  {status, output.to_s, error.to_s}
end

describe CurlImpersonate::Fingerprint do
  it "saves, loads and deletes stored fingerprints" do
    with_config_dir do
      fingerprint = CurlImpersonate::Fingerprint.new
      fingerprint.client = "custom"
      fingerprint.save("mine")

      CurlImpersonate::Fingerprint.stored.keys.should eq ["mine"]
      CurlImpersonate::Fingerprint.load("mine").client.should eq "custom"
      CurlImpersonate::Fingerprint.delete("mine").should be_true
      CurlImpersonate::Fingerprint.load?("mine").should be_nil
      expect_raises(CurlImpersonate::ImpersonateError, "Fingerprint not found: mine") do
        CurlImpersonate::Fingerprint.load("mine")
      end
    end
  end

  it "uses a stored fingerprint as impersonate target" do
    with_config_dir do
      fingerprint = CurlImpersonate::Fingerprint.new
      fingerprint.headers = {"User-Agent" => "Stored/1.0"}
      fingerprint.save("stored")

      response = CurlImpersonate.get(TestServer.url("/echo"), impersonate: "stored")
      response.json["headers"]["User-Agent"].as_s.should eq "Stored/1.0"
    end
  end
end

describe CurlImpersonate::Capture do
  it "captures and verifies libcurl-impersonate's own fingerprint" do
    with_config_dir do
      CurlImpersonate::Capture.open do |capture|
        2.times do
          CurlImpersonate::Session.open(impersonate: "chrome", verify: capture.ca_certificate) do |session|
            session.get(capture.url("chrome")).status_code.should eq 200
          end
        end
        fingerprint = capture.fingerprint("chrome", timeout: 10.seconds)
        fingerprint.client.should eq "chrome"
        fingerprint.tls_permute_extensions.should be_true
        fingerprint.http2_settings.should_not be_empty

        capture.verify(fingerprint, timeout: 10.seconds).should be_empty
      end
    end
  end

  it "captures and verifies HTTP/3 and QUIC fields" do
    unless Process.find_executable("quic-capture")
      pending!("quic-capture is not on PATH")
    end
    with_config_dir do
      CurlImpersonate::Capture.open(http3: true) do |capture|
        capture.http3?.should be_true
        2.times do
          CurlImpersonate::Session.open(impersonate: "chrome", verify: capture.ca_certificate) do |session|
            session.get(capture.url("h3")).status_code.should eq 200
            response = session.get(capture.url("h3"), http_version: CurlImpersonate::HttpVersion::V3ONLY)
            response.http_version.should eq CurlImpersonate::HttpVersion::V3
          end
        end
        fingerprint = capture.fingerprint("h3", http3: true, timeout: 10.seconds)
        fingerprint.http3_settings.should end_with "GREASE"
        fingerprint.http3_pseudo_headers_order.should eq "masp"
        fingerprint.http3_tls_extension_order.should_not be_empty
        fingerprint.quic_transport_parameters.should contain "15:AUTO"

        capture.verify(fingerprint, timeout: 10.seconds).should be_empty
      end
    end
  end

  it "requires http3: true for HTTP/3 capture" do
    with_config_dir do
      CurlImpersonate::Capture.open do |capture|
        capture.http3?.should be_false
        expect_raises(ArgumentError, /HTTP\/3 capture is off/) do
          capture.fingerprint("h3", http3: true, timeout: 200.milliseconds)
        end
      end
    end
  end

  it "times out without connections" do
    with_config_dir do
      CurlImpersonate::Capture.open do |capture|
        expect_raises(CurlImpersonate::TimeoutError, /No capture of idle/) do
          capture.fingerprint("idle", timeout: 200.milliseconds)
        end
      end
    end
  end

  it "imports TrackMe JSON" do
    warnings = [] of String
    fingerprint = CurlImpersonate::Capture.import([trackme], warnings)

    fingerprint.client.should eq "curl"
    fingerprint.headers.should eq({"user-agent" => "curl/8.11.1", "accept" => "*/*"})
    fingerprint.http2_settings.should eq "3:100;4:65536;2:0"
    fingerprint.http2_window_update.should eq 1048510465
    fingerprint.tls_extension_order.split('-').should_not contain "22"
    warnings.should contain "Skipped unsupported extension 22"
  end

  it "rejects documents that are not TrackMe JSON" do
    expect_raises(CurlImpersonate::ImpersonateError, /Not a TrackMe document/) do
      CurlImpersonate::Capture.import(["{}"])
    end
  end
end

describe CurlImpersonate::CLI do
  it "imports, lists, shows, verifies and removes fingerprints" do
    with_config_dir do |directory|
      path = File.join(directory, "trackme.json")
      Dir.mkdir_p(directory)
      File.write(path, trackme)

      status, output, _ = cli("fingerprint", "import", "curl8", path)
      status.should eq 0
      output.should contain "Saved curl8: curl 8.11.1"

      cli("fingerprint", "list")[1].should contain "custom   curl8"
      JSON.parse(cli("fingerprint", "show", "curl8")[1])["client"].should eq "curl"
      cli("fingerprint", "verify", "curl8").should eq({0, "curl8: OK\n", ""})
      cli("fingerprint", "rm", "curl8")[0].should eq 0
      cli("fingerprint", "rm", "curl8").should eq({1, "", "Error: Fingerprint not found: curl8\n"})
    end
  end

  it "reports usage errors" do
    status, _, error = cli("fingerprint", "bogus")
    status.should eq 2
    error.should start_with "Error: Unknown command: bogus\nUsage:"
  end
end
