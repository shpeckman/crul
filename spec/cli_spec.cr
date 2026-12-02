require "./spec_helper"
require "../src/curl_impersonate/cli"

private def run_cli(*arguments : String) : {Int32, String, String}
  output, error = IO::Memory.new, IO::Memory.new
  status = CurlImpersonate::CLI.run(arguments.to_a, output, error)
  {status, output.to_s, error.to_s}
end

private def with_directory(&)
  directory = File.tempname("curl_impersonate-cli")
  Dir.mkdir_p(directory)
  begin
    yield directory
  ensure
    FileUtils.rm_rf(directory)
  end
end

describe "CurlImpersonate::CLI requests" do
  it "expands URLs without a scheme" do
    CurlImpersonate::CLI.expand_url(":8080/x").should eq "http://localhost:8080/x"
    CurlImpersonate::CLI.expand_url("example.com/a").should eq "https://example.com/a"
    CurlImpersonate::CLI.expand_url("example.com:443").should eq "https://example.com:443"
    CurlImpersonate::CLI.expand_url("127.0.0.1:3000/a").should eq "http://127.0.0.1:3000/a"
    CurlImpersonate::CLI.expand_url("http://example.com").should eq "http://example.com"
  end

  it "sends headers, query, cookies and JSON fields" do
    status, output, _ = run_cli("post", TestServer.url("/echo"), "X-Test:yes", "Empty;", "q==1",
      "+sid=abc", "name=bob", "age:=3", "--body")
    status.should eq 0
    echo = JSON.parse(output)
    echo["method"].should eq "POST"
    echo["query"].should eq "q=1"
    echo["headers"]["X-Test"].should eq "yes"
    echo["headers"]["Empty"].should eq ""
    echo["headers"]["Cookie"].as_s.should contain "sid=abc"
    echo["headers"]["Content-Type"].as_s.should contain "application/json"
    JSON.parse(echo["body"].as_s).should eq JSON.parse(%({"name":"bob","age":3}))
  end

  it "sends form fields and multipart files" do
    status, output, _ = run_cli("post", TestServer.url("/echo"), "--form", "a=1", "b=x y", "--body")
    status.should eq 0
    JSON.parse(output)["body"].should eq "a=1&b=x+y"

    with_directory do |directory|
      path = File.join(directory, "note.txt")
      File.write(path, "hello")
      status, output, _ = run_cli("post", TestServer.url("/echo"), "a=1", "upload@#{path}", "--body")
      status.should eq 0
      echo = JSON.parse(output)
      echo["headers"]["Content-Type"].as_s.should start_with "multipart/form-data"
      echo["body"].as_s.should contain %(name="upload"; filename="note.txt")
      echo["body"].as_s.should contain "hello"
    end
  end

  it "prints the status line and headers" do
    status, output, _ = run_cli("get", TestServer.url("/status?code=204"), "--headers")
    status.should eq 0
    output.should start_with "HTTP/1.1 204 No Content\n"
  end

  it "prints the request with --print" do
    _, output, _ = run_cli("post", TestServer.url("/echo"), "X-Test:yes", "a=1", "--print", "HB")
    output.should start_with "POST #{TestServer.url("/echo")}\nX-Test: yes\n\n"
    output.should contain %("a": "1")
  end

  it "exits 1 on error statuses and failed transfers" do
    status, _, _ = run_cli("get", TestServer.url("/status?code=404"), "-q")
    status.should eq 1
    status, _, error = run_cli("get", "http://127.0.0.1:1/", "--timeout", "5")
    status.should eq 1
    error.should start_with "Error: Failed to perform"
  end

  it "downloads the body to a file" do
    with_directory do |directory|
      path = File.join(directory, "big.txt")
      status, _, error = run_cli("get", TestServer.url("/big"), "-o", path, "--print", "")
      status.should eq 0
      error.should eq "Downloaded to #{path}\n"
      File.size(path).should eq 1_000_000
    end
  end

  it "reports usage errors" do
    run_cli("get")[0].should eq 2
    status, _, error = run_cli("get", TestServer.url("/echo"), "bogus")
    status.should eq 2
    error.should start_with "Error: Unknown request item: bogus"
    run_cli("get", TestServer.url("/echo"), "X-Test:")[0].should eq 2
    run_cli("get", TestServer.url("/echo"), "a:={")[0].should eq 2
    status, _, error = run_cli("bogus")
    status.should eq 2
    error.should start_with "Error: Unknown command: bogus"
  end
end

describe "CurlImpersonate::CLI run" do
  it "sends the requests of an .http file in one session" do
    with_directory do |directory|
      File.write(File.join(directory, "body.json"), %({"from":"file"}))
      path = File.join(directory, "requests.http")
      File.write(path, <<-HTTP)
        # Sets a cookie
        GET #{TestServer.url("/set-cookie")}

        ### Sends it back
        POST #{TestServer.url("/echo")} HTTP/1.1
        Content-Type: application/json

        < ./body.json

        > {% client.test("ignored") %}
        HTTP
      status, output, _ = run_cli("run", path, "--body")
      status.should eq 0
      output.should start_with "ok\n\n"
      echo = JSON.parse(output[output.index!('{')..])
      echo["method"].should eq "POST"
      echo["body"].should eq %({"from":"file"})
      echo["headers"]["Cookie"].should eq "sid=abc"
    end
  end

  it "parses request lines without a method" do
    calls = CurlImpersonate::CLI::HttpFile.parse("// comment\n127.0.0.1:3000/a\nX-A: 1\n\nbody\n", ".")
    calls.size.should eq 1
    calls[0].method.should eq "GET"
    calls[0].url.should eq "http://127.0.0.1:3000/a"
    calls[0].headers.should eq({"X-A" => "1"})
    calls[0].body.should eq "body"
  end

  it "exits 1 when any request fails" do
    with_directory do |directory|
      path = File.join(directory, "requests.http")
      File.write(path, "GET #{TestServer.url("/status?code=500")}\n###\nGET #{TestServer.url("/echo")}\n")
      run_cli("run", path, "-q")[0].should eq 1
    end
  end
end

describe "CurlImpersonate::CLI doctor" do
  it "prints versions and paths" do
    status, output, _ = run_cli("doctor")
    status.should eq 0
    output.should contain "curl_impersonate: #{CurlImpersonate::VERSION}"
    output.should contain "fingerprint_path: #{CurlImpersonate::Fingerprint.store_path}"
  end
end
