module CurlImpersonate::CLI
  # :nodoc:
  # Options shared by the request and `run` commands.
  class Flags
    # How data items become the request body.
    enum BodyMode
      JSON
      Form
      Multipart
    end

    private VERSIONS = {
      "--http1.1"    => {HttpVersion::V1_1, "Use HTTP/1.1"},
      "--http2"      => {HttpVersion::V2, "Use HTTP/2"},
      "--http3"      => {HttpVersion::V3, "Use HTTP/3"},
      "--http3-only" => {HttpVersion::V3ONLY, "Use HTTP/3 only, without fallback"},
    }

    private PRINT_PARTS = "HBhb"

    getter body_mode = BodyMode::JSON
    getter? download = false
    getter output_path : String?
    getter? quiet = false
    getter? help = false
    @print : String?
    @impersonate = "chrome"
    @timeout : Time::Span?
    @verify = true
    @proxy : String?
    @follow = true
    @max_redirects = 30
    @auth : {String, String}?
    @http_version : HttpVersion?

    # Registers the flags on *parser*.
    def define(parser : OptionParser) : Nil
      parser.on("-j", "--json", "Send data items as a JSON object (default)") { @body_mode = BodyMode::JSON }
      parser.on("-f", "--form", "Send data items as form fields") { @body_mode = BodyMode::Form }
      parser.on("--multipart", "Send data items and files as multipart form data") { @body_mode = BodyMode::Multipart }
      parser.on("--headers", "Print the response headers only") { @print = "h" }
      parser.on("--body", "Print the response body only") { @print = "b" }
      parser.on("-v", "--verbose", "Print the request and the response") { @print = "HBhb" }
      parser.on("-q", "--quiet", "Print errors only") do
        @print = ""
        @quiet = true
      end
      parser.on("-p WHAT", "--print WHAT", "Print H request headers, B request body, h response headers, b response body") do |value|
        raise ArgumentError.new("--print takes letters of #{PRINT_PARTS}") unless value.each_char.all?(&.in?(PRINT_PARTS))
        @print = value
      end
      parser.on("-d", "--download", "Save the response body to a file named by the response") { @download = true }
      parser.on("-o FILE", "--output FILE", "Save the response body to FILE") do |value|
        @download = true
        @output_path = value
      end
      parser.on("-a USER:PASSWORD", "--auth USER:PASSWORD", "Basic authentication") do |value|
        user, _, password = value.partition(':')
        @auth = {user, password}
      end
      parser.on("-i TARGET", "--impersonate TARGET", "Target or stored fingerprint to impersonate (default chrome)") { |value| @impersonate = value }
      parser.on("--proxy URL", "Proxy URL") { |value| @proxy = value }
      parser.on("--timeout SECONDS", "Request timeout (default 30)") { |value| @timeout = value.to_f.seconds }
      parser.on("--no-verify", "Skip TLS certificate verification") { @verify = false }
      parser.on("--no-follow", "Do not follow redirects") { @follow = false }
      parser.on("--max-redirects COUNT", "Follow at most COUNT redirects (default 30)") { |value| @max_redirects = value.to_i }
      VERSIONS.each do |flag, (version, description)|
        parser.on(flag, description) { @http_version = version }
      end
      parser.on("-h", "--help", "Show this help") { @help = true }
      parser.invalid_option { |flag| raise OptionParser::InvalidOption.new(flag) }
    end

    # Returns the parts to print: the chosen ones, else the response headers when
    # downloading, else headers and body on a terminal and the body otherwise.
    def print_parts(output : IO) : String
      @print || (download? ? "h" : output.tty? ? "hb" : "b")
    end

    # Opens a session with the flags and yields it.
    def session(&)
      Session.open(impersonate: @impersonate, timeout: @timeout, verify: @verify, proxy: @proxy,
        follow_redirects: @follow, max_redirects: @max_redirects, auth: @auth,
        http_version: @http_version) { |session| yield session }
    end
  end
end
