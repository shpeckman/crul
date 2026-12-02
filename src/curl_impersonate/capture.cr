require "socket"
require "uri"
require "html"
require "./capture/connection"
require "./capture/builder"
require "./capture/peet"

module CurlImpersonate
  # Records the fingerprints of clients that connect to a local HTTPS server.
  #
  # Every client that opens `#url` for a name contributes TLS and HTTP data under that name;
  # `#fingerprint` waits until a name has been visited on enough connections and returns its
  # `Fingerprint`. Browsers are redirected until they have opened enough connections.
  #
  # ```
  # CurlImpersonate::Capture.open do |capture|
  #   fingerprint = capture.browser("firefox")
  #   fingerprint.save("my_firefox")
  # end
  # ```
  #
  # The server uses a certificate signed by a local CA in `Fingerprint.config_dir`; clients
  # must skip verification or trust `#ca_certificate`. Creating the certificates requires the
  # `openssl` command.
  class Capture
    # Fields a capture observes; `Fingerprint#differences` outside these is expected.
    # :nodoc:
    OBSERVED = %w(tls_version tls_ciphers tls_alpn tls_alps tls_cert_compression tls_signature_hashes
      tls_key_shares_limit tls_supported_groups tls_session_ticket tls_extension_order
      tls_delegated_credentials tls_record_size_limit tls_grease tls_use_new_alps_codepoint
      tls_signed_cert_timestamps tls_ech tls_permute_extensions headers header_order http_version
      http2_settings http2_window_update http2_pseudo_headers_order http2_stream_weight
      http2_stream_exclusive http2_no_priority)

    POLL_INTERVAL = 50.milliseconds

    # Browser executables tried, in order, for each browser family.
    private BROWSERS = {
      "chrome"   => %w(google-chrome google-chrome-stable chrome chromium chromium-browser),
      "chromium" => %w(chromium chromium-browser google-chrome google-chrome-stable chrome),
      "firefox"  => %w(firefox firefox-esr),
      "edge"     => %w(microsoft-edge microsoft-edge-stable msedge),
      "brave"    => %w(brave-browser brave),
      "opera"    => %w(opera),
    }

    # Returns the host name in `#url`.
    getter hostname : String

    # Returns the TCP port the server listens on.
    getter port : Int32

    # Returns the path of the CA certificate that signs the server certificate.
    getter ca_certificate : String

    # Returns the warnings of the last `#fingerprint` call: values the fingerprint cannot express.
    getter warnings = [] of String

    @connections = Hash(String, Array(Connection)).new { |hash, key| hash[key] = [] of Connection }
    @needed = Hash(String, Int32).new(2)
    @lock = Mutex.new
    @closed = false

    # Starts a capture server listening on *bind*:*port* (`0` picks a free port).
    #
    # *hostname* is the name clients connect to; use a host name rather than an IP address,
    # because clients send no server name to IP addresses and the fingerprint would lack it.
    # *certificate* and *private_key* replace the generated certificate.
    def initialize(*, bind : String = "127.0.0.1", port : Int32 = 0, @hostname : String = "localhost",
                   certificate : String? = nil, private_key : String? = nil)
      @ca_certificate, generated_certificate, generated_key = Certificate.ensure(Fingerprint.config_dir / "capture", @hostname)
      @context = OpenSSL::SSL::Context::Server.new
      @context.certificate_chain = certificate || generated_certificate
      @context.private_key = private_key || generated_key
      @context.alpn_protocol = "h2"
      @context.add_options(OpenSSL::SSL::Options::NO_TICKET)
      @context.remove_options(OpenSSL::SSL::Options::ENABLE_KTLS)
      LibSSL.ssl_ctx_set_num_tickets(@context, 0)
      @server = TCPServer.new(bind, port)
      @port = @server.local_address.port
      spawn accept_loop
    end

    # Starts a capture server, yields it and closes it.
    def self.open(**options, &)
      capture = new(**options)
      begin
        yield capture
      ensure
        capture.close
      end
    end

    # Returns the URL that records connections under *name*.
    def url(name : String) : String
      "https://#{hostname}:#{port}/#{URI.encode_path_segment(name)}"
    end

    # Waits until *connections* connections have requested `#url(name)` and returns their
    # fingerprint; the HTTP part comes from the first request.
    #
    # Two or more connections detect TLS extension permutation. Raises `TimeoutError` after
    # *timeout*.
    def fingerprint(name : String, *, connections : Int32 = 2, timeout : Time::Span = 60.seconds) : Fingerprint
      @lock.synchronize { @needed[name] = connections }
      deadline = Time.instant + timeout
      loop do
        captured = @lock.synchronize { @connections[name].dup }
        if captured.size >= connections
          fingerprint, @warnings = build(captured)
          @lock.synchronize { @connections.delete(name) }
          return fingerprint
        end
        raise TimeoutError.new("No capture of #{name} within #{timeout}: #{captured.size} of #{connections} connections") if Time.instant >= deadline
        sleep POLL_INTERVAL
      end
    end

    # Opens `#url(name)` in a browser and returns its fingerprint.
    #
    # *browser* is a family (`"chrome"`, `"chromium"`, `"firefox"`, `"edge"`, `"brave"`,
    # `"opera"`) or the path of a browser executable. The browser runs headless with a temporary
    # profile unless *headed* is true; headless Chromium reports `HeadlessChrome`, which the
    # fingerprint replaces with `Chrome`. Firefox requires `certutil` (NSS tools) to trust the
    # capture CA.
    def browser(browser : String, *, name : String = "browser", headed : Bool = false, timeout : Time::Span = 60.seconds) : Fingerprint
      executable = Capture.find_browser(browser)
      profile = File.tempname("curl_impersonate-profile")
      Dir.mkdir(profile)
      process = Process.new(executable, browser_arguments(executable, profile, url(name), headed),
        output: Process::Redirect::Close, error: Process::Redirect::Close)
      begin
        fingerprint(name, timeout: timeout)
      ensure
        process.terminate rescue nil
        process.wait rescue nil
        FileUtils.rm_rf(profile)
      end
    end

    # Sends requests impersonating *fingerprint* to the capture and returns the names of the
    # fingerprint fields libcurl-impersonate did not reproduce; empty when it matches.
    def verify(fingerprint : Fingerprint, *, name : String = "verify", timeout : Time::Span = 60.seconds) : Array(String)
      2.times do
        Session.open(impersonate: fingerprint, verify: ca_certificate, timeout: timeout) { |session| session.get(url(name)) }
      end
      fingerprint.differences(fingerprint(name, timeout: timeout))
    end

    # Returns the executable for the browser family or path *browser*.
    #
    # Raises `ArgumentError` if none is found.
    def self.find_browser(browser : String) : String
      return browser if browser.includes?('/') && File::Info.executable?(browser)
      candidates = BROWSERS[browser.downcase]? || [browser]
      candidates.each { |candidate| Process.find_executable(candidate).try { |path| return path } }
      raise ArgumentError.new("Browser not found: #{browser} (tried #{candidates.join(", ")})")
    end

    # Stops the server and closes its connections.
    def close : Nil
      return if @closed
      @closed = true
      @server.close
    end

    # :nodoc:
    def finalize
      close
    end

    private def browser_arguments(executable : String, profile : String, url : String, headed : Bool) : Array(String)
      if File.basename(executable).includes?("firefox")
        trust_ca(profile)
        arguments = ["--no-remote", "--profile", profile]
        arguments << "--headless" unless headed
      else
        arguments = ["--user-data-dir=#{profile}", "--ignore-certificate-errors", "--no-first-run",
                     "--no-default-browser-check", "--disable-background-networking"]
        arguments << "--headless=new" unless headed
      end
      arguments << url
    end

    private def trust_ca(profile : String) : Nil
      certutil = Process.find_executable("certutil") || raise ArgumentError.new("Capturing Firefox requires certutil (NSS tools)")
      database = "sql:#{profile}"
      run(certutil, ["-N", "--empty-password", "-d", database])
      run(certutil, ["-A", "-n", "curl_impersonate capture", "-t", "C,,", "-i", @ca_certificate, "-d", database])
    end

    private def run(command : String, arguments : Array(String)) : Nil
      error = IO::Memory.new
      status = Process.run(command, arguments, error: error)
      raise Error.new("#{command} failed: #{error.to_s.strip}") unless status.success?
    end

    private def accept_loop : Nil
      while socket = @server.accept?
        spawn serve(socket)
      end
    end

    private def serve(socket : TCPSocket) : Nil
      socket.read_timeout = 15.seconds
      connection = Connection.new(socket, @context, ->page(Request))
      connection.run
      if (request = connection.request) && connection.hello
        @lock.synchronize { @connections[key(request.target)] << connection }
      end
    end

    # Redirects browsers to the same name until enough connections have been recorded.
    private def page(request : Request) : String
      name = key(request.target)
      remaining = @lock.synchronize { @needed[name] - @connections[name].size - 1 }
      title = HTML.escape(name)
      if remaining > 0
        %(<!DOCTYPE html><title>#{title}</title><p>Capturing #{title}…</p><script>setTimeout(() => location.replace(location.pathname + "?again=" + Date.now()), 300)</script>)
      else
        %(<!DOCTYPE html><title>#{title}</title><p>Captured #{title}. You can close this window.</p>)
      end
    end

    private def key(target : String) : String
      URI.decode(target.partition('?')[0].lchop('/'))
    end

    private def build(connections : Array(Connection)) : {Fingerprint, Array(String)}
      requests = connections.compact_map(&.request)
      request = requests.find { |each| !each.target.includes?('?') } || requests.first
      Builder.build(connections.compact_map(&.hello), request)
    end
  end
end

require "./capture/certificate"
