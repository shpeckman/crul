require "socket"
require "uri"
require "html"
require "./capture/connection"
require "./capture/builder"
require "./capture/peet"
require "./capture/quic"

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
  #
  # With `http3: true` the capture also serves HTTP/3 on the same port number over UDP and
  # records the QUIC fingerprint fields; this requires the `quic-capture` helper on PATH.
  class Capture
    # Fields a capture observes; `Fingerprint#differences` outside these is expected.
    # :nodoc:
    OBSERVED = %w(tls_version tls_ciphers tls_alpn tls_alps tls_cert_compression tls_signature_hashes
      tls_key_shares_limit tls_supported_groups tls_session_ticket tls_extension_order
      tls_delegated_credentials tls_record_size_limit tls_grease tls_use_new_alps_codepoint
      tls_signed_cert_timestamps tls_ech tls_permute_extensions headers header_order http_version
      http2_settings http2_window_update http2_pseudo_headers_order http2_stream_weight
      http2_stream_exclusive http2_no_priority http3_settings http3_pseudo_headers_order
      http3_tls_extension_order http3_headers http3_header_order http3_tls_supported_groups
      quic_transport_parameters quic_cid_length quic_initial_packet_number)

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
    @quic_connections = Hash(String, Array(QuicConnection)).new { |hash, key| hash[key] = [] of QuicConnection }
    @needed = Hash(String, Int32).new(2)
    @needed_quic = Hash(String, Int32).new(0)
    @quic : Quic? = nil
    @lock = Mutex.new
    @closed = false

    # Starts a capture server listening on *bind*:*port* (`0` picks a free port).
    #
    # *hostname* is the name clients connect to; use a host name rather than an IP address,
    # because clients send no server name to IP addresses and the fingerprint would lack it.
    # *certificate* and *private_key* replace the generated certificate. *http3* also serves
    # HTTP/3; raises `ArgumentError` when the `quic-capture` helper is not on PATH.
    def initialize(*, bind : String = "127.0.0.1", port : Int32 = 0, @hostname : String = "localhost",
                   certificate : String? = nil, private_key : String? = nil, http3 : Bool = false)
      @ca_certificate, generated_certificate, generated_key = Certificate.ensure(Fingerprint.config_dir / "capture", @hostname)
      @context = OpenSSL::SSL::Context::Server.new
      @certificate = certificate || generated_certificate
      @bind = bind
      @context.certificate_chain = @certificate
      @context.private_key = private_key || generated_key
      @context.alpn_protocol = "h2"
      @context.add_options(OpenSSL::SSL::Options::NO_TICKET)
      @context.remove_options(OpenSSL::SSL::Options::ENABLE_KTLS)
      LibSSL.ssl_ctx_set_num_tickets(@context, 0)
      @server = TCPServer.new(bind, port)
      @port = @server.local_address.port
      if http3
        begin
          @quic = Quic.new(bind, @port, @certificate, private_key || generated_key) do |connection|
            @lock.synchronize { @quic_connections[key(connection.path)] << connection }
          end
        rescue error
          @server.close
          raise error
        end
      end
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

    # Returns whether the capture serves HTTP/3.
    def http3? : Bool
      !@quic.nil?
    end

    # Waits until *connections* connections have requested `#url(name)` and returns their
    # fingerprint; the HTTP part comes from the first request.
    #
    # Two or more connections detect TLS extension permutation. With *http3*, also waits for
    # *connections* HTTP/3 connections and fills the HTTP/3 and QUIC fields; responses advertise
    # HTTP/3 with `Alt-Svc`, so clients that honor it switch after the first page. Browsers such
    # as Chromium ignore `Alt-Svc` from servers whose certificate chains to a locally installed CA,
    # so they need a publicly trusted *certificate* for this. Raises
    # `TimeoutError` after *timeout*, `ArgumentError` for *http3* when `#http3?` is false.
    def fingerprint(name : String, *, connections : Int32 = 2, http3 : Bool = false, timeout : Time::Span = 60.seconds) : Fingerprint
      raise ArgumentError.new("HTTP/3 capture is off: create the Capture with http3: true") if http3 && !http3?
      captured, quic = collect(name, connections, http3 ? connections : 0, timeout)
      fingerprint, @warnings = build(captured, quic)
      fingerprint
    end

    # Opens `#url(name)` in a browser and returns its fingerprint.
    #
    # *browser* is a family (`"chrome"`, `"chromium"`, `"firefox"`, `"edge"`, `"brave"`,
    # `"opera"`) or the path of a browser executable. The browser runs headless with a temporary
    # profile unless *headed* is true; headless Chromium reports `HeadlessChrome`, which the
    # fingerprint replaces with `Chrome`. Firefox requires `certutil` (NSS tools) to trust the
    # capture CA.
    #
    # With *http3*, the browser is started a second time with HTTP/3 forced to fill the HTTP/3
    # and QUIC fields. Raises `ArgumentError` for *http3* when `#http3?` is false.
    def browser(browser : String, *, name : String = "browser", headed : Bool = false, http3 : Bool = false,
                timeout : Time::Span = 60.seconds) : Fingerprint
      raise ArgumentError.new("HTTP/3 capture is off: create the Capture with http3: true") if http3 && !http3?
      executable = Capture.find_browser(browser)
      fingerprint = launch(executable, url(name), headed, quic: false) { fingerprint(name, timeout: timeout) }
      return fingerprint unless http3
      launch(executable, url(quic_name(name)), headed, quic: true) do
        _, quic = collect(quic_name(name), 0, 2, timeout)
        warnings = @warnings.dup
        fingerprint = Builder.http3(fingerprint, quic, warnings)
        @warnings = warnings
        fingerprint
      end
    end

    # Sends requests impersonating *fingerprint* to the capture and returns the names of the
    # fingerprint fields libcurl-impersonate did not reproduce; empty when it matches.
    #
    # When `#http3?` and *fingerprint* has QUIC transport parameters, HTTP/3 requests check the
    # HTTP/3 and QUIC fields too.
    def verify(fingerprint : Fingerprint, *, name : String = "verify", timeout : Time::Span = 60.seconds) : Array(String)
      http3 = http3? && !fingerprint.quic_transport_parameters.empty?
      2.times do
        Session.open(impersonate: fingerprint, verify: ca_certificate, timeout: timeout) do |session|
          session.get(url(name))
          session.get(url(quic_name(name)), http_version: HttpVersion::V3ONLY) if http3
        end
      end
      captured = fingerprint(name, timeout: timeout)
      if http3
        _, quic = collect(quic_name(name), 0, 2, timeout)
        captured = Builder.http3(captured, quic, @warnings)
      end
      fingerprint.differences(captured)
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
      @quic.try &.close
    end

    # :nodoc:
    def finalize
      close
    end

    # Waits until *name* has *connections* TCP and *quic* HTTP/3 connections and takes them.
    private def collect(name : String, connections : Int32, quic : Int32, timeout : Time::Span) : {Array(Connection), Array(QuicConnection)}
      @lock.synchronize do
        @needed[name] = connections
        @needed_quic[name] = quic
      end
      deadline = Time.instant + timeout
      loop do
        captured, quic_captured = @lock.synchronize { {@connections[name].dup, @quic_connections[name].dup} }
        if captured.size >= connections && quic_captured.size >= quic
          @lock.synchronize do
            @connections.delete(name)
            @quic_connections.delete(name)
            @needed_quic.delete(name)
          end
          return {captured, quic_captured}
        end
        if Time.instant >= deadline
          counts = "#{captured.size} of #{connections} connections"
          counts += ", #{quic_captured.size} of #{quic} HTTP/3 connections" if quic > 0
          raise TimeoutError.new("No capture of #{name} within #{timeout}: #{counts}")
        end
        sleep POLL_INTERVAL
      end
    end

    # The name under which the HTTP/3 part of *name* is captured.
    private def quic_name(name : String) : String
      "#{name}.h3"
    end

    # Runs *executable* on *url* with a temporary profile while the block runs.
    private def launch(executable : String, url : String, headed : Bool, *, quic : Bool, &)
      profile = File.tempname("curl_impersonate-profile")
      Dir.mkdir(profile)
      process = Process.new(executable, browser_arguments(executable, profile, url, headed, quic),
        output: Process::Redirect::Close, error: Process::Redirect::Close)
      begin
        yield
      ensure
        process.terminate rescue nil
        process.wait rescue nil
        FileUtils.rm_rf(profile)
      end
    end

    private def browser_arguments(executable : String, profile : String, url : String, headed : Bool, quic : Bool) : Array(String)
      if File.basename(executable).includes?("firefox")
        trust_ca(profile)
        force_firefox_http3(profile) if quic
        arguments = ["--no-remote", "--profile", profile]
        arguments << "--headless" unless headed
      else
        arguments = ["--user-data-dir=#{profile}", "--ignore-certificate-errors", "--no-first-run",
                     "--no-default-browser-check", "--disable-background-networking"]
        if quic
          # Chromium's QUIC stack ignores --ignore-certificate-errors without the key allowlist,
          # and resolving the host to the helper's address avoids attempts on another family.
          address = @bind.in?("0.0.0.0", "::") ? "127.0.0.1" : @bind
          arguments.push("--enable-quic", "--origin-to-force-quic-on=#{hostname}:#{port}",
            "--ignore-certificate-errors-spki-list=#{Certificate.spki_hash(@certificate)}",
            "--host-resolver-rules=MAP #{hostname} #{address}")
        end
        arguments << "--headless=new" unless headed
      end
      arguments << url
    end

    private def force_firefox_http3(profile : String) : Nil
      File.write(File.join(profile, "user.js"), <<-JS)
        user_pref("network.http.http3.enable", true);
        user_pref("network.http.http3.alt-svc-mapping-for-testing", "#{hostname};h3=:#{port}");
        user_pref("network.http.http3.disable_when_third_party_roots_found", false);
        JS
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
      connection = Connection.new(socket, @context, ->page(Request), http3? ? %(h3=":#{port}") : nil)
      connection.run
      if (request = connection.request) && connection.hello
        @lock.synchronize { @connections[key(request.target)] << connection }
      end
    end

    # Redirects browsers to the same name until enough connections have been recorded.
    private def page(request : Request) : String
      name = key(request.target)
      remaining = @lock.synchronize do
        Math.max(@needed[name] - @connections[name].size - 1, @needed_quic[name] - @quic_connections[name].size)
      end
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

    private def build(connections : Array(Connection), quic : Array(QuicConnection)) : {Fingerprint, Array(String)}
      requests = connections.compact_map(&.request)
      request = requests.find { |each| !each.target.includes?('?') } || requests.first
      fingerprint, warnings = Builder.build(connections.compact_map(&.hello), request)
      fingerprint = Builder.http3(fingerprint, quic, warnings) unless quic.empty?
      {fingerprint, warnings}
    end
  end
end

require "./capture/certificate"
