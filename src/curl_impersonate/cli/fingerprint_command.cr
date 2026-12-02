require "../capture"

# :nodoc:
# The `fingerprint` command: captures, imports, lists and verifies stored fingerprints.
module CurlImpersonate::CLI::FingerprintCommand
  # Subcommands, also accepted without the `fingerprint` prefix.
  COMMANDS = %w(capture serve import tls-client wreq list show rm verify)

  USAGE = <<-TEXT
    Usage: curl_impersonate fingerprint COMMAND [options]

    Commands:
      capture BROWSER          Capture a local browser (chrome, chromium, firefox, edge, brave, opera or a path)
      serve NAME               Serve a capture page and save the fingerprint of the first device that opens it
      import NAME FILE...      Import TrackMe JSON (https://tls.peet.ws/api/all), one file per connection
      tls-client PROFILE...    Capture bogdanfinn/tls-client profiles (needs tls-client-capture on PATH)
      wreq PLATFORM PROFILE... Capture wreq-util profiles (needs wreq-capture on PATH)
      list                     List built-in targets and stored fingerprints
      show NAME                Print a stored fingerprint as JSON
      rm NAME...               Delete stored fingerprints
      verify NAME...           Check that libcurl-impersonate reproduces stored fingerprints

    Options:
    TEXT

  # Runs the subcommand *arguments* and returns the exit status.
  def self.run(arguments : Array(String), output : IO = STDOUT, error : IO = STDERR) : Int32
    name = nil
    headed = false
    http3 = false
    timeout = 60.seconds
    bind = "0.0.0.0"
    port = 0
    hostname = nil
    help = false
    parser = OptionParser.new do |options|
      options.banner = USAGE
      options.on("-n NAME", "--name NAME", "Store the fingerprint under NAME (capture)") { |value| name = value }
      options.on("--headed", "Show the browser window (capture)") { headed = true }
      options.on("--http3", "Also capture HTTP/3 and QUIC (capture, verify; needs quic-capture on PATH)") { http3 = true }
      options.on("-t SECONDS", "--timeout SECONDS", "Wait at most SECONDS (default 60)") { |value| timeout = value.to_f.seconds }
      options.on("-b ADDRESS", "--bind ADDRESS", "Listen address (serve, default 0.0.0.0)") { |value| bind = value }
      options.on("-p PORT", "--port PORT", "Listen port (serve, default random)") { |value| port = value.to_i }
      options.on("-H HOST", "--hostname HOST", "Host name or IP devices use to reach this machine (serve)") { |value| hostname = value }
      options.on("-h", "--help", "Show this help") { help = true }
      options.invalid_option { |flag| raise OptionParser::InvalidOption.new(flag) }
    end
    CLI.guard(parser, error) do
      commands = arguments.dup
      parser.parse(commands)
      if help
        output.puts parser
        return 0
      end
      # Options captured by the parser's blocks do not narrow; copy them.
      chosen_name, chosen_hostname = name.as(String?), hostname.as(String?)
      command = commands.shift? || raise ArgumentError.new("No command given")
      case command
      when "capture"
        browser = commands.first? || raise ArgumentError.new("capture needs a BROWSER")
        Capture.open(http3: http3) do |capture|
          fingerprint = capture.browser(browser, headed: headed, http3: http3, timeout: timeout)
          save(fingerprint, chosen_name || default_name(fingerprint, browser), capture.warnings, output, error)
        end
      when "serve"
        target = commands.first? || raise ArgumentError.new("serve needs a NAME")
        host = chosen_hostname || local_address
        Capture.open(bind: bind, port: port, hostname: host) do |capture|
          output.puts "Open #{capture.url(target)} on the device."
          output.puts "Install #{capture.ca_certificate} as a trusted CA on it first, or accept the certificate warning."
          save(capture.fingerprint(target, timeout: timeout), target, capture.warnings, output, error)
        end
      when "import"
        target = commands.shift? || raise ArgumentError.new("import needs a NAME")
        raise ArgumentError.new("import needs at least one FILE") if commands.empty?
        warnings = [] of String
        fingerprint = Capture.import(commands.map { |path| File.read(path) }, warnings)
        save(fingerprint, target, warnings, output, error)
      when "tls-client"
        raise ArgumentError.new("tls-client needs a PROFILE") if commands.empty?
        replay("tls-client-capture", [] of String, commands, timeout, output, error, headers: false)
      when "wreq"
        platform = commands.shift? || raise ArgumentError.new("wreq needs a PLATFORM")
        raise ArgumentError.new("wreq needs a PROFILE") if commands.empty?
        replay("wreq-capture", [platform], commands, timeout, output, error)
      when "list"
        TARGETS.each { |target| output.puts "builtin  #{target}" }
        Fingerprint.stored.each do |stored, fingerprint|
          output.puts "custom   #{stored}  #{fingerprint.client} #{fingerprint.client_version} #{fingerprint.os}".rstrip
        end
      when "show"
        output.puts Fingerprint.load(commands.first? || raise ArgumentError.new("show needs a NAME")).to_pretty_json
      when "rm"
        raise ArgumentError.new("rm needs a NAME") if commands.empty?
        missing = commands.reject { |stored| Fingerprint.delete(stored) }
        raise ImpersonateError.new("Fingerprint not found: #{missing.join(", ")}") unless missing.empty?
      when "verify"
        raise ArgumentError.new("verify needs a NAME") if commands.empty?
        failed = false
        Capture.open(http3: http3) do |capture|
          commands.each do |stored|
            differences = capture.verify(Fingerprint.load(stored), name: stored, timeout: timeout)
            failed ||= !differences.empty?
            output.puts differences.empty? ? "#{stored}: OK" : "#{stored}: differs in #{differences.join(", ")}"
          end
        end
        return 1 if failed
      else
        raise ArgumentError.new("Unknown command: #{command}")
      end
      0
    end
  end

  private def self.save(fingerprint : Fingerprint, name : String, warnings : Array(String), output : IO, error : IO) : Nil
    warnings.each { |warning| error.puts "Warning: #{warning}" }
    fingerprint.save(name)
    output.puts "Saved #{name}: #{fingerprint.client} #{fingerprint.client_version} #{fingerprint.os}".rstrip
  end

  private def self.default_name(fingerprint : Fingerprint, browser : String) : String
    fingerprint.client.empty? ? File.basename(browser) : "#{fingerprint.client}#{fingerprint.client_version.split('.').first}"
  end

  # Runs a replay tool against the capture and stores one fingerprint per profile.
  #
  # Without *headers* the tool sends no browser headers, so the fingerprint keeps none and
  # takes its client and version from the profile name.
  private def self.replay(tool : String, arguments : Array(String), profiles : Array(String), timeout : Time::Span, output : IO, error : IO, headers : Bool = true) : Nil
    executable = Process.find_executable(tool) || raise Error.new("#{tool} not found on PATH; build it from the shard's tools directory")
    Capture.open do |capture|
      base = capture.url("")
      status = Process.run(executable, [base] + arguments + profiles, output: Process::Redirect::Inherit, error: error)
      raise Error.new("#{tool} failed with #{status}") unless status.success?
      profiles.each do |profile|
        fingerprint = capture.fingerprint(profile, timeout: timeout)
        fingerprint = without_headers(fingerprint, profile) unless headers
        save(fingerprint, profile, capture.warnings, output, error)
      end
    end
  end

  private def self.without_headers(fingerprint : Fingerprint, profile : String) : Fingerprint
    fingerprint.headers = {} of String => String
    fingerprint.header_order = ""
    client, _, version = profile.partition('_')
    fingerprint.client = client
    fingerprint.client_version = version.split('_').first? || ""
    fingerprint.os = ""
    fingerprint
  end

  # Returns the first non-loopback IPv4 address, which devices on the LAN can reach.
  private def self.local_address : String
    socket = UDPSocket.new
    begin
      socket.connect("192.0.2.1", 9)
      socket.local_address.address
    rescue Socket::Error
      "localhost"
    ensure
      socket.close
    end
  end
end
