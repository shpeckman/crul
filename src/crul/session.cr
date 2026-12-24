require "uri"
require "json"

module Crul
  # A set of requests that share options, cookies, connections and TLS sessions.
  #
  # Options given to `.new` apply to every request; the same options given to a request
  # override them for that request, except `headers`, `params`, `cookies`, `proxies` and
  # `curl_options`, which are merged. See `guides/requests.md` for the list of options.
  #
  # ```
  # Crul::Session.open(impersonate: "chrome", base_url: "https://example.com") do |session|
  #   session.post("/login", form: {"user" => "me", "password" => "secret"})
  #   puts session.get("/account").body
  # end
  # ```
  #
  # Requests block only the calling fiber, so one session serves many fibers at once.
  class Session
    # Returns the default size limit of a received WebSocket message, 4 MiB.
    DEFAULT_MAX_MESSAGE_SIZE = 4 * 1024 * 1024

    # Returns the cookies of the session.
    getter cookies : CookieJar

    @options : Options
    @driver : Driver
    @guard : (Socket::IPAddress -> Bool)?

    # Creates a session whose *options* apply to every request; see `#request`.
    #
    # *max_clients* limits the connections the session opens at once; further requests wait
    # for a free connection.
    #
    # *guard* is called with the address of each connection the session is about to open or
    # reuse, including those of redirects and those of every address a host name resolves to;
    # returning `false` refuses the connection, and a request whose addresses are all refused
    # raises `BlockedAddressError`. With a proxy it sees the proxy's address. The session's requests
    # share their connections, so the guard applies to the whole session. It is called on a
    # background thread, one call at a time, and must not block; an exception it raises fails
    # the request.
    #
    # A session with a *guard* ignores the `cache` option and raises `InvalidURL` for URLs other
    # than `http`, `https`, `ws` and `wss`. The connection to the `doh_url` resolver is not
    # shown to the guard.
    def initialize(*, max_clients : Int32? = nil, guard : (Socket::IPAddress -> Bool)? = nil, **options)
      raise ArgumentError.new("max_clients must be > 0") if max_clients && max_clients < 1
      @options, manual = Options::DEFAULTS.merge(Options.new(**options)).split_cookies
      @guard = guard.try { |check| serialize(check) }
      @driver = Driver.new(share: true, max_connections: max_clients)
      @cookies = CookieJar.new(@driver, manual)
    end

    # Creates a session, yields it and closes it when the block returns.
    def self.open(**options, &)
      session = new(**options)
      begin
        yield session
      ensure
        session.close
      end
    end

    {% for method in %w(get post put patch delete head options trace query) %}
      # Sends a {{method.upcase.id}} request to *url* and returns the response.
      #
      # Accepts the same arguments as `#request`.
      def {{method.id}}(url : String, **options) : Response
        request({{method.upcase}}, url, **options)
      end

      # Sends a {{method.upcase.id}} request to *url* and yields the response, whose body
      # streams through `Response#body_io` while the block reads it.
      #
      # Accepts the same arguments as `#request`.
      def {{method.id}}(url : String, **options, &)
        request({{method.upcase}}, url, **options) { |response| yield response }
      end
    {% end %}

    # Sends a request and returns the response with its complete body.
    #
    # The request body is one of *body*, *form* (URL-encoded), *json* (any value with
    # `#to_json`) or *multipart*. A *body* `IO` is streamed. Further *options* override the
    # session options for this request.
    #
    # Raises the `RequestError` subclass that describes the failure, and `HTTPError` for 4xx
    # and 5xx responses when the `raise_for_status` option is set.
    def request(method : String, url : String, *,
                body : String | Bytes | IO | Nil = nil,
                form : Hash(String, String) | URI::Params | Nil = nil,
                json = nil,
                multipart : Multipart? = nil,
                **options) : Response
      payload = Payload.new(body, form, json, multipart)
      options = @options.merge(Options.new(**options))
      method = method.upcase
      target = resolve_url(url, options)
      # Cached responses may come from addresses the guard refuses.
      cache = options.cache unless @guard
      key = cache.key(method, target, payload.bytes) if cache && payload.cacheable? && cache.methods.includes?(method)
      if cache && key && (entry = cache.lookup(key))
        return cached(entry, options)
      end
      response = with_retry(options, payload) { |deadline| fetch(method, target, payload, options, deadline) }
      cache.store(key, response) if cache && key
      response
    end

    # Sends a request and yields the response, whose body streams through
    # `Response#body_io`; the response is closed when the block returns. Streamed requests
    # bypass the `cache` option.
    #
    # :ditto:
    def request(method : String, url : String, *,
                body : String | Bytes | IO | Nil = nil,
                form : Hash(String, String) | URI::Params | Nil = nil,
                json = nil,
                multipart : Multipart? = nil,
                **options, &)
      payload = Payload.new(body, form, json, multipart)
      options = @options.merge(Options.new(**options))
      method = method.upcase
      target = resolve_url(url, options)
      response = with_retry(options, payload) { |deadline| open_stream(method, target, payload, options, deadline) }
      begin
        yield response
      ensure
        response.close
      end
    end

    # Opens a WebSocket connection to *url* (`ws://` or `wss://`) with the session's options
    # and cookies.
    #
    # A received message larger than *max_message_size* bytes closes the connection with
    # `WebSocket::CloseCode::MessageTooBig`. With *autoclose* false the peer's close frame is
    # not answered until `WebSocket#close` is called. *receive_retry* retries a failed receive
    # (an Int32 is the retry count); its delays apply as in the `retry:` option.
    # *options* override the session options for the handshake. Raises `WebSocketError` when
    # the handshake fails.
    def websocket(url : String, *, max_message_size : Int32 = DEFAULT_MAX_MESSAGE_SIZE,
                  autoclose : Bool = true, receive_retry : Retry | Int32 | Nil = nil, **options) : WebSocket
      raise ArgumentError.new("max_message_size must be > 0") if max_message_size < 1
      receive_retry = Retry.new(receive_retry) if receive_retry.is_a?(Int32)
      options = @options.merge(Options.new(**options))
      deadline = deadline_for(options)
      curl = Curl.new
      begin
        configure(curl, "GET", resolve_url(url, options), Payload.new(nil, nil, nil, nil), options, deadline, stream: true)
        @driver.exec { @cookies.seed(curl) }
        socket = WebSocket.new(curl, max_message_size, autoclose, receive_retry, deadline)
      rescue ex
        curl.close
        raise ex
      end
      changes = socket.cookie_changes
      @driver.exec { @cookies.collect(changes) } unless options.discard_cookies
      socket
    end

    # Keeps the session's idle connections open, sending an HTTP/2 PING on each connection not
    # kept alive in the last minute.
    #
    # Call it periodically for a session that waits long between requests.
    def upkeep : Nil
      @driver.upkeep
    end

    # Aborts requests in flight and frees the session's connections.
    def close : Nil
      @driver.close
    end

    private def with_retry(options : Options, payload : Payload, &)
      policy = options.retry || Retry.new(0)
      deadline = deadline_for(options)
      if deadline && Time.instant >= deadline
        raise Error.from(Code::OPERATION_TIMEDOUT, "max_time ran out before the request")
      end
      attempt = 0
      loop do
        begin
          return yield deadline
        rescue ex : BlockedAddressError
          raise ex
        rescue ex : RequestError
          raise ex if attempt >= policy.count
          attempt += 1
          delay = policy.wait_before(attempt)
          raise ex if deadline && Time.instant + delay >= deadline
          raise ex unless payload.rewind
          sleep delay
        end
      end
    end

    # When `max_time` runs out; it covers all attempts of a request. Zero means no limit,
    # a negative span has already run out.
    private def deadline_for(options : Options) : Time::Instant?
      options.max_time.try { |limit| Time.instant + limit unless limit.zero? }
    end

    # Transfers and WebSocket handshakes run on different threads but share one guard.
    private def serialize(guard : Socket::IPAddress -> Bool) : Socket::IPAddress -> Bool
      lock = Mutex.new
      ->(address : Socket::IPAddress) { lock.synchronize { guard.call(address) } }
    end

    private def cached(entry : Cache::Entry, options : Options) : Response
      response = Cache.response(entry, options.default_encoding || "utf-8")
      @cookies.absorb(response) unless options.discard_cookies
      response.raise_for_status if options.raise_for_status
      response
    end

    private def fetch(method : String, url : String, payload : Payload, options : Options, deadline : Time::Instant?) : Response
      curl = Curl.new
      upload = nil
      begin
        upload = configure(curl, method, url, payload, options, deadline, stream: false)
        lines = [] of String
        body = IO::Memory.new
        curl.on_header { |bytes| lines << String.new(bytes) }
        curl.on_body_chunk { |bytes| body.write(bytes); true }
        curl.on_start { @cookies.seed(curl) }
        curl.on_done { keep_cookies(curl, options).try { |error| raise error } }
        curl.perform(@driver)
        response = Response.new(curl, lines, body.rewind, options.default_encoding || "utf-8")
        response.raise_for_status if options.raise_for_status
        response
      ensure
        upload.try &.close
        curl.close
      end
    end

    private def open_stream(method : String, url : String, payload : Payload, options : Options, deadline : Time::Instant?) : Response
      curl = Curl.new
      upload = begin
        configure(curl, method, url, payload, options, deadline, stream: true)
      rescue ex
        curl.close
        raise ex
      end
      encoding = options.default_encoding || "utf-8"
      done = Channel(Code).new(1)
      stream = BodyStream.new(curl, @driver, done, upload)
      lines = [] of String
      started = Channel(Response | Exception).new(1)
      sent = false
      curl.on_header { |bytes| lines << String.new(bytes) }
      curl.on_body_chunk do |bytes|
        unless sent
          sent = true
          started.send(Response.new(curl, lines, stream, encoding))
        end
        stream.push(bytes)
      end
      curl.on_start { @cookies.seed(curl) }
      curl.on_done do |code|
        error = curl.error_for(code) || keep_cookies(curl, options)
        unless sent
          sent = true
          started.send(error || Response.new(curl, lines, stream, encoding))
        end
        stream.finish(error)
      end
      curl.prepare_transfer
      begin
        @driver.start(curl, done)
      rescue ex
        upload.try &.close
        curl.close
        raise ex
      end
      result = started.receive
      begin
        raise result if result.is_a?(Exception)
        result.raise_for_status if options.raise_for_status
      rescue ex
        stream.close
        raise ex
      end
      result
    end

    # Stores the cookies the transfer of *curl* changed; transfer thread only. Returns the
    # error instead of raising it.
    private def keep_cookies(curl : Curl, options : Options) : Exception?
      @cookies.collect(curl.getinfo(Info::COOKIECHANGES).as(Array(String))) unless options.discard_cookies
      nil
    rescue ex
      ex
    end

    # Configures *curl* for a request; returns the upload stream of an `IO` body.
    private def configure(curl : Curl, method : String, url : String, payload : Payload, options : Options, deadline : Time::Instant?, stream : Bool) : UploadStream?
      curl.setopt(Opt::URL, url)
      upload = configure_body(curl, method, payload)
      begin
        curl.setopt(Opt::HTTPHEADER, header_lines(payload, options))
        curl.setopt(Opt::COOKIEFILE, "")
        if guard = @guard
          # Other schemes, such as `file`, never reach the guard.
          curl.setopt(Opt::PROTOCOLS_STR, "http,https,ws,wss")
          curl.guard_connections(&guard)
        end
        @cookies.header(options.cookies).try { |value| curl.setopt(Opt::COOKIE, value) }
        configure_transport(curl, options, deadline, stream)
        configure_proxy(curl, url, options)
        configure_fingerprint(curl, options)
        options.curl_options.try &.each { |option, value| curl.setopt(option, value) }
      rescue ex
        upload.try &.close
        raise ex
      end
      upload
    end

    # Returns *url* resolved against the `base_url` option, with the `params` option appended
    # and quoted per the `quote` option.
    private def resolve_url(url : String, options : Options) : String
      if base = options.base_url
        url = URI.parse(base).resolve(url).to_s
      end
      params = options.params
      unless params.nil? || params.empty?
        address, hash, fragment = url.partition('#')
        separator = address.includes?('?') ? '&' : '?'
        url = "#{address}#{separator}#{params}#{hash}#{fragment}"
      end
      quote = options.quote
      URLQuote.apply(url, quote.nil? ? "" : quote)
    end

    private def configure_body(curl : Curl, method : String, payload : Payload) : UploadStream?
      data = payload.data
      case method
      when "POST" then curl.setopt(Opt::POST, true)
      when "HEAD" then curl.setopt(Opt::NOBODY, true)
      when "GET"  then curl.setopt(Opt::CUSTOMREQUEST, "GET") if data || payload.multipart
      else             curl.setopt(Opt::CUSTOMREQUEST, method)
      end
      if multipart = payload.multipart
        curl.mime = multipart.build(curl)
      elsif data.is_a?(IO::Memory)
        curl.setopt(Opt::COPYPOSTFIELDS, data.to_slice[data.pos..])
      elsif data.is_a?(IO)
        curl.setopt(Opt::UPLOAD, true)
        curl.setopt(Opt::CUSTOMREQUEST, method)
        data.as?(File).try { |file| curl.setopt(Opt::INFILESIZE_LARGE, file.size - file.pos) }
        upload = UploadStream.new(data, curl, @driver)
        curl.on_read { |buffer| upload.fill(buffer) }
        return upload
      elsif data
        curl.setopt(Opt::COPYPOSTFIELDS, data)
      elsif method.in?("POST", "PUT", "PATCH")
        curl.setopt(Opt::COPYPOSTFIELDS, "")
      end
      nil
    end

    private def header_lines(payload : Payload, options : Options) : Array(String)
      headers = HTTP::Headers.new
      if (fingerprint = options.impersonate).is_a?(Fingerprint) && options.default_headers
        fingerprint.headers.each { |name, value| headers[name] = value unless value.empty? }
      end
      options.headers.try &.each { |name, values| headers[name] = values }
      if (type = payload.content_type) && !headers.has_key?("Content-Type")
        headers["Content-Type"] = type
      end
      lines = [] of String
      headers.each do |name, values|
        values.each { |value| lines << (value.empty? ? "#{name};" : "#{name}: #{value}") }
      end
      lines << "Expect:"
    end

    private def configure_transport(curl : Curl, options : Options, deadline : Time::Instant?, stream : Bool) : Nil
      options.auth.try do |(user, password)|
        curl.setopt(Opt::USERNAME, user)
        curl.setopt(Opt::PASSWORD, password)
      end
      total = 0_i64
      if timeout = options.timeout
        if stream
          curl.setopt(Opt::CONNECTTIMEOUT_MS, timeout.total_milliseconds.to_i64)
          curl.setopt(Opt::LOW_SPEED_LIMIT, 1)
          curl.setopt(Opt::LOW_SPEED_TIME, timeout.total_seconds.ceil.to_i64)
        else
          total = timeout.total_milliseconds.to_i64
        end
      end
      if deadline
        # Zero would lift the limit.
        remaining = {(deadline - Time.instant).total_milliseconds.ceil.to_i64, 1_i64}.max
        total = total > 0 ? {total, remaining}.min : remaining
      end
      curl.setopt(Opt::TIMEOUT_MS, total)
      options.connect_timeout.try { |timeout| curl.setopt(Opt::CONNECTTIMEOUT_MS, timeout.total_milliseconds.to_i64) }
      follow = options.follow_redirects
      curl.setopt(Opt::FOLLOWLOCATION, follow.is_a?(Follow) ? follow.value : follow == true)
      options.max_redirects.try { |count| curl.setopt(Opt::MAXREDIRS, count) }
      case verify = options.verify
      when false
        curl.setopt(Opt::SSL_VERIFYPEER, false)
        curl.setopt(Opt::SSL_VERIFYHOST, false)
      when String
        curl.setopt(Opt::CAINFO, verify)
        curl.setopt(Opt::PROXY_CAINFO, verify)
      when true
        bundle = Session.environment_ca_bundle if options.trust_env
        bundle ||= Session.system_ca_bundle(curl.getinfo(Info::CAINFO).as?(String))
        if bundle
          curl.setopt(Opt::CAINFO, bundle)
          curl.setopt(Opt::PROXY_CAINFO, bundle)
        end
      end
      curl.on_debug { |type, data| Session.print_debug(STDERR, type, data) } if options.debug
      options.cert.try do |(cert, key, password)|
        curl.setopt(Opt::SSLCERT, cert)
        key.try { |path| curl.setopt(Opt::SSLKEY, path) }
        password.try { |secret| curl.setopt(Opt::KEYPASSWD, secret) }
      end
      options.interface.try { |name| curl.setopt(Opt::INTERFACE, name) }
      options.dns.try { |servers| curl.setopt(Opt::DNS_SERVERS, servers.join(',')) }
      options.doh_url.try { |url| curl.setopt(Opt::DOH_URL, url) }
      options.referer.try { |referer| curl.setopt(Opt::REFERER, referer) }
      options.max_recv_speed.try { |speed| curl.setopt(Opt::MAX_RECV_SPEED_LARGE, speed) }
      if encoding = options.accept_encoding
        curl.setopt(Opt::ACCEPT_ENCODING, encoding)
      elsif !Session.without_accept_encoding?(options.impersonate)
        curl.setopt(Opt::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
      end
    end

    private CA_BUNDLE_VARIABLES = {"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"}

    # Returns the first CA bundle named by the environment that exists.
    protected def self.environment_ca_bundle : String?
      CA_BUNDLE_VARIABLES.each do |name|
        path = ENV[name]?
        return path if path && !path.empty? && File.file?(path)
      end
    end

    # Where systems keep their CA bundle when it is not at the path built into libcurl.
    private SYSTEM_CA_BUNDLES = {
      "/etc/ssl/certs/ca-certificates.crt",                # Debian, Ubuntu, Arch, Gentoo
      "/etc/pki/tls/certs/ca-bundle.crt",                  # RHEL, older Fedora
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", # Fedora, RHEL
      "/etc/ssl/ca-bundle.pem",                            # openSUSE
      "/etc/ssl/cert.pem",                                 # Alpine, macOS, BSD
    }

    # :nodoc:
    # The CA bundle shipped with the packaged program, for systems that have none.
    class_property packaged_ca_bundle : String?

    # :nodoc:
    # Returns the first of *candidates* that exists, else the packaged bundle, or `nil` when the
    # *default* of libcurl exists.
    def self.system_ca_bundle(default : String?, candidates : Enumerable(String) = SYSTEM_CA_BUNDLES) : String?
      return if default && File.file?(default)
      candidates.find { |path| File.file?(path) } || packaged_ca_bundle.try { |path| path if File.file?(path) }
    end

    private DEBUG_PREFIXES = {
      Curl::DebugType::Text       => "*",
      Curl::DebugType::HeaderIn   => "<",
      Curl::DebugType::HeaderOut  => ">",
      Curl::DebugType::DataIn     => "< DATA",
      Curl::DebugType::DataOut    => "> DATA",
      Curl::DebugType::SslDataIn  => "< SSL",
      Curl::DebugType::SslDataOut => "> SSL",
    }
    private DEBUG_SHOWN_BYTES = 40

    # Writes one libcurl debug message to *io* in the style of `curl --verbose`.
    protected def self.print_debug(io : IO, type : Curl::DebugType, data : Bytes) : Nil
      prefix = DEBUG_PREFIXES[type]
      text = String.build do |str|
        case type
        when .text?, .header_in?, .header_out?
          String.new(data).each_line(chomp: true) { |line| str << prefix << ' ' << line << '\n' }
        else
          str << prefix << ' ' << data.size << " bytes"
          if type.ssl_data_in? || type.ssl_data_out?
            str << ": " << data[0, Math.min(data.size, DEBUG_SHOWN_BYTES)].hexstring
            str << "..." if data.size > DEBUG_SHOWN_BYTES
          end
          str << '\n'
        end
      end
      io.print(text)
    end

    # A fingerprint without Accept-Encoding must not gain one.
    protected def self.without_accept_encoding?(target : String | Fingerprint | Nil) : Bool
      return false unless target.is_a?(Fingerprint)
      target.headers.none? { |name, _| name.compare("accept-encoding", case_insensitive: true) == 0 }
    end

    # Sets the proxy for *url*: the `proxy` option, else the most specific match of the
    # `proxies` option. Without `trust_env`, the environment's proxy settings are ignored.
    private def configure_proxy(curl : Curl, url : String, options : Options) : Nil
      proxy = options.proxy || options.proxies.try { |proxies| Session.select_proxy(url, proxies) }
      if proxy
        curl.setopt(Opt::PROXY, proxy)
        curl.setopt(Opt::PROXY_CREDENTIAL_NO_REUSE, true)
        tunnel = url.starts_with?("https:") || url.starts_with?("wss:")
        curl.setopt(Opt::HTTPPROXYTUNNEL, true) if tunnel && !proxy.starts_with?("socks")
        options.proxy_auth.try do |(user, password)|
          curl.setopt(Opt::PROXYUSERNAME, user)
          curl.setopt(Opt::PROXYPASSWORD, password)
        end
      elsif !options.trust_env
        curl.setopt(Opt::PROXY, "")
      end
      curl.setopt(Opt::NOPROXY, "") unless options.trust_env
    end

    # Returns the proxy of *proxies* for *url*, keyed by `scheme://host`, `all://host`,
    # `scheme` or `all`, most specific first.
    protected def self.select_proxy(url : String, proxies : Hash(String, String)) : String?
      uri = URI.parse(url)
      scheme = uri.scheme || "http"
      if host = uri.host
        proxies["#{scheme}://#{host}"]?.try { |proxy| return proxy }
        proxies["all://#{host}"]?.try { |proxy| return proxy }
      end
      proxies[scheme]? || proxies["all"]?
    end

    private def configure_fingerprint(curl : Curl, options : Options) : Nil
      case target = options.impersonate
      when String      then curl.impersonate(target, options.default_headers != false)
      when Fingerprint then target.apply(curl)
      end
      extra = options.extra_fp
      options.ja3.try { |ja3| Fingerprints.apply_ja3(curl, ja3, extra.try(&.tls_permute_extensions) || false) }
      extra.try &.apply(curl)
      options.akamai.try { |akamai| Fingerprints.apply_akamai(curl, akamai) }
      options.perk.try { |perk| Fingerprints.apply_perk(curl, perk) }
      options.http_version.try { |version| curl.setopt(Opt::HTTP_VERSION, version.value) }
    end

    # Request body and its default content type.
    private struct Payload
      getter data : String | Bytes | IO | Nil
      getter content_type : String?
      getter multipart : Multipart?

      def initialize(body, form, json, multipart : Multipart?)
        if !json.nil?
          @data = json.to_json
          @content_type = "application/json"
        elsif form
          @data = form.is_a?(URI::Params) ? form.to_s : URI::Params.encode(form)
          @content_type = "application/x-www-form-urlencoded"
        else
          @data = body
          @multipart = multipart
          @content_type = "application/octet-stream" if body
        end
      end

      # Returns `true` unless the body is streamed or multipart.
      def cacheable? : Bool
        @multipart.nil? && !@data.is_a?(IO)
      end

      # Returns the body of a cacheable request.
      def bytes : Bytes
        case data = @data
        when String then data.to_slice
        when Bytes  then data
        else             Bytes.empty
        end
      end

      # Prepares the body for another attempt; returns `false` if it cannot be sent again.
      def rewind : Bool
        data = @data
        data.rewind if data.is_a?(IO)
        true
      rescue IO::Error
        false
      end
    end
  end
end
