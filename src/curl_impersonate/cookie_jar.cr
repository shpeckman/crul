require "http/cookie"

module CurlImpersonate
  # The cookies of a `Session`.
  #
  # Cookies set by responses are stored with their domain and path and sent only to matching
  # URLs. Cookies added without a domain, through `#[]=`, `#set` or a `HTTP::Cookie` without
  # one, are sent with every request of the session.
  #
  # Lookups by name raise `CookieConflict` when cookies of several domains or paths share the
  # name with different values; pass *domain* and *path* to pick one.
  #
  # ```
  # session.cookies["token"] = "abc"
  # session.cookies.set("id", "42", domain: "example.com")
  # session.cookies.get("id", domain: "example.com") # => "42"
  # session.cookies.delete("id", domain: "example.com")
  # ```
  class CookieJar
    include Enumerable(HTTP::Cookie)

    # :nodoc:
    def initialize(@driver : Driver, @manual : Hash(String, String))
    end

    # Yields every cookie of the session.
    def each(& : HTTP::Cookie ->) : Nil
      stored.each { |cookie| yield cookie }
      @manual.each { |name, value| yield HTTP::Cookie.new(name, value) }
    end

    # Returns the value of the cookie named *name*, or `nil` if there is none.
    def []?(name : String) : String?
      get(name)
    end

    # Returns the value of the cookie named *name*. Raises `KeyError` if there is none.
    def [](name : String) : String
      get(name) || raise KeyError.new("Missing cookie: #{name}")
    end

    # Returns the value of the cookie named *name* for *domain* and *path*, or `nil`; a `nil`
    # *domain* or *path* matches any.
    #
    # Raises `CookieConflict` when several matching cookies have different values.
    def get(name : String, domain : String? = nil, path : String? = nil) : String?
      values = matching(domain, path).compact_map { |cookie| cookie.value if cookie.name == name }.uniq!
      raise CookieConflict.new("There are multiple cookies with name #{name}") if values.size > 1
      values.first?
    end

    # Sets the cookie *name*, sent with every request of the session.
    def []=(name : String, value : String) : String
      @manual[name] = value
    end

    # Sets the cookie *name* for *domain* and *path*; without *domain* it is sent with every
    # request of the session.
    def set(name : String, value : String, domain : String? = nil, path : String = "/", *,
            secure : Bool = false, http_only : Bool = false, expires : Time? = nil) : Nil
      self << HTTP::Cookie.new(name, value, path, expires: expires, domain: domain, secure: secure, http_only: http_only)
    end

    # Adds *cookie*; without a domain it is sent with every request of the session.
    def <<(cookie : HTTP::Cookie) : self
      if domain = cookie.domain
        line = CookieJar.netscape_line(cookie, domain)
        @driver.exec { @driver.cookie_handle.setopt(Opt::COOKIELIST, line) }
      else
        @manual[cookie.name] = cookie.value
      end
      self
    end

    # Adds every cookie of *cookies*.
    def update(cookies : Hash(String, String)) : self
      cookies.each { |name, value| self[name] = value }
      self
    end

    # :ditto:
    def update(cookies : Enumerable(HTTP::Cookie)) : self
      cookies.to_a.each { |cookie| self << cookie }
      self
    end

    # Removes the cookies named *name* for *domain* and *path*; a `nil` *domain* or *path*
    # matches any.
    def delete(name : String, domain : String? = nil, path : String? = nil) : Nil
      @manual.delete(name) if manual?(domain, path)
      expire(stored(domain, path).select(&.name.==(name)))
    end

    # Removes the cookies for *domain* and *path*; without arguments, every cookie.
    def clear(domain : String? = nil, path : String? = nil) : Nil
      @manual.clear if manual?(domain, path)
      if domain.nil? && path.nil?
        @driver.exec { @driver.cookie_handle.setopt(Opt::COOKIELIST, "ALL") }
      else
        expire(stored(domain, path))
      end
    end

    # Returns the names and values of the cookies for *domain* and *path*; a `nil` *domain* or
    # *path* matches any.
    def to_h(domain : String? = nil, path : String? = nil) : Hash(String, String)
      matching(domain, path).each_with_object({} of String => String) { |cookie, hash| hash[cookie.name] = cookie.value }
    end

    # Returns the `Cookie` header value for the cookies added by name and *extra*.
    protected def header(extra : Hash(String, String)?) : String?
      cookies = extra ? @manual.merge(extra) : @manual
      cookies.join("; ") { |name, value| "#{name}=#{value}" }.presence
    end

    # Copies the stored cookies into the cookie engine of *curl*; transfer thread only.
    protected def seed(curl : Curl) : Nil
      lines = @driver.cookie_handle.getinfo(Info::COOKIELIST).as(Array(String))
      lines.each { |line| curl.setopt(Opt::COOKIELIST, line) }
    end

    # Applies the `Info::COOKIECHANGES` entries of a transfer: stores the cookies it received
    # and removes those it expired; transfer thread only.
    protected def collect(changes : Array(String)) : Nil
      return if changes.empty?
      handle = @driver.cookie_handle
      changes.each do |change|
        action, _, line = change.partition('\t')
        case action
        when "SET"    then handle.setopt(Opt::COOKIELIST, line)
        when "DELETE" then handle.setopt(Opt::COOKIELIST, CookieJar.expired_line(line))
        end
      end
    end

    # Stores the cookies of the `Set-Cookie` headers of *response*, as a cached response would
    # have set them.
    protected def absorb(response : Response) : Nil
      host = URI.parse(response.url).host || return
      lines = HTTP::Cookies.from_server_headers(response.headers).map do |cookie|
        CookieJar.netscape_line(cookie, cookie.domain || host)
      end
      return if lines.empty?
      @driver.exec do
        handle = @driver.cookie_handle
        lines.each { |line| handle.setopt(Opt::COOKIELIST, line) }
      end
    end

    private def matching(domain : String?, path : String?) : Array(HTTP::Cookie)
      cookies = stored(domain, path)
      @manual.each { |name, value| cookies << HTTP::Cookie.new(name, value) } if manual?(domain, path)
      cookies
    end

    private def stored(domain : String? = nil, path : String? = nil) : Array(HTTP::Cookie)
      lines = @driver.exec { @driver.cookie_handle.getinfo(Info::COOKIELIST).as(Array(String)) }
      now = Time.utc
      lines.compact_map do |line|
        cookie = CookieJar.parse_netscape(line) || next
        next if cookie.expires.try(&.< now)
        next unless domain.nil? || CookieJar.same_domain?(cookie.domain || "", domain)
        next unless path.nil? || (cookie.path || "/") == path
        cookie
      end
    end

    # Cookies added without a domain have no domain and the path `/`.
    private def manual?(domain : String?, path : String?) : Bool
      domain.nil? && (path.nil? || path == "/")
    end

    private def expire(cookies : Array(HTTP::Cookie)) : Nil
      return if cookies.empty?
      lines = cookies.map do |cookie|
        cookie.expires = Time::UNIX_EPOCH + 1.second
        CookieJar.netscape_line(cookie, cookie.domain || "")
      end
      @driver.exec do
        handle = @driver.cookie_handle
        lines.each { |line| handle.setopt(Opt::COOKIELIST, line) }
      end
    end

    protected def self.same_domain?(a : String, b : String) : Bool
      a.lchop('.').compare(b.lchop('.'), case_insensitive: true) == 0
    end

    # Returns the Netscape line *line* with an expiry in the past, which removes the cookie.
    protected def self.expired_line(line : String) : String
      fields = line.split('\t')
      fields[4] = "1" if fields.size == 7
      fields.join('\t')
    end

    # Returns the cookie of a Netscape cookie-file line, as libcurl reads and writes them.
    protected def self.parse_netscape(line : String) : HTTP::Cookie?
      fields = line.split('\t')
      return unless fields.size == 7
      domain, _subdomains, path, secure, expires, name, value = fields
      http_only = domain.starts_with?("#HttpOnly_")
      domain = domain.lchop("#HttpOnly_")
      expiry = expires.to_i64? || 0_i64
      HTTP::Cookie.new(
        name, value, path,
        expires: expiry > 0 ? Time.unix(expiry) : nil,
        domain: domain,
        secure: secure == "TRUE",
        http_only: http_only,
      )
    end

    protected def self.netscape_line(cookie : HTTP::Cookie, domain : String) : String
      prefix = cookie.http_only ? "#HttpOnly_" : ""
      subdomains = domain.starts_with?('.') ? "TRUE" : "FALSE"
      expires = cookie.expires.try(&.to_unix) || 0
      secure = cookie.secure ? "TRUE" : "FALSE"
      path = cookie.path || "/"
      "#{prefix}#{domain}\t#{subdomains}\t#{path}\t#{secure}\t#{expires}\t#{cookie.name}\t#{cookie.value}"
    end
  end
end
