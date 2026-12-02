require "http/cookie"

module CurlImpersonate
  # The cookies of a `Session`.
  #
  # Cookies set by responses are stored with their domain and path and sent only to matching
  # URLs. Cookies added by name, through `#[]=` or a `HTTP::Cookie` without a domain, are
  # sent with every request of the session.
  #
  # ```
  # session.cookies["token"] = "abc"
  # session.cookies << HTTP::Cookie.new("id", "42", domain: "example.com")
  # session.cookies["id"] # => "42"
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
      @manual[name]? || find(&.name.==(name)).try &.value
    end

    # Returns the value of the cookie named *name*. Raises `KeyError` if there is none.
    def [](name : String) : String
      self[name]? || raise KeyError.new("Missing cookie: #{name}")
    end

    # Sets the cookie *name*, sent with every request of the session.
    def []=(name : String, value : String) : String
      @manual[name] = value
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

    # Removes every cookie named *name*.
    def delete(name : String) : Nil
      @manual.delete(name)
      expired = stored.select(&.name.==(name)).map do |cookie|
        cookie.expires = Time::UNIX_EPOCH + 1.second
        CookieJar.netscape_line(cookie, cookie.domain || "")
      end
      return if expired.empty?
      @driver.exec do
        handle = @driver.cookie_handle
        expired.each { |line| handle.setopt(Opt::COOKIELIST, line) }
      end
    end

    # Removes every cookie.
    def clear : Nil
      @manual.clear
      @driver.exec { @driver.cookie_handle.setopt(Opt::COOKIELIST, "ALL") }
    end

    # Returns the cookie names and values.
    def to_h : Hash(String, String)
      each_with_object({} of String => String) { |cookie, hash| hash[cookie.name] = cookie.value }
    end

    # Returns the `Cookie` header value for the cookies added by name and *extra*.
    protected def header(extra : Hash(String, String)?) : String?
      cookies = extra ? @manual.merge(extra) : @manual
      cookies.join("; ") { |name, value| "#{name}=#{value}" }.presence
    end

    private def stored : Array(HTTP::Cookie)
      lines = @driver.exec { @driver.cookie_handle.getinfo(Info::COOKIELIST).as(Array(String)) }
      now = Time.utc
      lines.compact_map { |line| CookieJar.parse_netscape(line).try { |cookie| cookie unless cookie.expires.try(&.< now) } }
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
