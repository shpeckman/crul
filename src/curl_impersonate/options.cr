require "http/headers"
require "uri"

module CurlImpersonate
  # HTTP protocol version for the `http_version:` option and `Response#http_version`.
  enum HttpVersion
    V1_0               =  1
    V1_1               =  2
    V2                 =  3
    V2TLS              =  4
    V2_PRIOR_KNOWLEDGE =  5
    V3                 = 30
    V3ONLY             = 31
  end

  # Redirect policy for the `follow_redirects:` option; `true` means `All`.
  enum Follow
    # Follows every redirect and keeps a custom request method, such as `PUT`, on each hop.
    All = 1
    # Follows redirects and drops a custom request method after a 301, 302 or 303.
    ObeyCode = 2
    # Follows redirects and uses a custom request method on the first request only.
    FirstOnly = 3
    # Follows redirects but refuses those to private or internal IP addresses.
    Safe = 4
  end

  # Retry policy for the `retry:` option: failed requests are sent again up to `#count` times.
  #
  # The wait before retry *n* is `#delay` × *n* with `Backoff::Linear` or `#delay` × 2^(*n*-1)
  # with `Backoff::Exponential`, plus a random duration up to `#jitter`. Only requests that raise
  # `RequestError` are retried; this includes `HTTPError` from the `raise_for_status:` option
  # but not `BlockedAddressError`. The `max_time:` option limits all attempts and waits together.
  struct Retry
    enum Backoff
      Linear
      Exponential
    end

    getter count : Int32
    getter delay : Time::Span
    getter jitter : Time::Span
    getter backoff : Backoff

    # Raises `ArgumentError` for a negative *count*, *delay* or *jitter*.
    def initialize(@count : Int32, @delay : Time::Span = Time::Span.zero, @jitter : Time::Span = Time::Span.zero, @backoff : Backoff = :linear)
      raise ArgumentError.new("Retry count must be >= 0") if count < 0
      raise ArgumentError.new("Retry delay must be >= 0") if delay < Time::Span.zero
      raise ArgumentError.new("Retry jitter must be >= 0") if jitter < Time::Span.zero
    end

    protected def wait_before(attempt : Int32) : Time::Span
      base = backoff.exponential? ? delay * (2 ** (attempt - 1)) : delay * attempt
      jitter.zero? ? base : base + jitter * rand
    end
  end

  # :nodoc:
  alias CurlValue = Bool | Int32 | Int64 | String | Bytes | Array(String) | Nil

  # :nodoc:
  # Settings shared by `Session.new` and the request methods; request values override session
  # values, except `headers`, `params`, `cookies` and `curl_options`, which are merged.
  struct Options
    getter base_url : String?
    getter params : URI::Params?
    getter headers : HTTP::Headers?
    getter cookies : Hash(String, String)?
    getter auth : {String, String}?
    getter proxy : String?
    getter proxy_auth : {String, String}?
    getter timeout : Time::Span?
    getter connect_timeout : Time::Span?
    getter max_time : Time::Span?
    getter follow_redirects : Bool | Follow | Nil
    getter max_redirects : Int32?
    getter verify : Bool | String | Nil
    getter http_version : HttpVersion?
    getter retry : Retry?
    getter raise_for_status : Bool?
    getter impersonate : String | Fingerprint | Nil
    getter default_headers : Bool?
    getter ja3 : String?
    getter akamai : String?
    getter perk : String?
    getter extra_fp : ExtraFingerprint?
    getter curl_options : Hash(Opt, CurlValue)?
    getter proxies : Hash(String, String)?
    getter trust_env : Bool?
    getter interface : String?
    getter dns : Array(String)?
    getter doh_url : String?
    getter referer : String?
    getter max_recv_speed : Int64?
    getter cert : {String, String?, String?}?
    getter accept_encoding : String?
    getter default_encoding : String?
    getter quote : String | Bool | Nil
    getter discard_cookies : Bool?
    getter cache : Cache?
    getter debug : Bool?

    DEFAULTS = new(
      timeout: 30.seconds,
      follow_redirects: true,
      max_redirects: 30,
      verify: true,
      default_headers: true,
      raise_for_status: false,
      retry: 0,
      trust_env: true,
      default_encoding: "utf-8",
      quote: "",
      discard_cookies: false,
      debug: false,
    )

    def initialize(*,
                   @base_url : String? = nil,
                   params : Hash(String, String) | URI::Params | Nil = nil,
                   headers : Hash(String, String) | HTTP::Headers | Nil = nil,
                   @cookies : Hash(String, String)? = nil,
                   @auth : {String, String}? = nil,
                   @proxy : String? = nil,
                   @proxy_auth : {String, String}? = nil,
                   @timeout : Time::Span? = nil,
                   @connect_timeout : Time::Span? = nil,
                   @max_time : Time::Span? = nil,
                   @follow_redirects : Bool | Follow | Nil = nil,
                   @max_redirects : Int32? = nil,
                   @verify : Bool | String | Nil = nil,
                   @http_version : HttpVersion? = nil,
                   retry : Retry | Int32 | Nil = nil,
                   @raise_for_status : Bool? = nil,
                   @impersonate : String | Fingerprint | Nil = nil,
                   @default_headers : Bool? = nil,
                   @ja3 : String? = nil,
                   @akamai : String? = nil,
                   @perk : String? = nil,
                   @extra_fp : ExtraFingerprint? = nil,
                   curl_options = nil,
                   @proxies : Hash(String, String)? = nil,
                   @trust_env : Bool? = nil,
                   @interface : String? = nil,
                   dns : String | Array(String) | Nil = nil,
                   @doh_url : String? = nil,
                   @referer : String? = nil,
                   max_recv_speed : Int? = nil,
                   cert : String | {String, String} | {String, String, String} | Nil = nil,
                   @accept_encoding : String? = nil,
                   @default_encoding : String? = nil,
                   @quote : String | Bool | Nil = nil,
                   @discard_cookies : Bool? = nil,
                   cache : Cache | Time::Span | Nil = nil,
                   @debug : Bool? = nil)
      raise ArgumentError.new("Pass either proxy or proxies, not both") if @proxy && @proxies
      @params = params.is_a?(Hash) ? URI::Params.new(params.transform_values { |value| [value] }) : params
      @headers = headers.is_a?(Hash) ? HTTP::Headers.new.tap { |h| headers.each { |name, value| h[name] = value } } : headers
      @retry = retry.is_a?(Int32) ? Retry.new(retry) : retry
      @curl_options = curl_options.try &.each_with_object({} of Opt => CurlValue) { |(option, value), hash| hash[option] = value }
      @dns = dns.is_a?(String) ? [dns] : dns
      @max_recv_speed = max_recv_speed.try &.to_i64
      @cert = case cert
              when String                        then {cert, nil, nil}
              when Tuple(String, String)         then {cert[0], cert[1], nil}
              when Tuple(String, String, String) then {cert[0], cert[1], cert[2]}
              end
      @cache = cache.is_a?(Time::Span) ? FileCache.new(expires: cache) : cache
    end

    # Returns these options overridden by the non-nil values of *other*.
    def merge(other : Options) : Options
      copy = dup
      copy.merge!(other)
      copy
    end

    protected def merge!(other : Options) : Nil
      {% for ivar in @type.instance_vars %}
        {% if %w(params headers cookies curl_options proxies).includes?(ivar.name.stringify) %}
          @{{ivar.id}} = Options.combine(@{{ivar.id}}, other.@{{ivar.id}})
        {% else %}
          @{{ivar.id}} = other.@{{ivar.id}} unless other.@{{ivar.id}}.nil?
        {% end %}
      {% end %}
      # A request proxy replaces the session's proxies and the other way round.
      @proxies = nil if other.@proxy
      @proxy = nil if other.@proxies
      if (target = other.@impersonate).is_a?(String) && !TARGETS.includes?(Impersonate.resolve(target))
        @impersonate = Fingerprint.load?(target) || target
      end
    end

    # Returns the session part of these options and the cookies, which the session keeps in
    # its jar.
    def split_cookies : {Options, Hash(String, String)}
      copy = dup
      copy.clear_cookies
      {copy, @cookies || {} of String => String}
    end

    protected def clear_cookies : Nil
      @cookies = nil
    end

    protected def self.combine(a : Nil, b : T) : T forall T
      b
    end

    protected def self.combine(a : T, b : Nil) : T forall T
      a
    end

    protected def self.combine(a : HTTP::Headers, b : HTTP::Headers) : HTTP::Headers
      a.dup.tap { |headers| b.each { |name, values| headers[name] = values } }
    end

    protected def self.combine(a : URI::Params, b : URI::Params) : URI::Params
      a.dup.tap { |params| b.each { |name, _| params.set_all(name, b.fetch_all(name)) } }
    end

    protected def self.combine(a : Hash, b : Hash)
      a.merge(b)
    end
  end
end
