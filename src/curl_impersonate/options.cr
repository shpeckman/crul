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

  # Retry policy for the `retry:` option: failed requests are sent again up to `#count` times.
  #
  # The wait before retry *n* is `#delay` × *n* with `Backoff::Linear` or `#delay` × 2^(*n*-1)
  # with `Backoff::Exponential`, plus a random duration up to `#jitter`. Only requests that raise
  # `RequestError` are retried; this includes `HTTPError` from the `raise_for_status:` option.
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
    getter follow_redirects : Bool?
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

    DEFAULTS = new(
      timeout: 30.seconds,
      follow_redirects: true,
      max_redirects: 30,
      verify: true,
      default_headers: true,
      raise_for_status: false,
      retry: 0,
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
                   @follow_redirects : Bool? = nil,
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
                   curl_options = nil)
      @params = params.is_a?(Hash) ? URI::Params.new(params.transform_values { |value| [value] }) : params
      @headers = headers.is_a?(Hash) ? HTTP::Headers.new.tap { |h| headers.each { |name, value| h[name] = value } } : headers
      @retry = retry.is_a?(Int32) ? Retry.new(retry) : retry
      @curl_options = curl_options.try &.each_with_object({} of Opt => CurlValue) { |(option, value), hash| hash[option] = value }
    end

    # Returns these options overridden by the non-nil values of *other*.
    def merge(other : Options) : Options
      copy = dup
      copy.merge!(other)
      copy
    end

    protected def merge!(other : Options) : Nil
      {% for ivar in @type.instance_vars %}
        {% if %w(params headers cookies curl_options).includes?(ivar.name.stringify) %}
          @{{ivar.id}} = Options.combine(@{{ivar.id}}, other.@{{ivar.id}})
        {% else %}
          @{{ivar.id}} = other.@{{ivar.id}} unless other.@{{ivar.id}}.nil?
        {% end %}
      {% end %}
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
