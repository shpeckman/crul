require "json"
require "base64"
require "digest/sha256"
require "uri"

module CurlImpersonate
  # Store of responses for the `cache:` option.
  #
  # A request whose method is in `#methods` is answered from the cache while a stored response
  # for the same method, URL and body is younger than `#expires`; otherwise it is sent and a
  # 2xx or 3xx response is stored. Streamed requests, requests with an `IO` or multipart
  # body and all requests of a `Session` with a *guard* bypass the cache. Query parameters named
  # in `#ignored_params` do not tell URLs apart.
  #
  # Subclasses store entries by key; `FileCache` keeps them in files.
  #
  # ```
  # class MemoryCache < CurlImpersonate::Cache
  #   @entries = {} of String => Entry
  #
  #   def get(key : String) : Entry?
  #     @entries[key]?
  #   end
  #
  #   def set(key : String, entry : Entry) : Nil
  #     @entries[key] = entry
  #   end
  #
  #   def delete(key : String) : Nil
  #     @entries.delete(key)
  #   end
  #
  #   def clear : Nil
  #     @entries.clear
  #   end
  # end
  # ```
  abstract class Cache
    # A stored response.
    struct Entry
      include JSON::Serializable

      getter status_code : Int32
      getter status_message : String
      getter headers : Hash(String, Array(String))
      getter url : String
      getter http_version : Int32?

      # Returns the body, Base64-encoded.
      getter body : String

      # Returns the time the response was stored.
      getter stored_at : Time

      def initialize(@status_code : Int32, @status_message : String, @headers : Hash(String, Array(String)),
                     @url : String, @http_version : Int32?, @body : String, @stored_at : Time = Time.utc)
      end
    end

    # Returns how long stored responses stay valid; zero keeps them forever.
    getter expires : Time::Span

    # Returns the HTTP methods whose responses are cached.
    getter methods : Array(String)

    # Returns the query parameters ignored when comparing URLs.
    getter ignored_params : Array(String)

    # Raises `ArgumentError` for a negative *expires*.
    def initialize(@expires : Time::Span = Time::Span.zero, methods : Enumerable(String) = {"GET"}, ignored_params : Enumerable(String) = [] of String)
      raise ArgumentError.new("Cache expiry must be >= 0") if expires < Time::Span.zero
      @methods = methods.to_a.map(&.upcase)
      @ignored_params = ignored_params.to_a
    end

    # Returns the entry stored under *key*, or `nil`.
    abstract def get(key : String) : Entry?

    # Stores *entry* under *key*.
    abstract def set(key : String, entry : Entry) : Nil

    # Removes the entry stored under *key*.
    abstract def delete(key : String) : Nil

    # Removes every entry.
    abstract def clear : Nil

    # Returns the key of a request: the SHA-256 hex digest of its method, URL and body.
    def key(method : String, url : String, body : Bytes = Bytes.empty) : String
      digest = Digest::SHA256.new
      digest << method.upcase << "\n" << normalize(url) << "\n" << Digest::SHA256.hexdigest(body)
      digest.hexfinal
    end

    # Returns the fresh entry stored under *key*, removing it when it has expired.
    protected def lookup(key : String) : Entry?
      entry = get(key) || return
      return entry if expires.zero? || Time.utc - entry.stored_at <= expires
      delete(key)
      nil
    end

    protected def store(key : String, response : Response) : Nil
      return unless 200 <= response.status_code < 400
      headers = response.headers.each_with_object({} of String => Array(String)) { |(name, values), hash| hash[name] = values }
      set(key, Entry.new(response.status_code, response.status_message, headers, response.url,
        response.http_version.try(&.value), Base64.strict_encode(response.body_bytes)))
    end

    protected def self.response(entry : Entry, default_encoding : String) : Response
      headers = HTTP::Headers.new
      entry.headers.each { |name, values| headers[name] = values }
      Response.new(status_code: entry.status_code, status_message: entry.status_message, headers: headers,
        url: entry.url, http_version: entry.http_version.try { |value| HttpVersion.from_value?(value) },
        body: Base64.decode(entry.body), default_encoding: default_encoding)
    end

    private def normalize(url : String) : String
      uri = URI.parse(url)
      uri.fragment = nil
      unless ignored_params.empty? || uri.query.nil?
        params = uri.query_params
        ignored_params.each { |name| params.delete_all(name) }
        uri.query = params.empty? ? nil : params.to_s
      end
      uri.to_s
    end
  end

  # Cache that keeps each response in a JSON file named after its key.
  #
  # ```
  # cache = CurlImpersonate::FileCache.new("cache", expires: 10.minutes)
  # session = CurlImpersonate::Session.new(cache: cache)
  # ```
  class FileCache < Cache
    # Returns the directory of the cache files.
    getter path : Path

    # Creates a cache in the directory *path*, created on the first write.
    def initialize(path : Path | String = Path[Dir.tempdir, "curl_impersonate_cache"], expires : Time::Span = Time::Span.zero,
                   methods : Enumerable(String) = {"GET"}, ignored_params : Enumerable(String) = [] of String)
      super(expires, methods, ignored_params)
      @path = Path[path]
    end

    # Returns the entry stored under *key*; an unreadable file is removed.
    def get(key : String) : Entry?
      file = file_for(key)
      return unless File.exists?(file)
      Entry.from_json(File.read(file))
    rescue JSON::Error | File::Error
      delete(key)
      nil
    end

    def set(key : String, entry : Entry) : Nil
      Dir.mkdir_p(path)
      file = file_for(key)
      temporary = "#{file}.#{Random::Secure.hex(4)}.tmp"
      File.write(temporary, entry.to_json)
      File.rename(temporary, file)
    end

    def delete(key : String) : Nil
      File.delete?(file_for(key))
    end

    # Removes every cache file in `#path`.
    def clear : Nil
      return unless Dir.exists?(path)
      Dir.each_child(path) do |name|
        File.delete?(path / name) if name.matches?(/\A[0-9a-f]{64}\.json\z/)
      end
    end

    private def file_for(key : String) : Path
      raise ArgumentError.new("Invalid cache key: #{key}") unless key.matches?(/\A[0-9a-f]{64}\z/)
      path / "#{key}.json"
    end
  end
end
