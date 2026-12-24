require "./crul/constants"
require "./crul/lib_curl"
require "./crul/errors"
require "./crul/impersonate"
require "./crul/fingerprint"
require "./crul/fingerprint_store"
require "./crul/url_quote"
require "./crul/options"
require "./crul/multipart"
require "./crul/curl"
require "./crul/driver"
require "./crul/streams"
require "./crul/response"
require "./crul/cache"
require "./crul/cookie_jar"
require "./crul/web_socket"
require "./crul/session"

# HTTP client that impersonates the TLS, HTTP/2 and HTTP/3 fingerprints of real browsers,
# built on libcurl-impersonate.
#
# ```
# require "crul"
#
# response = Crul.get("https://tls.browserleaks.com/json", impersonate: "chrome")
# puts response.json["ja3n_hash"]
# ```
#
# The module methods send one request through a temporary `Session`; use a `Session` to keep
# cookies and connections between requests.
module Crul
  VERSION = {{ `shards version #{__DIR__}`.chomp.stringify }}

  {% for method in %w(get post put patch delete head options trace query) %}
    # Sends a {{method.upcase.id}} request to *url* and returns the response.
    #
    # Accepts the arguments of `Session#request`.
    def self.{{method.id}}(url : String, **options) : Response
      request({{method.upcase}}, url, **options)
    end

    # Sends a {{method.upcase.id}} request to *url* and yields the response, whose body
    # streams through `Response#body_io` while the block reads it.
    #
    # Accepts the arguments of `Session#request`.
    def self.{{method.id}}(url : String, **options, &)
      request({{method.upcase}}, url, **options) { |response| yield response }
    end
  {% end %}

  # Sends a request through a temporary `Session` and returns the response.
  #
  # Accepts the arguments of `Session#request`.
  def self.request(method : String, url : String, **options) : Response
    Session.open { |session| session.request(method, url, **options) }
  end

  # Sends a request through a temporary `Session` and yields the streamed response.
  #
  # :ditto:
  def self.request(method : String, url : String, **options, &)
    Session.open { |session| session.request(method, url, **options) { |response| yield response } }
  end
end
