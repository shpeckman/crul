require "./curl_impersonate/constants"
require "./curl_impersonate/lib_curl"
require "./curl_impersonate/errors"
require "./curl_impersonate/impersonate"
require "./curl_impersonate/fingerprint"
require "./curl_impersonate/fingerprint_store"
require "./curl_impersonate/url_quote"
require "./curl_impersonate/options"
require "./curl_impersonate/multipart"
require "./curl_impersonate/curl"
require "./curl_impersonate/driver"
require "./curl_impersonate/streams"
require "./curl_impersonate/response"
require "./curl_impersonate/cache"
require "./curl_impersonate/cookie_jar"
require "./curl_impersonate/web_socket"
require "./curl_impersonate/session"

# HTTP client that impersonates the TLS, HTTP/2 and HTTP/3 fingerprints of real browsers,
# built on libcurl-impersonate.
#
# ```
# require "curl_impersonate"
#
# response = CurlImpersonate.get("https://tls.browserleaks.com/json", impersonate: "chrome")
# puts response.json["ja3n_hash"]
# ```
#
# The module methods send one request through a temporary `Session`; use a `Session` to keep
# cookies and connections between requests.
module CurlImpersonate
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
