require "socket"

module CurlImpersonate
  # Base class of every error this shard raises.
  #
  # `#code` holds the libcurl result code when libcurl reported the failure.
  class Error < Exception
    getter code : Code?

    def initialize(message : String? = nil, @code : Code? = nil, cause : Exception? = nil)
      super(message, cause)
    end

    # :nodoc:
    # Error class for each libcurl result code; codes missing here raise `RequestError`.
    CLASSES = {
      Code::UNSUPPORTED_PROTOCOL     => InvalidURL,
      Code::URL_MALFORMAT            => InvalidURL,
      Code::COULDNT_RESOLVE_PROXY    => ProxyError,
      Code::COULDNT_RESOLVE_HOST     => DNSError,
      Code::COULDNT_CONNECT          => ConnectionError,
      Code::WEIRD_SERVER_REPLY       => ConnectionError,
      Code::REMOTE_ACCESS_DENIED     => ConnectionError,
      Code::GOT_NOTHING              => ConnectionError,
      Code::SEND_ERROR               => ConnectionError,
      Code::RECV_ERROR               => ConnectionError,
      Code::QUIC_CONNECT_ERROR       => ConnectionError,
      Code::HTTP2                    => HTTPError,
      Code::HTTP2_STREAM             => HTTPError,
      Code::HTTP3                    => HTTPError,
      Code::HTTP_RETURNED_ERROR      => HTTPError,
      Code::BAD_CONTENT_ENCODING     => HTTPError,
      Code::PARTIAL_FILE             => IncompleteRead,
      Code::OPERATION_TIMEDOUT       => TimeoutError,
      Code::SSL_CONNECT_ERROR        => SSLError,
      Code::SSL_ENGINE_NOTFOUND      => SSLError,
      Code::SSL_ENGINE_SETFAILED     => SSLError,
      Code::SSL_CERTPROBLEM          => SSLError,
      Code::SSL_CIPHER               => SSLError,
      Code::SSL_ENGINE_INITFAILED    => SSLError,
      Code::SSL_CACERT_BADFILE       => SSLError,
      Code::SSL_CRL_BADFILE          => SSLError,
      Code::SSL_ISSUER_ERROR         => SSLError,
      Code::SSL_PINNEDPUBKEYNOTMATCH => SSLError,
      Code::SSL_INVALIDCERTSTATUS    => SSLError,
      Code::SSL_CLIENTCERT           => SSLError,
      Code::ECH_REQUIRED             => SSLError,
      Code::PEER_FAILED_VERIFICATION => CertificateVerifyError,
      Code::PROXY                    => ProxyError,
      Code::INTERFACE_FAILED         => InterfaceError,
      Code::TOO_MANY_REDIRECTS       => TooManyRedirects,
      Code::SEND_FAIL_REWIND         => UnrewindableBodyError,
    }

    # :nodoc:
    def self.from(code : Code, detail : String? = nil, action : String = "perform") : Error
      text = detail.presence || String.new(LibCurl.easy_strerror(code))
      message = "Failed to #{action}, curl: (#{code.value}) #{text}. " \
                "See https://curl.se/libcurl/c/libcurl-errors.html for more details."
      CLASSES.fetch(code, RequestError).new(message, code)
    end
  end

  # Raised when a request fails.
  class RequestError < Error
  end

  # Raised when an impersonation target or fingerprint cannot be applied.
  class ImpersonateError < RequestError
  end

  # Raised for HTTP protocol errors and by `Response#raise_for_status`.
  class HTTPError < RequestError
    # The response that failed, when one was received.
    getter response : Response?

    def initialize(message : String? = nil, code : Code? = nil, cause : Exception? = nil, @response : Response? = nil)
      super(message, code, cause)
    end
  end

  # Raised when the response body ended before the announced length.
  class IncompleteRead < HTTPError
  end

  # Raised when no connection to the server can be made or kept.
  class ConnectionError < RequestError
  end

  # Raised when the *guard* of a `Session` refused every address of the server.
  #
  # The `retry:` option does not apply to it.
  class BlockedAddressError < ConnectionError
    # The last address the guard refused, when known.
    getter address : Socket::IPAddress?

    def initialize(message : String? = nil, code : Code? = nil, cause : Exception? = nil, @address : Socket::IPAddress? = nil)
      super(message, code, cause)
    end
  end

  # Raised when the host name cannot be resolved.
  class DNSError < ConnectionError
  end

  # Raised when the TLS handshake or TLS setup fails.
  class SSLError < ConnectionError
  end

  # Raised when the server certificate fails verification.
  class CertificateVerifyError < SSLError
  end

  # Raised when the proxy cannot be resolved or refuses the request.
  class ProxyError < RequestError
  end

  # Raised when a request exceeds its timeout.
  class TimeoutError < RequestError
  end

  # Raised when a request follows more redirects than allowed.
  class TooManyRedirects < RequestError
  end

  # Raised for malformed URLs and unsupported URL schemes.
  class InvalidURL < RequestError
  end

  # Raised when the local network interface cannot be used.
  class InterfaceError < RequestError
  end

  # Raised when a redirect or retry needs to resend a body that cannot be rewound.
  class UnrewindableBodyError < RequestError
  end

  # Raised when a cookie name matches cookies of several domains or paths with different
  # values.
  class CookieConflict < Error
  end

  # Raised when a WebSocket fails.
  class WebSocketError < Error
  end

  # Raised when sending on or reading from a WebSocket that is closed.
  class WebSocketClosed < WebSocketError
  end

  # Raised when `WebSocket#receive` gets no message within its timeout.
  class WebSocketTimeout < WebSocketError
  end
end
