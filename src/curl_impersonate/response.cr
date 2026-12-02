require "http/headers"
require "http/cookie"
require "http/status"
require "json"
require "mime/media_type"

module CurlImpersonate
  # The response to an HTTP request.
  #
  # Responses from the block forms of the request methods stream their body through `#body_io`
  # and are closed when the block returns; all other responses hold the complete body.
  class Response
    getter status_code : Int32

    # Returns the reason phrase of the status line, or the standard phrase for HTTP/2 and
    # HTTP/3 responses, which have none.
    getter status_message : String

    # Returns the headers of the final response, after redirects.
    getter headers : HTTP::Headers

    # Returns the URL of the final response, after redirects.
    getter url : String

    getter http_version : HttpVersion?
    getter redirect_count : Int32

    # Returns the URL a redirect response points to when redirects are not followed.
    getter redirect_url : String?

    # Returns the time the transfer took; for streamed responses, the time until the first
    # body chunk.
    getter elapsed : Time::Span

    # Returns the IP address of the server the response came from.
    getter primary_ip : String?

    # Returns the body as an `IO`; reading a streamed body waits for its data to arrive.
    getter body_io : IO

    @body_bytes : Bytes?

    protected def initialize(curl : Curl, header_lines : Array(String), @body_io : IO)
      @status_code = curl.getinfo(Info::RESPONSE_CODE).as(Int64).to_i32
      @url = curl.getinfo(Info::EFFECTIVE_URL).as(String?) || ""
      @http_version = HttpVersion.from_value?(curl.getinfo(Info::HTTP_VERSION).as(Int64).to_i32)
      @redirect_count = curl.getinfo(Info::REDIRECT_COUNT).as(Int64).to_i32
      @redirect_url = curl.getinfo(Info::REDIRECT_URL).as(String?)
      @elapsed = curl.getinfo(Info::TOTAL_TIME_T).as(Int64).microseconds
      @primary_ip = curl.getinfo(Info::PRIMARY_IP).as(String?)
      @headers, reason = Response.parse_headers(header_lines)
      @status_message = reason.presence || status.description || ""
    end

    def status : HTTP::Status
      HTTP::Status.new(status_code)
    end

    # Returns `true` for 2xx status codes.
    def success? : Bool
      status.success?
    end

    # Returns `true` for redirect status codes with a `Location` header.
    def redirect? : Bool
      status.redirection? && headers.has_key?("Location")
    end

    # Returns the complete body; for streamed responses this reads the rest of `#body_io`.
    def body_bytes : Bytes
      @body_bytes ||= @body_io.getb_to_end
    end

    # Returns the body decoded with `#charset`, or as UTF-8 when the response declares none.
    #
    # Invalid byte sequences are skipped.
    def body : String
      if (encoding = charset) && !encoding.compare("utf-8", case_insensitive: true).zero?
        begin
          return String.new(body_bytes, encoding, invalid: :skip)
        rescue ArgumentError
        end
      end
      String.new(body_bytes).scrub("")
    end

    # Parses the body as JSON.
    def json : JSON::Any
      JSON.parse(body)
    end

    # Parses the body as JSON into *type*.
    def json(type : T.class) : T forall T
      type.from_json(body)
    end

    # Returns the cookies set by the `Set-Cookie` headers of the final response.
    def cookies : HTTP::Cookies
      HTTP::Cookies.from_server_headers(headers)
    end

    # Returns the media type of the `Content-Type` header, such as `"text/html"`.
    def content_type : String?
      media_type.try &.media_type
    end

    # Returns the `charset` parameter of the `Content-Type` header.
    def charset : String?
      media_type.try &.["charset"]?
    end

    # Raises `HTTPError` for 4xx and 5xx status codes; otherwise returns `self`.
    def raise_for_status : self
      if status.client_error? || status.server_error?
        kind = status.client_error? ? "Client" : "Server"
        raise HTTPError.new("#{status_code} #{kind} Error: #{status_message} for url: #{url}", response: self)
      end
      self
    end

    # Stops a streamed transfer and frees its resources; a no-op for complete responses.
    def close : Nil
      @body_io.close
    end

    private def media_type : MIME::MediaType?
      headers["Content-Type"]?.try { |value| MIME::MediaType.parse?(value) }
    end

    # Parses the last header block of *lines* into headers and the reason phrase.
    protected def self.parse_headers(lines : Array(String)) : {HTTP::Headers, String}
      headers = HTTP::Headers.new
      reason = ""
      lines.each do |line|
        line = line.chomp
        if line.starts_with?("HTTP/")
          headers = HTTP::Headers.new
          reason = line.split(' ', 3)[2]? || ""
        elsif (colon = line.index(':')) && colon > 0
          headers.add(line[0, colon], line[colon + 1..].strip)
        end
      end
      {headers, reason}
    end
  end
end
