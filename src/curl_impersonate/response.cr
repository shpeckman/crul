require "http/headers"
require "http/cookie"
require "http/status"
require "json"
require "mime/media_type"

module CurlImpersonate
  # The response to an HTTP request.
  #
  # Responses from the block forms of the request methods stream their body through `#body_io`
  # and are closed when the block returns; all other responses hold the complete body. The
  # transfer statistics of a streamed response, such as `#elapsed` and `#download_size`, are
  # taken when its body starts.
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
    getter redirect_count : Int32 = 0

    # Returns the URL a redirect response points to when redirects are not followed.
    getter redirect_url : String?

    # Returns the time the transfer took.
    getter elapsed : Time::Span = Time::Span.zero

    # Returns the IP address of the server the response came from.
    getter primary_ip : String?

    # Returns the port of the server the response came from.
    getter primary_port : Int32 = 0

    # Returns the local IP address of the connection.
    getter local_ip : String?

    # Returns the local port of the connection.
    getter local_port : Int32 = 0

    # Returns the number of body bytes received.
    getter download_size : Int64 = 0

    # Returns the number of body bytes sent.
    getter upload_size : Int64 = 0

    # Returns the number of header bytes received, over all redirects.
    getter header_size : Int64 = 0

    # Returns the number of request bytes sent, over all redirects.
    getter request_size : Int64 = 0

    # Returns the redirect responses that led to this one, oldest first; they have no body.
    getter history : Array(Response) = [] of Response

    # Returns the character encoding `#body` decodes with: the `charset` of the
    # `Content-Type` header, else the `default_encoding` option.
    property encoding : String

    # Returns the body as an `IO`; reading a streamed body waits for its data to arrive.
    getter body_io : IO

    @body_bytes : Bytes?

    protected def initialize(curl : Curl, header_lines : Array(String), @body_io : IO, default_encoding : String)
      @status_code = curl.getinfo(Info::RESPONSE_CODE).as(Int64).to_i32
      @url = curl.getinfo(Info::EFFECTIVE_URL).as(String?) || ""
      @http_version = HttpVersion.from_value?(curl.getinfo(Info::HTTP_VERSION).as(Int64).to_i32)
      @redirect_count = curl.getinfo(Info::REDIRECT_COUNT).as(Int64).to_i32
      @redirect_url = curl.getinfo(Info::REDIRECT_URL).as(String?)
      @elapsed = curl.getinfo(Info::TOTAL_TIME_T).as(Int64).microseconds
      @primary_ip = curl.getinfo(Info::PRIMARY_IP).as(String?)
      @primary_port = curl.getinfo(Info::PRIMARY_PORT).as(Int64).to_i32
      @local_ip = curl.getinfo(Info::LOCAL_IP).as(String?)
      @local_port = curl.getinfo(Info::LOCAL_PORT).as(Int64).to_i32
      @download_size = curl.getinfo(Info::SIZE_DOWNLOAD_T).as(Int64)
      @upload_size = curl.getinfo(Info::SIZE_UPLOAD_T).as(Int64)
      @header_size = curl.getinfo(Info::HEADER_SIZE).as(Int64)
      @request_size = curl.getinfo(Info::REQUEST_SIZE).as(Int64)
      blocks = Response.parse_blocks(header_lines)
      _, reason, @headers = blocks.last? || {0, "", HTTP::Headers.new}
      @status_message = reason.presence || status.description || ""
      @encoding = charset || default_encoding
      @history = Response.history(curl.getinfo(Info::REDIRECT_HISTORY).as(Array(String)), blocks, default_encoding)
    end

    # Builds a response without a transfer, for redirect history and cached responses.
    protected def initialize(*, @status_code : Int32, status_message : String, @headers : HTTP::Headers,
                             @url : String, @http_version : HttpVersion?, body : Bytes, default_encoding : String)
      @status_message = status_message.presence || status.description || ""
      @body_bytes = body
      @body_io = IO::Memory.new(body, writable: false)
      @encoding = charset || default_encoding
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

    # Returns the body decoded with `#encoding`; invalid byte sequences are skipped.
    #
    # An encoding unknown to the system decodes as UTF-8.
    def body : String
      unless encoding.compare("utf-8", case_insensitive: true).zero?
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

    # Splits raw header *lines* into blocks of status code, reason phrase and headers.
    protected def self.parse_blocks(lines : Array(String)) : Array({Int32, String, HTTP::Headers})
      blocks = [] of {Int32, String, HTTP::Headers}
      lines.each do |line|
        line = line.chomp
        if line.starts_with?("HTTP/")
          fields = line.split(' ', 3)
          blocks << {fields[1]?.try(&.to_i?) || 0, fields[2]? || "", HTTP::Headers.new}
        elsif (colon = line.index(':')) && colon > 0 && (block = blocks.last?)
          block[2].add(line[0, colon], line[colon + 1..].strip)
        end
      end
      blocks
    end

    # Matches the `status\turl` entries of `Info::REDIRECT_HISTORY` to their header blocks.
    protected def self.history(entries : Array(String), blocks : Array({Int32, String, HTTP::Headers}), default_encoding : String) : Array(Response)
      index = 0
      entries.compact_map do |entry|
        code, _, url = entry.partition('\t')
        status_code = code.to_i? || next
        found = (index...blocks.size).find { |i| blocks[i][0] == status_code }
        _, reason, headers = found ? blocks[found] : {status_code, "", HTTP::Headers.new}
        index = found + 1 if found
        Response.new(status_code: status_code, status_message: reason, headers: headers, url: url,
          http_version: nil, body: Bytes.empty, default_encoding: default_encoding)
      end
    end
  end
end
