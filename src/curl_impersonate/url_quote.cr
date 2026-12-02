require "uri"

module CurlImpersonate
  # :nodoc:
  # Percent-encoding of request URLs for the `quote:` option, as curl_cffi does it.
  module URLQuote
    # Reserved characters left as they are, unless the `quote:` string names them.
    SAFE = "!#$%&'()*+,/:;=?@[]~"

    private SAFE_WITH_PERCENT    = "!#$%&'()*+,/:;=?@[]~|"
    private SAFE_WITHOUT_PERCENT = "!#$&'()*+,/:;=?@[]~|"

    # Returns *url* quoted per *quote*: `false` leaves it as is; a `String` percent-encodes the
    # characters it lists in the path and query, then encodes characters illegal in URLs.
    def self.apply(url : String, quote : String | Bool) : String
      return url if quote == false
      url = path_and_query(url, quote) if quote.is_a?(String) && !quote.empty?
      requote(url)
    end

    # Encodes characters illegal in URLs and decodes escapes of unreserved characters.
    def self.requote(url : String) : String
      encode(unquote_unreserved(url), SAFE_WITH_PERCENT)
    rescue ArgumentError
      encode(url, SAFE_WITHOUT_PERCENT)
    end

    private def self.path_and_query(url : String, quote : String) : String
      safe = SAFE.delete(quote)
      uri = URI.parse(url)
      uri.path = encode(uri.path, safe)
      if query = uri.query
        uri.query = query.split('&').reject(&.empty?).join('&') do |pair|
          name, _, value = pair.partition('=')
          "#{encode_plus(URI.decode_www_form(name), safe)}=#{encode_plus(URI.decode_www_form(value), safe)}"
        end
      end
      uri.to_s
    end

    # Decodes `%XX` escapes of unreserved characters; raises `ArgumentError` for escapes that
    # are not hexadecimal.
    private def self.unquote_unreserved(url : String) : String
      bytes = url.to_slice
      String.build(bytes.size) do |io|
        index = 0
        while index < bytes.size
          byte = bytes[index]
          if byte == '%'.ord && index + 2 < bytes.size &&
             bytes[index + 1].unsafe_chr.ascii_alphanumeric? && bytes[index + 2].unsafe_chr.ascii_alphanumeric?
            escape = String.new(bytes[index + 1, 2])
            value = escape.to_u8?(16) || raise ArgumentError.new("Invalid percent-escape sequence: '#{escape}'")
            if unreserved?(value)
              io.write_byte(value)
            else
              io.write(bytes[index, 3])
            end
            index += 3
          else
            io.write_byte(byte)
            index += 1
          end
        end
      end
    end

    private def self.encode(text : String, safe : String) : String
      String.build(text.bytesize) do |io|
        text.each_byte do |byte|
          if unreserved?(byte) || safe.includes?(byte.unsafe_chr)
            io.write_byte(byte)
          else
            io << '%' << byte.to_s(16, upcase: true).rjust(2, '0')
          end
        end
      end
    end

    private def self.encode_plus(text : String, safe : String) : String
      encode(text, safe + " ").gsub(' ', '+')
    end

    private def self.unreserved?(byte : UInt8) : Bool
      byte.unsafe_chr.ascii_alphanumeric? || byte.unsafe_chr.in?('-', '.', '_', '~')
    end
  end
end
