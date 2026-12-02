require "openssl"
require "./hello"
require "./hpack"

class CurlImpersonate::Capture
  # :nodoc:
  # Serves one capture connection: records the ClientHello, completes the TLS handshake and
  # records the first HTTP request, answered with *page*.
  class Connection
    PREFACE       = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_slice
    MAX_FRAME     = 1 << 14
    MAX_HEADERS   = 1 << 16
    DRAIN_TIMEOUT = 2.seconds

    # Frame types and flags (RFC 9113).
    DATA          =  0x0_u8
    HEADERS       =  0x1_u8
    SETTINGS      =  0x4_u8
    PING          =  0x6_u8
    GOAWAY        =  0x7_u8
    WINDOW_UPDATE =  0x8_u8
    CONTINUATION  =  0x9_u8
    END_STREAM    =  0x1_u8
    ACK           =  0x1_u8
    END_HEADERS   =  0x4_u8
    PADDED        =  0x8_u8
    PRIORITY      = 0x20_u8

    getter hello : Hello?
    getter request : Request?

    # *alt_svc* is sent as the `Alt-Svc` response header when set.
    def initialize(@socket : IO, @context : OpenSSL::SSL::Context::Server, @page : Request -> String, @alt_svc : String? = nil)
    end

    # Serves the connection and closes it. Errors end the connection silently: clients abort
    # handshakes with untrusted certificates, and the hello is recorded by then.
    def run : Nil
      hello, raw = Hello.read(@socket)
      @hello = hello
      tls = OpenSSL::SSL::Socket::Server.new(Replay.new(raw, @socket), @context, sync_close: true)
      begin
        tls.alpn_protocol == "h2" ? http2(tls) : http1(tls)
      ensure
        tls.close rescue nil
      end
    rescue IO::Error | OpenSSL::Error | Hello::Error | Hpack::Error
    ensure
      @socket.close rescue nil
    end

    private def http1(io : IO) : Nil
      request = Request.new
      request.http_version = "v1"
      line = io.gets(chomp: true, limit: MAX_HEADERS) || return
      request.target = line.split(' ')[1]? || "/"
      while (line = io.gets(chomp: true, limit: MAX_HEADERS)) && !line.empty?
        name, _, value = line.partition(':')
        request.headers << {name, value.strip}
      end
      @request = request
      body = @page.call(request)
      io << "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: #{body.bytesize}\r\n"
      @alt_svc.try { |alt_svc| io << "Alt-Svc: " << alt_svc << "\r\n" }
      io << "Connection: close\r\n\r\n" << body
      io.flush
    end

    private def http2(io : IO) : Nil
      preface = Bytes.new(PREFACE.size)
      io.read_fully(preface)
      return unless preface == PREFACE
      write_frame(io, SETTINGS, 0_u8, 0, Bytes.empty)
      request = Request.new
      decoder = Hpack.new
      block = IO::Memory.new
      stream = 0
      loop do
        type, flags, id, payload = read_frame(io)
        case type
        when SETTINGS
          next if flags & ACK != 0
          if request.settings.empty?
            payload.each_slice(6) do |setting|
              bytes = Bytes.new(6) { |i| setting[i] }
              request.settings << {IO::ByteFormat::BigEndian.decode(UInt16, bytes[0, 2]), IO::ByteFormat::BigEndian.decode(UInt32, bytes[2, 4])}
            end
          end
          write_frame(io, SETTINGS, ACK, 0, Bytes.empty)
        when WINDOW_UPDATE
          if id == 0 && request.window_update == 0 && payload.size == 4
            request.window_update = IO::ByteFormat::BigEndian.decode(UInt32, payload) & 0x7fff_ffff
          end
        when PING
          write_frame(io, PING, ACK, 0, payload) if flags & ACK == 0
        when HEADERS
          stream = id
          block.write(header_fragment(payload, flags, request))
          return finish(io, decoder, block, request, stream) if flags & END_HEADERS != 0
        when CONTINUATION
          block.write(payload)
          raise Hpack::Error.new("Header block too large") if block.size > MAX_HEADERS
          return finish(io, decoder, block, request, stream) if flags & END_HEADERS != 0
        when GOAWAY
          return
        end
      end
    end

    private def header_fragment(payload : Bytes, flags : UInt8, request : Request) : Bytes
      padding = 0
      if flags & PADDED != 0
        padding = payload[0].to_i
        payload = payload[1..]
      end
      if flags & PRIORITY != 0
        exclusive = payload[0] & 0x80 != 0
        request.priority = {payload[4].to_i + 1, exclusive}
        payload = payload[5..]
      end
      payload[0, payload.size - padding]
    end

    # Responds and reads until the client closes: closing a socket with unread data resets the
    # connection before the client reads the response.
    private def finish(io : IO, decoder : Hpack, block : IO::Memory, request : Request, stream : Int32) : Nil
      respond(io, decoder, block, request, stream)
      if (socket = @socket).is_a?(Socket)
        socket.read_timeout = DRAIN_TIMEOUT
      end
      loop do
        type, flags, _, payload = read_frame(io)
        write_frame(io, PING, ACK, 0, payload) if type == PING && flags & ACK == 0
      end
    end

    private def respond(io : IO, decoder : Hpack, block : IO::Memory, request : Request, stream : Int32) : Nil
      request.headers = decoder.decode(block.to_slice)
      request.target = request.headers.find { |(name, _)| name == ":path" }.try(&.[1]) || "/"
      @request = request
      body = @page.call(request).to_slice
      fields = {"content-type" => "text/html; charset=utf-8", "content-length" => body.size.to_s}
      @alt_svc.try { |alt_svc| fields["alt-svc"] = alt_svc }
      headers = Hpack.encode(200, fields)
      write_frame(io, HEADERS, END_HEADERS, stream, headers)
      body.each_slice(MAX_FRAME).with_index do |chunk, index|
        last = (index + 1) * MAX_FRAME >= body.size
        write_frame(io, DATA, last ? END_STREAM : 0_u8, stream, Bytes.new(chunk.size) { |i| chunk[i] })
      end
      write_frame(io, DATA, END_STREAM, stream, Bytes.empty) if body.empty?
      goaway = Bytes.new(8)
      IO::ByteFormat::BigEndian.encode(stream.to_u32, goaway[0, 4])
      write_frame(io, GOAWAY, 0_u8, 0, goaway)
    end

    private def read_frame(io : IO) : {UInt8, UInt8, Int32, Bytes}
      header = Bytes.new(9)
      io.read_fully(header)
      length = header[0].to_i << 16 | header[1].to_i << 8 | header[2].to_i
      raise Hpack::Error.new("Frame too large") if length > MAX_HEADERS
      id = (IO::ByteFormat::BigEndian.decode(UInt32, header[5, 4]) & 0x7fff_ffff).to_i
      payload = Bytes.new(length)
      io.read_fully(payload)
      {header[3], header[4], id, payload}
    end

    private def write_frame(io : IO, type : UInt8, flags : UInt8, stream : Int32, payload : Bytes) : Nil
      header = Bytes.new(9)
      header[0] = (payload.size >> 16).to_u8
      header[1] = (payload.size >> 8 & 0xff).to_u8
      header[2] = (payload.size & 0xff).to_u8
      header[3] = type
      header[4] = flags
      IO::ByteFormat::BigEndian.encode(stream.to_u32, header[5, 4])
      io.write(header)
      io.write(payload)
      io.flush
    end

    # Replays the bytes read while parsing the ClientHello before reading from the socket.
    private class Replay < IO
      def initialize(@prefix : Bytes, @io : IO)
      end

      def read(slice : Bytes) : Int32
        return @io.read(slice) if @prefix.empty?
        count = Math.min(slice.size, @prefix.size)
        slice.copy_from(@prefix[0, count])
        @prefix += count
        count
      end

      def write(slice : Bytes) : Nil
        @io.write(slice)
      end

      def flush : Nil
        @io.flush
      end

      def close : Nil
        @io.close
      end
    end
  end
end
