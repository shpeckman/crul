class CurlImpersonate::Capture
  # :nodoc:
  # The fingerprint-relevant parts of a TLS ClientHello.
  class Hello
    class Error < Exception
    end

    property legacy_version : UInt16 = 0
    property ciphers = [] of UInt16
    property extensions = [] of UInt16
    property groups = [] of UInt16
    property signature_algorithms = [] of UInt16
    property delegated_credentials = [] of UInt16
    property versions = [] of UInt16
    property alpn = [] of String
    property cert_compression = [] of UInt16
    property key_shares = 0
    property record_size_limit : Int32? = nil
    property trust_anchors : Array(String)? = nil
    property transport_parameters : Bytes? = nil

    HANDSHAKE_RECORD = 22_u8
    CLIENT_HELLO     =  1_u8
    MAX_SIZE         = 1 << 16

    # Reads one ClientHello from *io*. Returns the hello and every byte read, which the TLS
    # server must see again.
    def self.read(io : IO) : {Hello, Bytes}
      raw = IO::Memory.new
      handshake = IO::Memory.new
      until (size = handshake_size(handshake)) && handshake.size >= size
        header = Bytes.new(5)
        io.read_fully(header)
        raw.write(header)
        raise Error.new("Not a TLS handshake") unless header[0] == HANDSHAKE_RECORD
        length = IO::ByteFormat::BigEndian.decode(UInt16, header[3, 2]).to_i
        payload = Bytes.new(length)
        io.read_fully(payload)
        raw.write(payload)
        handshake.write(payload)
        raise Error.new("ClientHello too large") if handshake.size > MAX_SIZE
      end
      {parse(handshake.to_slice[4, size - 4]), raw.to_slice}
    end

    private def self.handshake_size(handshake : IO::Memory) : Int32?
      return nil if handshake.size < 4
      bytes = handshake.to_slice
      raise Error.new("Not a ClientHello") unless bytes[0] == CLIENT_HELLO
      4 + (bytes[1].to_i << 16 | bytes[2].to_i << 8 | bytes[3].to_i)
    end

    # Returns the hello encoded in the ClientHello message *body*.
    def self.parse(body : Bytes) : Hello
      hello = Hello.new
      reader = Reader.new(body)
      hello.legacy_version = reader.u16
      reader.skip(32)
      reader.skip(reader.u8)
      hello.ciphers = reader.vector(2).u16s
      reader.skip(reader.u8)
      extensions = reader.done? ? Reader.new(Bytes.empty) : reader.vector(2)
      until extensions.done?
        type = extensions.u16
        hello.extensions << type
        hello.extension(type, extensions.vector(2))
      end
      hello
    end

    protected def extension(type : UInt16, data : Reader) : Nil
      case type
      when 10                        then @groups = data.vector(2).u16s
      when 13                        then @signature_algorithms = data.vector(2).u16s
      when 16                        then @alpn = data.vector(2).strings
      when 27                        then @cert_compression = data.vector(1).u16s
      when 28                        then @record_size_limit = data.u16.to_i
      when 34                        then @delegated_credentials = data.vector(2).u16s
      when 43                        then @versions = data.vector(1).u16s
      when 51                        then @key_shares = data.vector(2).key_share_groups.count { |group| !Hello.grease?(group) }
      when TRUST_ANCHORS             then @trust_anchors = data.vector(2).trust_anchor_ids
      when QUIC_TRANSPORT_PARAMETERS then @transport_parameters = data.rest
      end
    end

    # TLS Trust Anchor Identifiers (draft-ietf-tls-trust-anchor-ids).
    TRUST_ANCHORS = 0xca34_u16

    QUIC_TRANSPORT_PARAMETERS = 57_u16

    # Returns whether *value* is a GREASE value (RFC 8701).
    def self.grease?(value : UInt16) : Bool
      value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
    end

    private class Reader
      @position = 0

      def initialize(@data : Bytes)
      end

      def done? : Bool
        @position >= @data.size
      end

      def u8 : UInt8
        take(1)[0]
      end

      def u16 : UInt16
        IO::ByteFormat::BigEndian.decode(UInt16, take(2))
      end

      def rest : Bytes
        take(@data.size - @position)
      end

      def skip(count : Int) : Nil
        take(count.to_i)
      end

      # Returns a reader over the vector with a *width*-byte length prefix.
      def vector(width : Int32) : Reader
        size = width == 1 ? u8.to_i : u16.to_i
        Reader.new(take(size))
      end

      def u16s : Array(UInt16)
        values = [] of UInt16
        until done?
          values << u16
        end
        values
      end

      def strings : Array(String)
        values = [] of String
        until done?
          values << String.new(take(u8.to_i))
        end
        values
      end

      # Returns trust anchor IDs, binary relative OIDs, in dotted form.
      def trust_anchor_ids : Array(String)
        ids = [] of String
        until done?
          arcs = [] of UInt64
          arc = 0_u64
          take(u8.to_i).each do |byte|
            arc = (arc << 7) | (byte & 0x7f)
            next if byte & 0x80 != 0
            arcs << arc
            arc = 0_u64
          end
          ids << arcs.join('.')
        end
        ids
      end

      def key_share_groups : Array(UInt16)
        groups = [] of UInt16
        until done?
          groups << u16
          skip(u16)
        end
        groups
      end

      private def take(count : Int32) : Bytes
        raise Error.new("Truncated ClientHello") if @position + count > @data.size
        slice = @data[@position, count]
        @position += count
        slice
      end
    end
  end

  # :nodoc:
  # The fingerprint-relevant parts of the first HTTP request on a connection.
  class Request
    property http_version = "v2"
    property target = "/"
    property settings = [] of {UInt16, UInt32}
    property window_update : UInt32 = 0
    property priority : {Int32, Bool}? = nil
    property headers = [] of {String, String}
  end
end
