require "./hpack_tables"

class CurlImpersonate::Capture
  # :nodoc:
  # Decodes HPACK header blocks (RFC 7541) and encodes the few literals the capture server sends.
  class Hpack
    class Error < Exception
    end

    # Huffman decoding tree: node `i` has children `TREE[2i]` and `TREE[2i + 1]`; a negative
    # child is a leaf holding `-(byte + 1)`.
    private TREE = build_tree

    @dynamic = Deque({String, String}).new
    @size = 0
    @max_size = 4096

    # Returns the header fields of *block*, in order.
    def decode(block : Bytes) : Array({String, String})
      headers = [] of {String, String}
      reader = Reader.new(block)
      until reader.done?
        byte = reader.peek
        if byte & 0x80 != 0
          headers << entry(reader.integer(7))
        elsif byte & 0xc0 == 0x40
          field = literal(reader, 6)
          add(field)
          headers << field
        elsif byte & 0xe0 == 0x20
          resize(reader.integer(5))
        else
          headers << literal(reader, 4)
        end
      end
      headers
    end

    # Returns a header block holding *status* and the *headers* as literals without indexing.
    def self.encode(status : Int32, headers : Hash(String, String)) : Bytes
      io = IO::Memory.new
      literal(io, ":status", status.to_s)
      headers.each { |name, value| literal(io, name, value) }
      io.to_slice
    end

    private def self.literal(io : IO, name : String, value : String) : Nil
      io.write_byte(0_u8)
      {name, value}.each do |string|
        write_integer(io, string.bytesize, 7, 0_u8)
        io << string
      end
    end

    private def self.write_integer(io : IO, value : Int32, prefix : Int32, flags : UInt8) : Nil
      limit = (1 << prefix) - 1
      if value < limit
        io.write_byte(flags | value.to_u8)
        return
      end
      io.write_byte(flags | limit.to_u8)
      value -= limit
      while value >= 128
        io.write_byte((value % 128 + 128).to_u8)
        value //= 128
      end
      io.write_byte(value.to_u8)
    end

    private def literal(reader : Reader, prefix : Int32) : {String, String}
      index = reader.integer(prefix)
      name = index == 0 ? string(reader) : entry(index)[0]
      {name, string(reader)}
    end

    private def string(reader : Reader) : String
      huffman = reader.peek & 0x80 != 0
      data = reader.bytes(reader.integer(7))
      huffman ? Hpack.huffman(data) : String.new(data)
    end

    private def entry(index : Int32) : {String, String}
      raise Error.new("Header index 0") if index == 0
      return HpackTables::STATIC[index - 1] if index <= HpackTables::STATIC.size
      @dynamic[index - HpackTables::STATIC.size - 1]? || raise Error.new("Header index #{index} out of range")
    end

    private def add(field : {String, String}) : Nil
      @dynamic.unshift(field)
      @size += field_size(field)
      evict
    end

    private def resize(size : Int32) : Nil
      @max_size = size
      evict
    end

    private def evict : Nil
      while @size > @max_size && (field = @dynamic.pop?)
        @size -= field_size(field)
      end
    end

    private def field_size(field : {String, String}) : Int32
      field[0].bytesize + field[1].bytesize + 32
    end

    # Returns the Huffman-decoded string of *data*.
    def self.huffman(data : Bytes) : String
      String.build(data.size * 8 // 5) do |io|
        node = 0
        bits = 0
        data.each do |byte|
          7.downto(0) do |shift|
            child = TREE[node * 2 + ((byte >> shift) & 1)]
            bits += 1
            if child < 0
              io.write_byte((-child - 1).to_u8)
              node = 0
              bits = 0
            elsif child == 0
              raise Error.new("Invalid Huffman code")
            else
              node = child
            end
          end
        end
        raise Error.new("Invalid Huffman padding") if bits > 7
      end
    end

    private def self.build_tree : Array(Int32)
      tree = [0, 0]
      256.times do |symbol|
        code = HpackTables::HUFFMAN_CODES[symbol]
        length = HpackTables::HUFFMAN_LENGTHS[symbol].to_i
        node = 0
        (length - 1).downto(0) do |shift|
          slot = node * 2 + ((code >> shift) & 1)
          if shift == 0
            tree[slot] = -(symbol + 1)
          else
            if tree[slot] == 0
              tree << 0 << 0
              tree[slot] = tree.size // 2 - 1
            end
            node = tree[slot]
          end
        end
      end
      tree
    end

    private class Reader
      @position = 0

      def initialize(@data : Bytes)
      end

      def done? : Bool
        @position >= @data.size
      end

      def peek : UInt8
        @data[@position]? || raise Error.new("Truncated header block")
      end

      def integer(prefix : Int32) : Int32
        limit = (1 << prefix) - 1
        value = (next_byte & limit).to_i
        return value if value < limit
        shift = 0
        loop do
          byte = next_byte
          value += (byte & 0x7f).to_i << shift
          return value if byte & 0x80 == 0
          shift += 7
          raise Error.new("Header integer overflow") if shift > 28
        end
      end

      def bytes(count : Int32) : Bytes
        raise Error.new("Truncated header block") if @position + count > @data.size
        slice = @data[@position, count]
        @position += count
        slice
      end

      private def next_byte : UInt8
        byte = peek
        @position += 1
        byte
      end
    end
  end
end
