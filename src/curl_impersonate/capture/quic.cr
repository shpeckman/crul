require "json"

class CurlImpersonate::Capture
  # :nodoc:
  # One HTTP/3 connection reported by the `quic-capture` helper (tools/quic-capture).
  class QuicConnection
    include JSON::Serializable

    getter path : String
    getter client_hello : String
    getter dcid_length : Int32
    getter scid_length : Int32
    getter packet_number : Int64
    @settings : Array({UInt64, UInt64})?
    getter headers : Array({String, String})

    # Returns the HTTP/3 SETTINGS in wire order.
    def settings : Array({UInt64, UInt64})
      @settings || [] of {UInt64, UInt64}
    end

    # Returns the ClientHello of the connection's QUIC handshake.
    def hello : Hello
      Hello.parse(client_hello.hexbytes[4..])
    end
  end

  # :nodoc:
  # Runs the `quic-capture` helper and collects the connections it reports.
  class Quic
    EXECUTABLE = "quic-capture"

    # Starts the helper on UDP *bind*:*port* with the certificate and key files.
    #
    # Raises `ArgumentError` when the helper is not on PATH, `Error` when it fails to start.
    def initialize(bind : String, port : Int32, certificate : String, key : String, &@on_connection : QuicConnection ->)
      executable = Process.find_executable(EXECUTABLE) ||
                   raise ArgumentError.new("HTTP/3 capture requires #{EXECUTABLE} on PATH (build it from the shard's tools/quic-capture)")
      @process = Process.new(executable, ["-listen", "#{bind}:#{port}", "-cert", certificate, "-key", key],
        output: Process::Redirect::Pipe, error: Process::Redirect::Inherit)
      unless @process.output.gets == "ready"
        close
        raise Error.new("#{EXECUTABLE} failed to start")
      end
      spawn read_loop
    end

    def close : Nil
      @process.terminate rescue nil
      @process.wait rescue nil
    end

    private def read_loop : Nil
      while line = @process.output.gets
        begin
          @on_connection.call(QuicConnection.from_json(line))
        rescue JSON::ParseException
        end
      end
    rescue IO::Error
    end
  end
end
