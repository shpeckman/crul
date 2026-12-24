require "./spec_helper"

describe CurlImpersonate::WebSocket do
  it "exchanges text and binary messages" do
    CurlImpersonate::Session.open(impersonate: "chrome") do |session|
      ws = session.websocket(TestServer.ws_url)
      received = [] of String
      ws.on_message do |message|
        received << message
        ws.close if message == "echo:bye"
      end
      ws.on_binary { |bytes| received << "binary:#{bytes.size}" }
      ws.send("hi")
      ws.send(Bytes.new(100_000))
      ws.send("bye")
      ws.run
      received.should eq ["echo:hi", "binary:100000", "echo:bye"]
      ws.closed?.should be_true
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::NormalClosure
    end
  end

  it "waits for the peer's close frame" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url)
      ws.close_code.should be_nil
      ws.close(:going_away, "bye")
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::GoingAway
      ws.close_reason.should eq "bye"
    end
  end

  it "replaces close codes that may not be sent and truncates the reason on a character boundary" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url)
      ws.close(CurlImpersonate::WebSocket::CloseCode::NoStatusReceived, "é" * 70)
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::InternalServerError
      ws.close_reason.should eq "é" * 61
    end
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url)
      ws.close(70_000)
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::InternalServerError
    end
  end

  it "reports an abnormal closure when the peer does not answer the close" do
    timeout = CurlImpersonate::WebSocket.close_timeout
    CurlImpersonate::WebSocket.close_timeout = 200.milliseconds
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url("/ws-mute"))
      elapsed = Time.measure { ws.close }
      elapsed.should be < 900.milliseconds
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::AbnormalClosure
    end
  ensure
    CurlImpersonate::WebSocket.close_timeout = timeout if timeout
  end

  it "raises when sending on a closed connection" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url)
      ws.close
      ws.close
      expect_raises(CurlImpersonate::WebSocketClosed) { ws.send("late") }
    end
  end

  it "raises when the handshake fails" do
    CurlImpersonate::Session.open do |session|
      expect_raises(CurlImpersonate::WebSocketError) { session.websocket("ws://127.0.0.1:1/") }
    end
  end

  it "limits the handshake with max_time" do
    server = TCPServer.new("127.0.0.1", 0)
    clients = [] of TCPSocket
    spawn { while client = server.accept?
      clients << client
    end }
    CurlImpersonate::Session.open do |session|
      elapsed = Time.measure do
        error = expect_raises(CurlImpersonate::WebSocketError) do
          session.websocket("ws://127.0.0.1:#{server.local_address.port}/", max_time: 0.3.seconds)
        end
        error.cause.should be_a(CurlImpersonate::TimeoutError)
      end
      elapsed.should be_close(0.3.seconds, 0.5.seconds)
    end
  ensure
    server.try &.close
    clients.try &.each(&.close)
  end

  it "fails the handshake at once when max_time is negative" do
    CurlImpersonate::Session.open do |session|
      error = expect_raises(CurlImpersonate::WebSocketError) { session.websocket(TestServer.ws_url, max_time: -1.second) }
      error.cause.should be_a(CurlImpersonate::TimeoutError)
    end
  end

  it "keeps working after max_time once open" do
    CurlImpersonate::Session.open do |session|
      socket = session.websocket(TestServer.ws_url, max_time: 0.5.seconds)
      sleep 0.7.seconds
      socket.send("late")
      socket.receive(timeout: 5.seconds).should eq("echo:late")
      socket.close
    end
  end

  it "reports the address its session's guard refused" do
    CurlImpersonate::Session.open(guard: ->(_address : Socket::IPAddress) { false }) do |session|
      error = expect_raises(CurlImpersonate::WebSocketError, "Refused to connect to 127.0.0.1") do
        session.websocket(TestServer.ws_url)
      end
      error.cause.should be_a(CurlImpersonate::BlockedAddressError)
    end
  end

  it "fails the handshake when its session's guard raised" do
    port = URI.parse(TestServer.address).port.not_nil!
    guard = ->(address : Socket::IPAddress) { address.address == "127.0.0.2" ? raise("guard failed") : true }
    CurlImpersonate::Session.open(guard: guard) do |session|
      error = expect_raises(CurlImpersonate::WebSocketError, "guard failed") do
        session.websocket("ws://ws-raising.test:#{port}/ws", curl_options: resolve("ws-raising.test", port, "127.0.0.2,127.0.0.1"))
      end
      error.cause.try(&.message).should eq("guard failed")
    end
  end
end

describe "CurlImpersonate::WebSocket messages" do
  it "receives messages one at a time" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url)
      ws.send("hi")
      ws.receive.should eq "echo:hi"
      ws.send(Bytes[1, 2, 3])
      ws.receive.should eq Bytes[1, 2, 3]
      ws.send_json({"a" => 1})
      ws.receive(timeout: 5.seconds).should eq %(echo:{"a":1})
      expect_raises(CurlImpersonate::WebSocketTimeout) { ws.receive(timeout: 100.milliseconds) }
      ws.close
      ws.receive.should be_nil
    end
  end

  it "calls on_open when run starts" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url)
      received = [] of String
      ws.on_open { ws.send("first") }
      ws.on_message do |message|
        received << message
        ws.close
      end
      ws.run
      received.should eq ["echo:first"]
    end
  end

  it "closes the connection when a message exceeds max_message_size" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url, max_message_size: 8)
      errors = [] of Exception
      ws.on_error { |error| errors << error }
      ws.send("too long for the limit")
      expect_raises(CurlImpersonate::WebSocketError, /max_message_size/) { ws.run }
      errors.size.should eq 1
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::MessageTooBig
    end
  end
end

describe "CurlImpersonate::WebSocket closing" do
  it "answers the peer's close frame by default" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url("/ws-closer"))
      ws.send("quit")
      ws.receive(5.seconds).should be_nil
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::GoingAway
      ws.close_reason.should eq "done"
      ws.close
    end
  end

  it "leaves the peer's close frame unanswered with autoclose false" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url("/ws-closer"), autoclose: false)
      ws.send("quit")
      ws.receive(5.seconds).should be_nil
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::GoingAway
      ws.close
      ws.closed?.should be_true
    end
  end

  it "terminates without the close handshake" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url("/ws-mute"))
      elapsed = Time.measure { ws.terminate }
      elapsed.should be < 500.milliseconds
      ws.closed?.should be_true
      ws.close_code.should eq CurlImpersonate::WebSocket::CloseCode::AbnormalClosure
      ws.terminate
      expect_raises(CurlImpersonate::WebSocketClosed) { ws.send("late") }
    end
  end

  it "stops run when terminated from a handler" do
    CurlImpersonate::Session.open do |session|
      ws = session.websocket(TestServer.ws_url, receive_retry: 2)
      ws.on_message { ws.terminate }
      ws.send("hi")
      ws.run
      ws.closed?.should be_true
    end
  end
end
