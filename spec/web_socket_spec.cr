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
end
