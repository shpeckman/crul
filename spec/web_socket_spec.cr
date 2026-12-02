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
    end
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
