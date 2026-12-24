require "spec"
require "http/server"
require "../src/curl_impersonate"

module TestServer
  class_getter address : String = start
  @@hits = Atomic(Int32).new(0)

  def self.url(path : String = "/") : String
    "#{address}#{path}"
  end

  def self.ws_url(path : String = "/ws") : String
    "ws#{address.lchop("http")}#{path}"
  end

  private def self.start : String
    sockets = HTTP::WebSocketHandler.new do |ws, context|
      if context.request.path == "/ws-mute"
        # Delays the reply to a close frame past the client's close timeout.
        ws.on_close { sleep 1.second }
      elsif context.request.path == "/ws-closer"
        # Closes the connection itself when told to.
        ws.on_close { }
        ws.on_message { |message| ws.close(:going_away, "done") if message == "quit" }
      else
        ws.on_close { |code, message| ws.close(code, message) }
      end
      ws.on_message { |message| ws.send("echo:#{message}") } unless context.request.path == "/ws-closer"
      ws.on_binary { |bytes| ws.send(bytes) }
      ws.on_ping { |payload| ws.send("pinged:#{payload}") }
    end
    server = HTTP::Server.new([sockets]) { |context| handle(context) }
    address = server.bind_tcp("127.0.0.1", 0)
    spawn server.listen
    "http://127.0.0.1:#{address.port}"
  end

  private def self.handle(context : HTTP::Server::Context) : Nil
    request = context.request
    response = context.response
    # A proxied request names the absolute URL.
    case URI.parse(request.resource).path
    when "/echo", "/scoped/echo"
      response.content_type = "application/json"
      {
        method:  request.method,
        query:   request.query,
        body:    request.body.try(&.gets_to_end),
        headers: request.headers.to_h.transform_values(&.join(", ")),
      }.to_json(response)
    when "/set-cookie"
      response.cookies << HTTP::Cookie.new("sid", "abc", path: "/")
      response.print "ok"
    when "/scoped/set-cookie"
      response.cookies << HTTP::Cookie.new("scoped", "1", path: "/scoped")
      response.print "ok"
    when "/expire-cookie"
      response.cookies << HTTP::Cookie.new("sid", "", path: "/", expires: Time.unix(0))
      response.print "ok"
    when "/redirect"
      response.redirect("/echo")
    when "/redirect-away"
      # Redirects to the same server under another host name, so a new connection is opened.
      response.redirect("http://localhost:#{request.headers["Host"].split(':').last}/echo")
    when "/chain"
      response.cookies << HTTP::Cookie.new("hop", "1", path: "/")
      response.redirect("/redirect")
    when "/count"
      response.cookies << HTTP::Cookie.new("counted", "1", path: "/")
      response.print @@hits.add(1) + 1
    when "/status"
      response.status_code = request.query_params["code"].to_i
    when "/big"
      response.print "x" * 1_000_000
    when "/latin1"
      response.content_type = "text/plain; charset=iso-8859-1"
      response.write Bytes[0x63, 0x61, 0x66, 0xE9]
    when "/slow"
      sleep 2.seconds
      response.print "late"
    else
      response.status = :not_found
    end
  end
end

# Returns curl options resolving *host* to the comma separated *addresses*, tried in order.
def resolve(host : String, port : Int32, addresses : String)
  {CurlImpersonate::Opt::RESOLVE => ["#{host}:#{port}:#{addresses}"]}
end

# Returns a port of 127.0.0.1 nothing listens on.
def closed_port : Int32
  server = TCPServer.new("127.0.0.1", 0)
  server.local_address.port
ensure
  server.try &.close
end
