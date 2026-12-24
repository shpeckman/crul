# WebSockets

`Session#websocket` opens a WebSocket with the session's fingerprint, cookies and options:

```crystal
ws = session.websocket("wss://echo.example.com")
ws.on_open { ws.send("hello") }
ws.on_message do |message|
  puts message
  ws.close
end
ws.on_binary { |bytes| puts bytes.size }
ws.on_close { |code, reason| puts code }
ws.on_error { |error| puts error.message }
ws.run
```

`WebSocket#run` calls `on_open`, then dispatches messages until the connection closes; on failure it calls `on_error` before raising. Handlers run on the fiber that calls `run`; call `close` from a handler or another fiber to stop it. `#send`, `#send_json`, `#ping`, `#pong` and `#close` may be called from any fiber. libcurl answers pings automatically; `on_ping` and `on_pong` see them.

## Receiving without handlers

```crystal
ws = session.websocket("wss://echo.example.com", max_message_size: 1024 * 1024)
ws.send_json({op: "subscribe", channel: "prices"})
while message = ws.receive(timeout: 10.seconds) # String, Bytes, or nil once closed
  puts message
end
```

`#receive` raises `WebSocketTimeout` when no message arrives in time; control frames received meanwhile go to their handlers. Read with either `#run` or `#receive`, from one fiber at a time.

## Limits and closing

A message larger than `max_message_size` (4 MiB by default) closes the connection with `CloseCode::MessageTooBig` and raises `WebSocketError`.

`WebSocket#close` waits up to five seconds for the peer's close frame; messages arriving in the meantime are dropped. `#close_code` and `#close_reason` then hold what the peer sent: `CloseCode::NoStatusReceived` for a close frame without status, `CloseCode::AbnormalClosure` when the connection ended without a close frame. `#close_code` is `nil` while the connection is open. The reason is cut to 123 bytes on a character boundary; a code that may not be sent, such as `NoStatusReceived`, `AbnormalClosure` or one outside 1000-4999, is sent as `CloseCode::InternalServerError`.

`WebSocket#terminate` drops the connection at once without a close handshake; `#close_code` becomes `CloseCode::AbnormalClosure` unless the peer's close frame already arrived.

By default a close frame from the peer is answered at once. With `autoclose: false` it is not; the connection stays half-closed until `#close` sends the reply:

```crystal
ws = session.websocket(url, autoclose: false, receive_retry: CurlImpersonate::Retry.new(3, delay: 300.milliseconds, backoff: :exponential))
```

`receive_retry` (a `Retry` or a retry count) receives again after a failed receive instead of closing the connection, waiting as the `retry:` option does.

## Errors

- `WebSocketError`: the handshake failed, or a message exceeded `max_message_size`. After a failed handshake `#cause` holds the reason, such as `BlockedAddressError` or `TimeoutError`; `max_time` limits the handshake.
- `WebSocketClosed`: `send` after close, or the peer dropped the connection without a close frame.
- `WebSocketTimeout`: `receive(timeout:)` got no message in time.

Each `WebSocket` owns a background thread; close it when done.
