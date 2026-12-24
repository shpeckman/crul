require "http/web_socket"

module CurlImpersonate
  # A WebSocket connection opened with `Session#websocket`, with the TLS and HTTP fingerprint of
  # its session.
  #
  # The API follows `HTTP::WebSocket`: register handlers, then call `#run` to dispatch incoming
  # messages until the connection closes.
  #
  # ```
  # ws = session.websocket("wss://echo.example.com")
  # ws.on_open { ws.send("hello") }
  # ws.on_message do |message|
  #   puts message
  #   ws.close
  # end
  # ws.run
  # ```
  #
  # Alternatively, `#receive` returns one message at a time:
  #
  # ```
  # ws.send_json({"subscribe" => "ticker"})
  # while message = ws.receive(timeout: 10.seconds)
  #   puts message
  # end
  # ```
  #
  # Read with either `#run` or `#receive`, from one fiber at a time. Each connection runs on its
  # own thread; `#send`, `#ping`, `#pong` and `#close` may be called from any fiber.
  class WebSocket
    alias CloseCode = HTTP::WebSocket::CloseCode

    private TEXT   =  1
    private BINARY =  2
    private CONT   =  4
    private CLOSE  =  8
    private PING   = 16
    private PONG   = 64

    private CONTROL           = CLOSE | PING | PONG
    private MAX_FRAME         = 65_536
    private INBOX_CAPACITY    =    256
    private MAX_CLOSE_MESSAGE =    123
    private HANDSHAKE_POLL_MS =   1000

    private record Frame, flags : Int32, data : Bytes

    # :nodoc:
    # How long `#close` waits for the peer's close frame.
    class_property close_timeout : Time::Span = 5.seconds

    @on_open : (->)?
    @on_error : (Exception ->)?
    @on_message : (String ->)?
    @on_binary : (Bytes ->)?
    @on_ping : (String ->)?
    @on_pong : (String ->)?
    @on_close : (CloseCode, String ->)?

    # Shared between the connection thread and the calling fibers.
    @lock = Mutex.new
    @inbox = Deque(Frame).new
    @doorbell = Channel(Nil).new(1)
    @reader_blocked = false
    @finished = false
    @error : Exception?
    @commands = Deque(->).new
    @stopped = false
    @opened = Channel(Exception?).new(1)
    @close_code : CloseCode?
    @close_reason : String?
    @cookie_changes = [] of String

    # Connection thread only.
    @sends = Deque(Sender).new
    @message = IO::Memory.new
    @control = IO::Memory.new
    @buffer = Bytes.new(MAX_FRAME)
    @closing = false
    @close_sent = false
    @close_received = false
    @close_deadline : Time::Instant?
    @terminated = false
    @failures = 0
    @retry_at : Time::Instant?
    @wake_read : Int32
    @wake_write : Int32
    @multi : LibCurl::CURLM
    @context : Fiber::ExecutionContext::Isolated

    # The handshake fails once *deadline* passes.
    protected def initialize(@curl : Curl, @max_message_size : Int32, @autoclose : Bool, @retry : Retry?, deadline : Time::Instant? = nil)
      @curl.setopt(Opt::CONNECT_ONLY, 2)
      @curl.setopt(Opt::TCP_NODELAY, true)
      pipe = StaticArray(LibC::Int, 2).new(0)
      raise WebSocketError.new("Failed to create wakeup pipe") unless LibC.pipe2(pipe, LibC::O_CLOEXEC | LibC::O_NONBLOCK) == 0
      @wake_read, @wake_write = pipe[0], pipe[1]
      @multi = LibCurl.multi_init
      if @multi.null?
        LibC.close(@wake_read)
        LibC.close(@wake_write)
        raise WebSocketError.new("Failed to initialize curl multi handle")
      end
      @curl.prepare_transfer
      @context = Fiber::ExecutionContext::Isolated.new("curl_impersonate-ws") { serve(deadline) }
      if error = @opened.receive
        @context.wait
        raise error
      end
    end

    # Calls the block when `#run` starts, before it dispatches messages.
    def on_open(&@on_open : ->) : Nil
    end

    # Calls the block with the error that ends the connection, before `#run` or `#receive`
    # raises it.
    def on_error(&@on_error : Exception ->) : Nil
    end

    # Calls the block with each text message.
    def on_message(&@on_message : String ->) : Nil
    end

    # Calls the block with each binary message.
    def on_binary(&@on_binary : Bytes ->) : Nil
    end

    # Calls the block with the payload of each ping; libcurl answers pings itself.
    def on_ping(&@on_ping : String ->) : Nil
    end

    # Calls the block with the payload of each pong.
    def on_pong(&@on_pong : String ->) : Nil
    end

    # Calls the block with the close code and reason when the peer closes the connection.
    def on_close(&@on_close : CloseCode, String ->) : Nil
    end

    # Sends a text message.
    #
    # Returns once the message is written to the socket. Raises `WebSocketClosed` when the
    # connection is closed.
    def send(message : String) : Nil
      transmit(message.to_slice, TEXT)
    end

    # Sends a binary message.
    #
    # :ditto:
    def send(message : Bytes) : Nil
      transmit(message, BINARY)
    end

    # Sends *value* serialized with `#to_json` as a text message.
    #
    # :ditto:
    def send_json(value) : Nil
      send(value.to_json)
    end

    # Sends a ping with *message* as payload.
    def ping(message : String = "") : Nil
      transmit(message.to_slice, PING)
    end

    # Sends an unsolicited pong with *message* as payload.
    def pong(message : String = "") : Nil
      transmit(message.to_slice, PONG)
    end

    # Dispatches incoming messages to the handlers until the peer's close frame arrives or the
    # connection ends.
    #
    # Raises `WebSocketError` when the connection fails or a message exceeds the
    # `max_message_size` of `Session#websocket`, and `WebSocketClosed` when the peer drops the
    # connection without a close frame.
    def run : Nil
      @on_open.try &.call
      while frame = next_frame(nil)
        dispatch(frame)
        break if frame.flags & CLOSE != 0
      end
      raise_failure
    end

    # Returns the next message, a `String` for text and `Bytes` for binary, or `nil` once the
    # peer's close frame arrives or the connection is closed.
    #
    # Pings, pongs and the close frame go to their handlers meanwhile. Raises
    # `WebSocketTimeout` when no message arrives within *timeout*, and the errors of `#run`.
    def receive(timeout : Time::Span? = nil) : String | Bytes | Nil
      deadline = timeout.try { |span| Time.instant + span }
      while frame = next_frame(deadline)
        flags = frame.flags
        if flags & CONTROL != 0
          dispatch(frame)
          return if flags & CLOSE != 0
        elsif flags & BINARY != 0
          return frame.data
        else
          return String.new(frame.data)
        end
      end
      raise_failure
      nil
    end

    # Sends a close frame with *code* and *message*, waits up to five seconds for the peer's
    # close frame and closes the connection.
    #
    # *message* is truncated to at most 123 bytes without splitting a character. A *code* that
    # may not be sent (such as `CloseCode::NoStatusReceived`, `CloseCode::AbnormalClosure` or
    # a value outside 1000-4999) is replaced by `CloseCode::InternalServerError`. Does nothing
    # when the connection is already closed.
    def close(code : CloseCode | Int = CloseCode::NormalClosure, message : String = "") : Nil
      sender = Sender.new(WebSocket.close_payload(code, message), CLOSE)
      begin
        post do
          @sends << sender
          @closing = true
        end
      rescue WebSocketClosed
        return
      end
      sender.reply.receive
      @context.wait
    end

    # Drops the connection at once, without the close handshake.
    #
    # `#close_code` becomes `CloseCode::AbnormalClosure` unless the peer's close frame already
    # arrived. Does nothing when the connection is already closed.
    def terminate : Nil
      post { @terminated = true }
    rescue WebSocketClosed
    else
      @context.wait
    end

    def closed? : Bool
      @lock.synchronize { @stopped }
    end

    # Returns the close code sent by the peer, or `CloseCode::AbnormalClosure` when the
    # connection ended without one; `nil` while the connection is open.
    def close_code : CloseCode?
      @lock.synchronize { @close_code }
    end

    # Returns the close reason sent by the peer; `nil` while the connection is open.
    def close_reason : String?
      @lock.synchronize { @close_reason }
    end

    # Returns the cookie changes of the handshake, as `Info::COOKIECHANGES` reports them.
    protected def cookie_changes : Array(String)
      @lock.synchronize { @cookie_changes }
    end

    private def raise_failure : Nil
      error = @lock.synchronize { @error.tap { @error = nil } }
      return unless error
      @on_error.try &.call(error)
      raise error
    end

    private def transmit(payload : Bytes, flags : Int32) : Nil
      sender = Sender.new(payload, flags)
      post { @sends << sender }
      sender.reply.receive.try { |error| raise error }
    end

    private def post(&command : ->) : Nil
      @lock.synchronize do
        raise WebSocketClosed.new("WebSocket is closed") if @stopped
        @commands << command
      end
      wake
    end

    private def wake : Nil
      byte = 1_u8
      LibC.write(@wake_write, pointerof(byte), 1)
    end

    # Returns the next frame, or `nil` when the connection has ended; raises
    # `WebSocketTimeout` when *deadline* passes first.
    private def next_frame(deadline : Time::Instant?) : Frame?
      loop do
        frame, finished, resume = @lock.synchronize do
          head = @inbox.shift?
          unblock = @reader_blocked && @inbox.size < INBOX_CAPACITY // 2
          @reader_blocked = false if unblock
          {head, @finished, unblock}
        end
        wake if resume
        return frame if frame
        return if finished
        if deadline
          remaining = deadline - Time.instant
          raise WebSocketTimeout.new("No WebSocket message received in time") unless remaining.positive?
          select
          when @doorbell.receive
          when timeout(remaining)
          end
        else
          @doorbell.receive
        end
      end
    end

    private def dispatch(frame : Frame) : Nil
      data = frame.data
      flags = frame.flags
      if flags & CLOSE != 0
        code, reason = WebSocket.close_status(data)
        @on_close.try &.call(code, reason)
      elsif flags & PING != 0
        @on_ping.try &.call(String.new(data))
      elsif flags & PONG != 0
        @on_pong.try &.call(String.new(data))
      elsif flags & BINARY != 0
        @on_binary.try &.call(data)
      else
        @on_message.try &.call(String.new(data))
      end
    end

    # Connection thread: performs the handshake, then moves frames until the connection ends.
    private def serve(deadline : Time::Instant?) : Nil
      error = open(deadline)
      @opened.send(error)
      return if error
      socket = @curl.getinfo(Info::ACTIVESOCKET).as(Int64).to_i32
      loop do
        run_commands
        break if @terminated
        flush_sends
        break if closed_cleanly?
        receive_frames if readable?
        break if closed_cleanly? || @lock.synchronize { @finished }
        timeout = close_wait_ms
        break if timeout == 0
        wait(socket, retry_wait_ms(timeout))
      end
    rescue ex
      @lock.synchronize { @error ||= ex }
    ensure
      shutdown
    end

    # Performs the handshake and returns the error that prevented it.
    private def open(deadline : Time::Instant?) : Exception?
      if cause = @curl.error_for(handshake(deadline))
        return WebSocketError.new("WebSocket handshake failed: #{cause.message}", cause.as?(Error).try(&.code), cause)
      end
      changes = @curl.getinfo(Info::COOKIECHANGES).as(Array(String)) rescue [] of String
      @lock.synchronize { @cookie_changes = changes }
      nil
    rescue ex
      ex
    end

    # Drives the handshake on a multi handle of its own: libcurl applies no TIMEOUT_MS to
    # CONNECT_ONLY transfers once connected. The curl handle stays in the multi handle until
    # `#shutdown`, as removing it closes the connection.
    private def handshake(deadline : Time::Instant?) : Code
      return Code::OPERATION_TIMEDOUT if deadline && Time.instant >= deadline
      return Code::FAILED_INIT unless LibCurl.multi_add_handle(@multi, @curl.handle).ok?
      loop do
        running = 0
        return Code::FAILED_INIT unless LibCurl.multi_perform(@multi, pointerof(running)).ok?
        queued = 0
        until (message = LibCurl.multi_info_read(@multi, pointerof(queued))).null?
          return message.value.data.result if message.value.msg == LibCurl::MSG_DONE
        end
        timeout = HANDSHAKE_POLL_MS
        if deadline
          remaining = (deadline - Time.instant).total_milliseconds.ceil.to_i64
          return Code::OPERATION_TIMEDOUT if remaining <= 0
          timeout = Math.min(remaining, HANDSHAKE_POLL_MS.to_i64).to_i32
        end
        LibCurl.multi_poll(@multi, nil, 0, timeout, nil)
      end
    end

    private def run_commands : Nil
      while command = @lock.synchronize { @commands.shift? }
        command.call
      end
    end

    private def flush_sends : Nil
      while sender = @sends.first?
        return unless sender.advance(self)
        @sends.shift
        start_close_wait if sender.close?
        sender.reply.send(nil)
      end
    end

    private def start_close_wait : Nil
      @close_sent = true
      @close_deadline = Time.instant + WebSocket.close_timeout
    end

    private def closed_cleanly? : Bool
      @close_sent && @close_received
    end

    # Frames are read while the inbox has room, and always while closing so that the peer's
    # close frame is seen even when `#close` is called from a handler; never while a failed
    # receive waits for its retry.
    private def readable? : Bool
      if retry_at = @retry_at
        return false if Time.instant < retry_at
        @retry_at = nil
      end
      @closing || !@lock.synchronize { @reader_blocked }
    end

    # Shortens the poll *timeout* to the pending receive retry.
    private def retry_wait_ms(timeout : Int32) : Int32
      retry_at = @retry_at
      return timeout unless retry_at
      remaining = (retry_at - Time.instant).total_milliseconds.ceil.to_i.clamp(0, Int32::MAX)
      timeout < 0 ? remaining : Math.min(timeout, remaining)
    end

    # Milliseconds left to wait for the peer's close frame, or -1 when not closing.
    private def close_wait_ms : Int32
      deadline = @close_deadline
      return -1 unless deadline
      (deadline - Time.instant).total_milliseconds.ceil.to_i.clamp(0, Int32::MAX)
    end

    private def receive_frames : Nil
      loop do
        received = LibC::SizeT.new(0)
        meta = Pointer(LibCurl::WsFrame).null
        code = LibCurl.ws_recv(@curl.handle, @buffer, @buffer.size, pointerof(received), pointerof(meta))
        return if transient?(code)
        if code.got_nothing?
          finish(@close_sent || @close_received ? nil : WebSocketClosed.new("Connection closed by peer", code))
          return
        end
        return if retry_receive?(code)
        raise Error.from(code, @curl.error_message, "receive WebSocket frame") unless code.ok?
        @failures = 0
        frame = meta.value
        flags = frame.flags.to_i32
        chunk = @buffer[0, received]
        if flags & CONTROL != 0
          @control.write(chunk)
          next unless frame.bytesleft == 0
          data = @control.to_slice.dup
          @control.clear
          next if @closing && flags & CLOSE == 0
        else
          # Data arriving after our close frame is dropped.
          next if @closing
          if @message.size + chunk.size > @max_message_size
            reject_message
            next
          end
          @message.write(chunk)
          next unless frame.bytesleft == 0 && flags & CONT == 0
          data = @message.to_slice.dup
          @message.clear
        end
        return if deliver(Frame.new(flags, data))
      end
    end

    # Schedules another receive after a failed one while the `Retry` of `Session#websocket`
    # allows it.
    private def retry_receive?(code : Code) : Bool
      retry = @retry
      return false unless retry && code.recv_error? && @failures < retry.count
      @failures += 1
      @retry_at = Time.instant + retry.wait_before(@failures)
      true
    end

    # Drops the message being received and closes the connection with `MessageTooBig`.
    private def reject_message : Nil
      @message.clear
      @lock.synchronize do
        @error ||= WebSocketError.new("Message exceeds max_message_size of #{@max_message_size} bytes")
      end
      @sends << Sender.new(WebSocket.close_payload(CloseCode::MessageTooBig, "Message too big"), CLOSE)
      @closing = true
    end

    # Queues *frame* for `#run`; returns `true` when reading must stop.
    private def deliver(frame : Frame) : Bool
      if frame.flags & CLOSE != 0
        @sends << Sender.new(frame.data[0, Math.min(frame.data.size, 2)], CLOSE) if @autoclose && !@closing
        @closing = true
        @close_received = true
        code, reason = WebSocket.close_status(frame.data)
        @lock.synchronize do
          @close_code = code
          @close_reason = reason
        end
      end
      blocked = @lock.synchronize do
        @inbox << frame
        @reader_blocked = @inbox.size >= INBOX_CAPACITY
      end
      ring
      blocked || @closing
    end

    private def finish(error : Exception?) : Nil
      @lock.synchronize do
        @error ||= error
        @finished = true
      end
      ring
    end

    private def ring : Nil
      select
      when @doorbell.send(nil)
      else
      end
    end

    private def wait(socket : Int32, timeout : Int32) : Nil
      events = 0_i16
      events |= LibPoll::POLLIN if readable?
      events |= LibPoll::POLLOUT unless @sends.empty?
      fds = uninitialized LibPoll::Pollfd[2]
      fds[0] = LibPoll::Pollfd.new(fd: socket, events: events, revents: 0)
      fds[1] = LibPoll::Pollfd.new(fd: @wake_read, events: LibPoll::POLLIN, revents: 0)
      LibPoll.poll(fds.to_unsafe, 2, timeout)
      drain = uninitialized UInt8[64]
      while LibC.read(@wake_read, drain.to_unsafe, drain.size) > 0
      end
    end

    private def shutdown : Nil
      @lock.synchronize do
        @stopped = true
        unless @close_code
          @close_code = CloseCode::AbnormalClosure
          @close_reason = ""
        end
      end
      run_commands
      closed = WebSocketClosed.new("WebSocket is closed")
      @sends.each &.reply.send(closed)
      @sends.clear
      finish(nil)
      LibCurl.multi_remove_handle(@multi, @curl.handle)
      @curl.close
      LibCurl.multi_cleanup(@multi)
      LibC.close(@wake_read)
      LibC.close(@wake_write)
    end

    protected def transient?(code : Code) : Bool
      return true if code.again?
      return false unless code.recv_error? || code.send_error?
      message = @curl.error_message
      message.includes?("temporarily unavailable") || message.includes?("would block")
    end

    protected def handle : LibCurl::CURL
      @curl.handle
    end

    # Returns the payload of a close frame with *code* and *message*, truncated to fit.
    protected def self.close_payload(code : CloseCode | Int, message : String) : Bytes
      status = code.to_i
      # RFC 6455 section 7.4: 1004-1006, 1015 and the unassigned ranges must not be sent.
      status = CloseCode::InternalServerError.value unless sendable?(status)
      payload = IO::Memory.new
      payload.write_bytes(status.to_u16, IO::ByteFormat::BigEndian)
      payload.write(message.to_slice[0, utf8_prefix(message, MAX_CLOSE_MESSAGE)])
      payload.to_slice
    end

    private def self.sendable?(status : Int) : Bool
      (1000..1003).includes?(status) || (1007..1014).includes?(status) || (3000..4999).includes?(status)
    end

    # Returns the byte size of the longest prefix of *text* that fits in *limit* bytes without
    # splitting a character.
    private def self.utf8_prefix(text : String, limit : Int32) : Int32
      return text.bytesize if text.bytesize <= limit
      size = limit
      while size > 0 && text.byte_at(size) & 0xC0 == 0x80
        size -= 1
      end
      size
    end

    # Returns the code and reason of a close frame payload.
    protected def self.close_status(data : Bytes) : {CloseCode, String}
      return {CloseCode::NoStatusReceived, ""} if data.size < 2
      {CloseCode.new(IO::ByteFormat::BigEndian.decode(UInt16, data[0, 2]).to_i32), String.new(data[2..])}
    end

    # One outgoing message, split into frames of at most `MAX_FRAME` bytes.
    private class Sender
      getter reply = Channel(Exception?).new(1)
      @offset = 0
      @frame_end = 0
      @frame_flags = 0
      @started = false

      def initialize(@data : Bytes, @flags : Int32)
      end

      def close? : Bool
        @flags & CLOSE != 0
      end

      # Sends what the socket accepts; returns `true` when the message is complete.
      def advance(socket : WebSocket) : Bool
        loop do
          if @offset == @frame_end
            return true if @started && @offset == @data.size
            if @data.size - @offset > MAX_FRAME
              @frame_end = @offset + MAX_FRAME
              @frame_flags = (@flags & ~CONT) | CONT
            else
              @frame_end = @data.size
              @frame_flags = @flags
            end
          end
          @started = true
          chunk = @data[@offset, @frame_end - @offset]
          sent = LibC::SizeT.new(0)
          code = LibCurl.ws_send(socket.handle, chunk, chunk.size, pointerof(sent), 0, @frame_flags)
          return false if socket.transient?(code)
          raise Error.from(code, nil, "send WebSocket frame") unless code.ok?
          return true if chunk.empty?
          return false if sent == 0
          @offset += sent
        end
      end
    end
  end
end
