module CurlImpersonate
  # :nodoc:
  # Response body of a streamed transfer: the transfer thread pushes chunks, the reading fiber
  # pulls them. A full buffer pauses the transfer until the reader catches up.
  class BodyStream < IO
    private CAPACITY = 64

    @chunks = Channel(Bytes).new(CAPACITY)
    @paused = Atomic(Bool).new(false)
    @buffer = Bytes.empty
    @error : Exception?
    @closed = false

    def initialize(@curl : Curl, @driver : Driver, @done : Channel(Code), @upload : UploadStream?)
    end

    # Transfer thread: queues *bytes*; returns `false` when the transfer must pause.
    def push(bytes : Bytes) : Bool
      @paused.set(true)
      select
      when @chunks.send(bytes.dup)
        @paused.set(false)
        true
      else
        false
      end
    end

    # Transfer thread: ends the stream with the transfer's error, if any.
    def finish(error : Exception?) : Nil
      @error = error
      @chunks.close
    end

    def read(slice : Bytes) : Int32
      check_open
      while @buffer.empty?
        chunk = @chunks.receive?
        unless chunk
          if error = @error
            @error = nil
            raise error
          end
          return 0
        end
        @buffer = chunk
        resume if @paused.swap(false)
      end
      count = Math.min(slice.size, @buffer.size)
      slice.copy_from(@buffer.to_unsafe, count)
      @buffer += count
      count
    end

    def write(slice : Bytes) : Nil
      raise IO::Error.new("Response body is read-only")
    end

    def close : Nil
      return if @closed
      @closed = true
      @driver.cancel(@curl)
      @done.receive
      @upload.try &.close
      @curl.close
    end

    def closed? : Bool
      @closed
    end

    private def resume : Nil
      curl = @curl
      @driver.post { curl.unpause }
    rescue Error
    end
  end

  # :nodoc:
  # Request body read from an `IO` by a feeder fiber and handed to the transfer thread. An empty
  # buffer pauses the transfer until the feeder catches up.
  class UploadStream
    private CAPACITY   =     16
    private CHUNK_SIZE = 65_536

    @chunks = Channel(Bytes).new(CAPACITY)
    @paused = Atomic(Bool).new(false)
    @buffer = Bytes.empty
    @error : Exception?

    def initialize(@io : IO, @curl : Curl, @driver : Driver)
      spawn feed
    end

    # Transfer thread: fills *buffer*; returns the byte count, 0 at the end or -1 to pause.
    def fill(buffer : Bytes) : Int32
      if @buffer.empty?
        @paused.set(true)
        select
        when chunk = @chunks.receive?
          @paused.set(false)
          unless chunk
            error = @error
            raise error if error
            return 0
          end
          @buffer = chunk
        else
          return -1
        end
      end
      count = Math.min(buffer.size, @buffer.size)
      buffer.copy_from(@buffer.to_unsafe, count)
      @buffer += count
      count
    end

    def close : Nil
      @chunks.close
    end

    private def feed : Nil
      loop do
        chunk = Bytes.new(CHUNK_SIZE)
        count = @io.read(chunk)
        break if count == 0
        @chunks.send(chunk[0, count])
        resume
      end
      @chunks.close
      resume
    rescue Channel::ClosedError
    rescue ex
      @error = ex
      @chunks.close
      resume
    end

    private def resume : Nil
      return unless @paused.swap(false)
      curl = @curl
      @driver.post { curl.unpause }
    rescue Error
    end
  end
end
