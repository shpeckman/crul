module CurlImpersonate
  # :nodoc:
  # Runs transfers of a libcurl multi handle on a dedicated thread.
  #
  # Every libcurl call on a handle in flight, and every call on the share handle, happens on
  # that thread: other fibers post closures with `#post`/`#exec` and wait on channels. This
  # keeps libcurl single-threaded per multi handle, so the share needs no lock callbacks.
  class Driver
    # Upper bound for one `curl_multi_poll`; `#post` wakes the thread earlier.
    private POLL_TIMEOUT_MS = 1000

    @@default : Driver?
    @@default_lock = Mutex.new

    # Returns the process-wide driver for `Curl#perform`, without a cookie share.
    def self.default : Driver
      @@default || @@default_lock.synchronize { @@default ||= new(share: false) }
    end

    @multi : LibCurl::CURLM
    @share : LibCurl::CURLSH
    @cookie_handle : Curl?
    @upkeep_handle : Curl?
    @commands = Deque(->).new
    @lock = Mutex.new
    @transfers = {} of LibCurl::CURL => {Curl, Channel(Code)}
    @closed = false
    @context : Fiber::ExecutionContext::Isolated

    # With *share*, the handles of this driver share one DNS cache and TLS session cache.
    # *max_connections* limits the connections open at once; further transfers wait.
    def initialize(share : Bool, max_connections : Int32? = nil)
      @multi = LibCurl.multi_init
      max_connections.try { |count| LibCurl.multi_setopt(@multi, LibCurl::MULTI_MAX_TOTAL_CONNECTIONS, LibC::Long.new(count)) }
      @share = share ? Driver.create_share : LibCurl::CURLSH.null
      @context = Fiber::ExecutionContext::Isolated.new("curl_impersonate") { run }
    end

    # Runs *curl* to completion and returns its result code; blocks the calling fiber only.
    def perform(curl : Curl) : Code
      start(curl).receive
    end

    # Adds *curl* to the multi handle; *done* receives the result code.
    def start(curl : Curl, done : Channel(Code) = Channel(Code).new(1)) : Channel(Code)
      post { add(curl, done) }
      done
    end

    # Stops *curl* if it is in flight; its result becomes `Code::ABORTED_BY_CALLBACK`.
    def cancel(curl : Curl) : Nil
      post do
        if transfer = @transfers.delete(curl.handle)
          LibCurl.multi_remove_handle(@multi, curl.handle)
          finish(*transfer, Code::ABORTED_BY_CALLBACK)
        end
      end
    rescue Error
    end

    # Runs the block on the transfer thread and returns its value, re-raising its exception.
    def exec(&block : -> T) : T forall T
      result = Channel(T | Exception).new(1)
      post do
        value = begin
          block.call
        rescue ex
          ex
        end
        result.send(value)
      end
      value = result.receive
      value.is_a?(Exception) ? raise value : value
    end

    # Queues the block for the transfer thread and wakes it.
    def post(&block : ->) : Nil
      @lock.synchronize do
        raise Error.new("Session is closed") if @closed
        @commands << block
      end
      LibCurl.multi_wakeup(@multi)
    end

    # Returns the handle whose cookie engine holds the session's cookies; transfer thread only.
    def cookie_handle : Curl
      @cookie_handle ||= Curl.new.tap(&.setopt(Opt::COOKIEFILE, ""))
    end

    # Keeps the idle connections of the share alive; a no-op without a share.
    def upkeep : Nil
      return if @share.null?
      exec do
        handle = @upkeep_handle ||= Curl.new.tap { |curl| LibCurl.easy_setopt(curl.handle, Opt::SHARE, @share) }
        code = LibCurl.easy_upkeep(handle.handle)
        raise Error.from(code, action: "upkeep") unless code.ok?
      end
    end

    # Aborts transfers in flight, stops the thread and frees the handles.
    def close : Nil
      @lock.synchronize do
        return if @closed
        @closed = true
      end
      LibCurl.multi_wakeup(@multi)
      @context.wait
    end

    protected def self.create_share : LibCurl::CURLSH
      share = LibCurl.share_init
      {LibCurl::LOCK_DATA_DNS, LibCurl::LOCK_DATA_SSL_SESSION, LibCurl::LOCK_DATA_CONNECT}.each do |data|
        LibCurl.share_setopt(share, LibCurl::SHOPT_SHARE, data)
      end
      share
    end

    private def run : Nil
      running = 0
      loop do
        run_commands
        break if closed?
        LibCurl.multi_perform(@multi, pointerof(running))
        collect_results
        LibCurl.multi_poll(@multi, nil, 0, POLL_TIMEOUT_MS, nil)
      end
      shutdown
    end

    private def closed? : Bool
      @lock.synchronize { @closed }
    end

    private def run_commands : Nil
      while command = @lock.synchronize { @commands.shift? }
        command.call
      end
    end

    private def add(curl : Curl, done : Channel(Code)) : Nil
      return finish(curl, done, Code::FAILED_INIT, shared: false) unless curl.start
      LibCurl.easy_setopt(curl.handle, Opt::SHARE, @share) unless @share.null?
      code = LibCurl.multi_add_handle(@multi, curl.handle)
      if code.ok?
        @transfers[curl.handle] = {curl, done}
      else
        finish(curl, done, Code::FAILED_INIT)
      end
    end

    private def collect_results : Nil
      queued = 0
      until (message = LibCurl.multi_info_read(@multi, pointerof(queued))).null?
        next unless message.value.msg == LibCurl::MSG_DONE
        handle = message.value.easy_handle
        code = message.value.data.result
        if transfer = @transfers.delete(handle)
          LibCurl.multi_remove_handle(@multi, handle)
          finish(*transfer, code)
        end
      end
    end

    private def finish(curl : Curl, done : Channel(Code), code : Code, shared : Bool = true) : Nil
      LibCurl.easy_setopt(curl.handle, Opt::SHARE, Pointer(Void).null) if shared && !@share.null?
      curl.done(code)
      done.send(code)
    end

    private def shutdown : Nil
      @lock.synchronize { @commands.clear }
      @transfers.each_value do |curl, done|
        LibCurl.multi_remove_handle(@multi, curl.handle)
        finish(curl, done, Code::ABORTED_BY_CALLBACK)
      end
      @transfers.clear
      @cookie_handle.try &.close
      @upkeep_handle.try &.close
      LibCurl.multi_cleanup(@multi)
      LibCurl.share_cleanup(@share) unless @share.null?
    end
  end
end
