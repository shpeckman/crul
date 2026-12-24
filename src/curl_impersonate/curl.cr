require "socket"

module CurlImpersonate
  # A libcurl easy handle: one transfer configured with `#setopt`, run with `#perform`.
  #
  # `Curl` is the low-level layer under `Session`; use it when you need a libcurl option the
  # session does not expose.
  #
  # ```
  # curl = CurlImpersonate::Curl.new
  # curl.setopt(CurlImpersonate::Opt::URL, "https://example.com")
  # curl.impersonate("chrome")
  # body = IO::Memory.new
  # curl.on_body { |bytes| body.write(bytes) }
  # curl.perform
  # curl.getinfo(CurlImpersonate::Info::RESPONSE_CODE) # => 200
  # curl.close
  # ```
  #
  # `#perform` blocks only the calling fiber. The `#on_body` and `#on_header` blocks run on the
  # transfer thread, so they must not block. A handle runs one transfer at a time.
  class Curl
    # Values `#getinfo` returns.
    alias InfoValue = String | Int64 | Float64 | Array(String) | Nil

    private WRITE = LibCurl::DataCallback.new do |pointer, size, count, data|
      data.as(Curl).receive_body(Bytes.new(pointer, size &* count))
    end

    private HEADER = LibCurl::DataCallback.new do |pointer, size, count, data|
      data.as(Curl).receive_header(Bytes.new(pointer, size &* count))
    end

    private READ = LibCurl::DataCallback.new do |pointer, size, count, data|
      data.as(Curl).send_body(Bytes.new(pointer, size &* count))
    end

    private DEBUG = LibCurl::DebugCallback.new do |_handle, type, pointer, size, data|
      data.as(Curl).receive_debug(type, Bytes.new(pointer, size))
    end

    private OPEN_SOCKET = LibCurl::OpenSocketCallback.new do |data, _purpose, address|
      data.as(Curl).open_socket(address)
    end

    private PREREQ = LibCurl::PrereqCallback.new do |data, primary_ip, _local_ip, primary_port, _local_port|
      data.as(Curl).connection_ready(primary_ip, primary_port) ? 0 : 1
    end

    # Kind of message passed to an `#on_debug` block.
    enum DebugType
      Text
      HeaderIn
      HeaderOut
      DataIn
      DataOut
      SslDataIn
      SslDataOut
    end

    @handle : LibCurl::CURL
    @slists = [] of LibCurl::Slist*
    @mime : Multipart::Handle?
    @error_buffer = Bytes.new(256)
    @on_body : (Bytes -> Bool)?
    @on_header : (Bytes ->)?
    @on_debug : (DebugType, Bytes ->)?
    @on_read : (Bytes -> Int32)?
    @on_done : (Code ->)?
    @on_start : (->)?
    @connection_guard : (Socket::IPAddress -> Bool)?
    @guard_reused = false
    # Guard decisions of the current hop; `#connection_ready` ends a hop.
    @refused : Socket::IPAddress?
    @allowed = false
    @callback_error : Exception?
    @closed = false

    # Creates a libcurl easy handle; `#close` releases it.
    def initialize
      @handle = LibCurl.easy_init
      raise Error.new("curl_easy_init failed") if @handle.null?
      install_callbacks
    end

    # Sets libcurl *option* to *value*.
    #
    # *value* must suit the option: `Bool` or `Int` for numeric options, `String` for string
    # options, `Bytes` for blob options and `Opt::POSTFIELDS`, an `Enumerable(String)` for list
    # options such as `Opt::HTTPHEADER`, and `nil` to clear a string or list option. libcurl
    # keeps its own copy of every value. Raises `ArgumentError` when *value* does not suit
    # *option* and `Error` when libcurl rejects it.
    def setopt(option : Opt, value : Bool) : self
      setopt(option, value ? 1 : 0)
    end

    # :ditto:
    def setopt(option : Opt, value : Int) : self
      case option.kind
      when .long?  then check LibCurl.easy_setopt(@handle, option, LibC::Long.new(value)), option
      when .off_t? then check LibCurl.easy_setopt(@handle, option, LibCurl::OffT.new(value)), option
      else              mismatch(option, value)
      end
      self
    end

    # :ditto:
    def setopt(option : Opt, value : String) : self
      case option
      when Opt::POSTFIELDS, Opt::COPYPOSTFIELDS
        setopt(option, value.to_slice)
      else
        mismatch(option, value) unless option.kind.string?
        check LibCurl.easy_setopt(@handle, option, value.check_no_null_byte.to_unsafe), option
      end
      self
    end

    # :ditto:
    def setopt(option : Opt, value : Bytes) : self
      case option
      when Opt::POSTFIELDS, Opt::COPYPOSTFIELDS
        setopt(Opt::POSTFIELDSIZE_LARGE, value.size)
        check LibCurl.easy_setopt(@handle, Opt::COPYPOSTFIELDS, value.to_unsafe), option
      else
        mismatch(option, value) unless option.kind.blob?
        blob = LibCurl::Blob.new(data: value.to_unsafe.as(Void*), len: value.size, flags: LibCurl::BLOB_COPY)
        check LibCurl.easy_setopt(@handle, option, pointerof(blob)), option
      end
      self
    end

    # :ditto:
    def setopt(option : Opt, value : Enumerable(String)) : self
      mismatch(option, value) unless option.kind.slist?
      list = Pointer(LibCurl::Slist).null
      value.each { |item| list = LibCurl.slist_append(list, item.check_no_null_byte) }
      @slists << list unless list.null?
      check LibCurl.easy_setopt(@handle, option, list), option
      self
    end

    # :ditto:
    def setopt(option : Opt, value : Nil) : self
      mismatch(option, value) unless option.kind.string? || option.kind.slist? || option.kind.blob?
      check LibCurl.easy_setopt(@handle, option, Pointer(Void).null), option
      self
    end

    # Returns the transfer information *info* after `#perform`.
    #
    # String infos return `String?`, numeric infos `Int64` or `Float64`, and list infos such as
    # `Info::COOKIELIST` an `Array(String)`. Raises `ArgumentError` for infos that return raw
    # pointers, such as `Info::CERTINFO`.
    def getinfo(info : Info) : InfoValue
      case info.kind
      in .string?
        string = Pointer(LibC::Char).null
        check LibCurl.easy_getinfo(@handle, info, pointerof(string)), info
        string.null? ? nil : String.new(string)
      in .long?
        long = LibC::Long.new(0)
        check LibCurl.easy_getinfo(@handle, info, pointerof(long)), info
        long.to_i64
      in .socket?
        socket = LibCurl::SocketT.new(0)
        check LibCurl.easy_getinfo(@handle, info, pointerof(socket)), info
        socket.to_i64
      in .off_t?
        offset = LibCurl::OffT.new(0)
        check LibCurl.easy_getinfo(@handle, info, pointerof(offset)), info
        offset
      in .double?
        double = 0.0
        check LibCurl.easy_getinfo(@handle, info, pointerof(double)), info
        double
      in .slist?
        list = Pointer(LibCurl::Slist).null
        check LibCurl.easy_getinfo(@handle, info, pointerof(list)), info
        Curl.slist_to_a(list)
      in .pointer?
        raise ArgumentError.new("Info::#{info} returns a pointer, which getinfo does not support")
      end
    end

    # Applies the browser fingerprint of the libcurl-impersonate *target*, such as `"chrome"` or
    # `"safari184"`.
    #
    # With *default_headers* the browser's default request headers are sent as well; headers set
    # through `Opt::HTTPHEADER` replace them by name. Raises `ImpersonateError` for unknown
    # targets.
    def impersonate(target : String, default_headers : Bool = true) : self
      name = Impersonate.resolve(target)
      code = LibCurl.easy_impersonate(@handle, name, default_headers ? 1 : 0)
      raise ImpersonateError.new("Impersonating #{target} is not supported", code) unless code.ok?
      self
    end

    # Calls the block before each new connection with the address to connect to; returning
    # `false` refuses the connection. Used by `Session`, whose connection pool holds only
    # connections its guard allowed, except those libcurl opens itself to a DNS-over-HTTPS
    # server; *reused* also calls the block for connections taken from the pool. `#perform`
    # shares a process-wide pool, where a handle may reuse a connection the guard never saw.
    protected def guard_connections(*, reused : Bool = false, &block : Socket::IPAddress -> Bool) : self
      check_open
      @connection_guard = block
      @guard_reused = reused
      LibCurl.easy_setopt(@handle, Opt::OPENSOCKETFUNCTION, OPEN_SOCKET)
      LibCurl.easy_setopt(@handle, Opt::OPENSOCKETDATA, self.as(Void*))
      LibCurl.easy_setopt(@handle, Opt::PREREQFUNCTION, PREREQ)
      LibCurl.easy_setopt(@handle, Opt::PREREQDATA, self.as(Void*))
      self
    end

    # Calls the block with each chunk of the response body.
    def on_body(&block : Bytes ->) : self
      @on_body = ->(bytes : Bytes) { block.call(bytes); true }
      self
    end

    # Calls the block with each raw response header line, including the status line and the
    # empty line that ends each header block.
    def on_header(&block : Bytes ->) : self
      @on_header = block
      self
    end

    # Enables verbose output and calls the block with each debug message: informational text,
    # headers sent and received, and body and TLS data.
    def on_debug(&block : DebugType, Bytes ->) : self
      check_open
      @on_debug = block
      LibCurl.easy_setopt(@handle, Opt::DEBUGFUNCTION, DEBUG)
      LibCurl.easy_setopt(@handle, Opt::DEBUGDATA, self.as(Void*))
      setopt(Opt::VERBOSE, true)
    end

    # Runs the transfer and returns when it is complete.
    #
    # Raises the `Error` subclass that matches the libcurl result code, such as `TimeoutError`
    # or `DNSError`, and re-raises any exception raised in an `#on_body` or `#on_header` block.
    def perform : Nil
      perform(Driver.default)
    end

    # Resets every option to its default while keeping connections and caches.
    def reset : self
      check_open
      LibCurl.easy_reset(@handle)
      release_resources
      @on_body = @on_header = @on_read = nil
      @on_debug = nil
      @on_done = @on_start = nil
      @connection_guard = nil
      clear_transfer_state
      install_callbacks
      self
    end

    # Frees the handle. Further calls raise `Error`.
    def close : Nil
      return if @closed
      @closed = true
      LibCurl.easy_cleanup(@handle)
      release_resources
      @on_body = @on_header = @on_read = nil
      @on_debug = nil
      @on_done = @on_start = nil
      @connection_guard = nil
    end

    def closed? : Bool
      @closed
    end

    # :nodoc:
    def finalize
      close
    end

    # Returns the libcurl version string, such as `"libcurl/8.23.0-IMPERSONATE BoringSSL ..."`.
    def self.version : String
      String.new(LibCurl.version)
    end

    protected def self.slist_to_a(list : LibCurl::Slist*) : Array(String)
      items = [] of String
      node = list
      until node.null?
        items << String.new(node.value.data)
        node = node.value.next
      end
      LibCurl.slist_free_all(list)
      items
    end

    protected getter handle : LibCurl::CURL

    protected def perform(driver : Driver) : Nil
      check_open
      prepare_transfer
      finish_transfer driver.perform(self)
    end

    # Clears per-transfer state before the handle goes to the driver.
    protected def prepare_transfer : Nil
      clear_transfer_state
      @error_buffer[0] = 0_u8
    end

    # Raises the error of a completed transfer, if any.
    protected def finish_transfer(code : Code) : Nil
      error_for(code).try { |error| raise error }
    end

    protected def error_message : String
      String.new(@error_buffer.to_unsafe)
    end

    protected def error_for(code : Code) : Exception?
      return @callback_error if @callback_error
      return if code.ok?
      if (address = @refused) && !@allowed && code.couldnt_connect?
        return blocked(address, code)
      end
      Error.from(code, error_message)
    end

    # The block returns false to pause the transfer until `#unpause`.
    protected def on_body_chunk(&@on_body : Bytes -> Bool) : Nil
    end

    # The block fills the buffer and returns the byte count, 0 at the end, or -1 to pause.
    protected def on_read(&@on_read : Bytes -> Int32) : Nil
    end

    # The block runs on the transfer thread when the transfer completes.
    protected def on_done(&@on_done : Code ->) : Nil
    end

    # The block runs on the transfer thread before the transfer starts.
    protected def on_start(&@on_start : ->) : Nil
    end

    # Runs the start hook; returns `false` when it failed and the transfer must not run.
    protected def start : Bool
      @on_start.try &.call
      true
    rescue ex
      @callback_error = ex
      false
    end

    protected def done(code : Code) : Nil
      @on_done.try &.call(code)
    rescue ex
      @callback_error ||= ex
    end

    protected def mime=(mime : Multipart::Handle) : Nil
      @mime.try &.free
      @mime = mime
      check LibCurl.easy_setopt(@handle, Opt::MIMEPOST, mime.to_unsafe), Opt::MIMEPOST
    end

    # Must run on the thread that drives the transfer.
    protected def unpause : Nil
      LibCurl.easy_pause(@handle, LibCurl::PAUSE_CONT) unless @closed
    end

    protected def receive_body(bytes : Bytes) : LibC::SizeT
      if on_body = @on_body
        return LibC::SizeT.new(LibCurl::WRITEFUNC_PAUSE) unless on_body.call(bytes)
      end
      LibC::SizeT.new(bytes.size)
    rescue ex
      @callback_error = ex
      LibC::SizeT.new(0)
    end

    protected def receive_header(bytes : Bytes) : LibC::SizeT
      @on_header.try &.call(bytes)
      LibC::SizeT.new(bytes.size)
    rescue ex
      @callback_error = ex
      LibC::SizeT.new(0)
    end

    protected def receive_debug(type : LibC::Int, bytes : Bytes) : LibC::Int
      DebugType.from_value?(type).try { |kind| @on_debug.try &.call(kind, bytes) }
      0
    rescue ex
      @callback_error ||= ex
      0
    end

    protected def open_socket(address : LibCurl::Sockaddr*) : LibCurl::SocketT
      return LibCurl::SocketT.new(LibCurl::SOCKET_BAD) if @callback_error
      family = address.value.family
      if (guard = @connection_guard) && (family == LibC::AF_INET || family == LibC::AF_INET6)
        ip = Socket::IPAddress.from(address.value.addr.to_unsafe.as(LibC::Sockaddr*), address.value.addrlen)
        unless guard.call(ip)
          @refused = ip
          return LibCurl::SocketT.new(LibCurl::SOCKET_BAD)
        end
        @allowed = true
      end
      LibC.socket(address.value.family, address.value.socktype | LibC::SOCK_CLOEXEC, address.value.protocol)
    rescue ex
      @callback_error ||= ex
      LibCurl::SocketT.new(LibCurl::SOCKET_BAD)
    end

    # Called once per hop, when its connection is established or reused and before its request
    # is sent; `false` aborts the transfer.
    protected def connection_ready(primary_ip : LibC::Char*, primary_port : LibC::Int) : Bool
      return false if @callback_error
      if @guard_reused && !@allowed && (guard = @connection_guard) && !primary_ip.null? && primary_ip.value != 0
        ip = Socket::IPAddress.new(String.new(primary_ip), primary_port)
        unless guard.call(ip)
          @callback_error = blocked(ip, Code::COULDNT_CONNECT)
          return false
        end
      end
      @refused = nil
      @allowed = false
      true
    rescue ex
      @callback_error ||= ex
      false
    end

    private def blocked(address : Socket::IPAddress, code : Code) : BlockedAddressError
      BlockedAddressError.new("Refused to connect to #{address.address}: blocked by the connection guard", code, address: address)
    end

    private def clear_transfer_state : Nil
      @callback_error = nil
      @refused = nil
      @allowed = false
    end

    protected def send_body(buffer : Bytes) : LibC::SizeT
      count = @on_read.try(&.call(buffer)) || 0
      count < 0 ? LibC::SizeT.new(LibCurl::READFUNC_PAUSE) : LibC::SizeT.new(count)
    rescue ex
      @callback_error = ex
      LibC::SizeT.new(LibCurl::READFUNC_ABORT)
    end

    private def install_callbacks : Nil
      data = self.as(Void*)
      LibCurl.easy_setopt(@handle, Opt::WRITEFUNCTION, WRITE)
      LibCurl.easy_setopt(@handle, Opt::WRITEDATA, data)
      LibCurl.easy_setopt(@handle, Opt::HEADERFUNCTION, HEADER)
      LibCurl.easy_setopt(@handle, Opt::HEADERDATA, data)
      LibCurl.easy_setopt(@handle, Opt::READFUNCTION, READ)
      LibCurl.easy_setopt(@handle, Opt::READDATA, data)
      LibCurl.easy_setopt(@handle, Opt::ERRORBUFFER, @error_buffer.to_unsafe)
      LibCurl.easy_setopt(@handle, Opt::NOSIGNAL, LibC::Long.new(1))
    end

    private def release_resources : Nil
      @slists.each { |list| LibCurl.slist_free_all(list) }
      @slists.clear
      @mime.try &.free
      @mime = nil
    end

    private def check_open : Nil
      raise Error.new("Curl handle is closed") if @closed
    end

    private def check(code : Code, option : Opt | Info) : Nil
      action = option.is_a?(Opt) ? "setopt #{option}" : "getinfo #{option}"
      raise Error.from(code, error_message, action) unless code.ok?
    end

    private def mismatch(option : Opt, value) : NoReturn
      raise ArgumentError.new("Opt::#{option} takes a #{option.kind.to_s.downcase} value, not #{value.class}")
    end
  end
end
