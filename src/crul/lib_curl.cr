module Crul
  # :nodoc:
  # Bindings to the libcurl-impersonate shared library that `scripts/install.sh` puts in ext/.
  # The shared library hides its BoringSSL symbols, so it coexists with Crystal's OpenSSL.
  # `CRUL_RPATH` sets where a packaged program looks for the library, such as `$ORIGIN/../lib/crul`.
  @[Link(ldflags: "-L#{__DIR__}/../../ext -lcurl-impersonate -Wl,-rpath,\"${CRUL_RPATH:-#{__DIR__}/../../ext}\"")]
  lib LibCurl
    alias CURL = Void*
    alias CURLM = Void*
    alias CURLSH = Void*
    alias Mime = Void*
    alias MimePart = Void*
    alias OffT = Int64
    alias SocketT = LibC::Int

    GLOBAL_ALL = 3

    WRITEFUNC_PAUSE = 0x10000001_u64
    READFUNC_ABORT  = 0x10000000_u64
    READFUNC_PAUSE  = 0x10000001_u64
    SEEKFUNC_OK     =              0
    SEEKFUNC_FAIL   =              1
    PAUSE_CONT      =              0
    BLOB_COPY       =          1_u32
    MSG_DONE        =              1
    WAIT_POLLIN     =     0x0001_i16
    WAIT_POLLOUT    =     0x0004_i16
    SOCKET_BAD      =             -1

    SHOPT_SHARE      = 1
    SHOPT_LOCKFUNC   = 3
    SHOPT_UNLOCKFUNC = 4
    SHOPT_USERDATA   = 5

    LOCK_DATA_COOKIE      = 2
    LOCK_DATA_DNS         = 3
    LOCK_DATA_SSL_SESSION = 4
    LOCK_DATA_CONNECT     = 5
    LOCK_DATA_LAST        = 9

    MULTI_MAX_TOTAL_CONNECTIONS = 13

    struct Slist
      data : LibC::Char*
      next : Slist*
    end

    struct Blob
      data : Void*
      len : LibC::SizeT
      flags : LibC::UInt
    end

    struct WaitFd
      fd : SocketT
      events : LibC::Short
      revents : LibC::Short
    end

    union MsgData
      whatever : Void*
      result : Code
    end

    struct Msg
      msg : LibC::Int
      easy_handle : CURL
      data : MsgData
    end

    struct WsFrame
      age : LibC::Int
      flags : LibC::Int
      offset : OffT
      bytesleft : OffT
      len : LibC::SizeT
    end

    # `struct curl_sockaddr`; libcurl's storage holds a whole `sockaddr_in6`.
    struct Sockaddr
      family : LibC::Int
      socktype : LibC::Int
      protocol : LibC::Int
      addrlen : LibC::UInt
      addr : UInt8[28]
    end

    alias DataCallback = (UInt8*, LibC::SizeT, LibC::SizeT, Void*) -> LibC::SizeT
    alias OpenSocketCallback = (Void*, LibC::Int, Sockaddr*) -> SocketT
    alias PrereqCallback = (Void*, LibC::Char*, LibC::Char*, LibC::Int, LibC::Int) -> LibC::Int
    alias DebugCallback = (CURL, LibC::Int, UInt8*, LibC::SizeT, Void*) -> LibC::Int
    alias SeekCallback = (Void*, OffT, LibC::Int) -> LibC::Int
    alias LockCallback = (CURL, LibC::Int, LibC::Int, Void*) -> Void
    alias UnlockCallback = (CURL, LibC::Int, Void*) -> Void

    fun global_init = curl_global_init(flags : LibC::Long) : Code
    fun version = curl_version : LibC::Char*

    fun easy_init = curl_easy_init : CURL
    fun easy_cleanup = curl_easy_cleanup(curl : CURL) : Void
    fun easy_reset = curl_easy_reset(curl : CURL) : Void
    fun easy_setopt = curl_easy_setopt(curl : CURL, option : Opt, ...) : Code
    fun easy_getinfo = curl_easy_getinfo(curl : CURL, info : Info, ...) : Code
    fun easy_perform = curl_easy_perform(curl : CURL) : Code
    fun easy_pause = curl_easy_pause(curl : CURL, bitmask : LibC::Int) : Code
    fun easy_strerror = curl_easy_strerror(code : Code) : LibC::Char*
    fun easy_upkeep = curl_easy_upkeep(curl : CURL) : Code
    fun easy_impersonate = curl_easy_impersonate(curl : CURL, target : LibC::Char*, default_headers : LibC::Int) : Code

    fun slist_append = curl_slist_append(list : Slist*, string : LibC::Char*) : Slist*
    fun slist_free_all = curl_slist_free_all(list : Slist*) : Void

    fun multi_init = curl_multi_init : CURLM
    fun multi_add_handle = curl_multi_add_handle(multi : CURLM, curl : CURL) : MultiCode
    fun multi_remove_handle = curl_multi_remove_handle(multi : CURLM, curl : CURL) : MultiCode
    fun multi_perform = curl_multi_perform(multi : CURLM, running : LibC::Int*) : MultiCode
    fun multi_poll = curl_multi_poll(multi : CURLM, extra_fds : WaitFd*, extra_nfds : LibC::UInt, timeout_ms : LibC::Int, numfds : LibC::Int*) : MultiCode
    fun multi_setopt = curl_multi_setopt(multi : CURLM, option : LibC::Int, ...) : MultiCode
    fun multi_wakeup = curl_multi_wakeup(multi : CURLM) : MultiCode
    fun multi_info_read = curl_multi_info_read(multi : CURLM, msgs_in_queue : LibC::Int*) : Msg*
    fun multi_cleanup = curl_multi_cleanup(multi : CURLM) : MultiCode
    fun multi_strerror = curl_multi_strerror(code : MultiCode) : LibC::Char*

    fun share_init = curl_share_init : CURLSH
    fun share_setopt = curl_share_setopt(share : CURLSH, option : LibC::Int, ...) : LibC::Int
    fun share_cleanup = curl_share_cleanup(share : CURLSH) : LibC::Int

    fun ws_recv = curl_ws_recv(curl : CURL, buffer : Void*, buflen : LibC::SizeT, recv : LibC::SizeT*, meta : WsFrame**) : Code
    fun ws_send = curl_ws_send(curl : CURL, buffer : Void*, buflen : LibC::SizeT, sent : LibC::SizeT*, fragsize : OffT, flags : LibC::UInt) : Code

    fun mime_init = curl_mime_init(curl : CURL) : Mime
    fun mime_free = curl_mime_free(mime : Mime) : Void
    fun mime_addpart = curl_mime_addpart(mime : Mime) : MimePart
    fun mime_name = curl_mime_name(part : MimePart, name : LibC::Char*) : Code
    fun mime_data = curl_mime_data(part : MimePart, data : UInt8*, size : LibC::SizeT) : Code
    fun mime_type = curl_mime_type(part : MimePart, type : LibC::Char*) : Code
    fun mime_filename = curl_mime_filename(part : MimePart, filename : LibC::Char*) : Code
    fun mime_filedata = curl_mime_filedata(part : MimePart, path : LibC::Char*) : Code
  end

  # :nodoc:
  lib LibPoll
    POLLIN  = 0x001_i16
    POLLOUT = 0x004_i16

    struct Pollfd
      fd : LibC::Int
      events : LibC::Short
      revents : LibC::Short
    end

    fun poll(fds : Pollfd*, nfds : LibC::ULong, timeout : LibC::Int) : LibC::Int
  end

  LibCurl.global_init(LibCurl::GLOBAL_ALL)
end
