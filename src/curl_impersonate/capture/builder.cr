class CurlImpersonate::Capture
  # :nodoc:
  # Turns captured ClientHellos and an HTTP request into a `Fingerprint`.
  module Builder
    # Signature algorithms libcurl-impersonate (BoringSSL) can send; others are skipped.
    SIGNATURE_ALGORITHMS = {
      0x0201 => "rsa_pkcs1_sha1",
      0x0203 => "ecdsa_sha1",
      0x0401 => "rsa_pkcs1_sha256",
      0x0403 => "ecdsa_secp256r1_sha256",
      0x0501 => "rsa_pkcs1_sha384",
      0x0503 => "ecdsa_secp384r1_sha384",
      0x0601 => "rsa_pkcs1_sha512",
      0x0603 => "ecdsa_secp521r1_sha512",
      0x0804 => "rsa_pss_rsae_sha256",
      0x0805 => "rsa_pss_rsae_sha384",
      0x0806 => "rsa_pss_rsae_sha512",
      0x0807 => "ed25519",
      0x0420 => "rsa_pkcs1_sha256_legacy",
      0x0904 => "mldsa44",
      0x0905 => "mldsa65",
      0x0906 => "mldsa87",
    }

    CERT_COMPRESSION = {1 => "zlib", 2 => "brotli", 3 => "zstd"}

    VERSIONS = {0x0301 => "1.0", 0x0302 => "1.1", 0x0303 => "1.2", 0x0304 => "1.3"}

    PSEUDO_HEADERS = {":method" => 'm', ":authority" => 'a', ":scheme" => 's', ":path" => 'p'}

    # Headers that describe one request rather than the client.
    SKIPPED_HEADERS = {"host", "cookie", "content-length", "content-type", "connection"}

    ALPS     =  17513_u16
    ALPS_NEW =  17613_u16
    ECH      = 0xfe0d_u16
    PADDING  =     21_u16

    # Extensions libcurl-impersonate rejects in an extension order (pre_shared_key, 41, is
    # added by session resumption itself).
    UNSUPPORTED_EXTENSIONS = {1_u16, 15_u16, 17_u16, 22_u16, 24_u16, 41_u16, 48_u16, 49_u16, 50_u16}

    # Returns the fingerprint of *hellos* (one per connection, at least one) and *request*,
    # with a warning for each value the fingerprint cannot express.
    def self.build(hellos : Array(Hello), request : Request) : {Fingerprint, Array(String)}
      warnings = [] of String
      hello = hellos.first
      fingerprint = Fingerprint.new
      fingerprint = tls(fingerprint, hello, warnings)
      fingerprint.tls_permute_extensions = hellos.map { |each| order(each) }.uniq.size > 1
      fingerprint = http(fingerprint, request)
      {describe(fingerprint), warnings}
    end

    # `Fingerprint` is a struct: these helpers return the updated copy.
    private def self.tls(fingerprint : Fingerprint, hello : Hello, warnings : Array(String)) : Fingerprint
      fingerprint.tls_grease = hello.ciphers.any? { |cipher| Hello.grease?(cipher) }
      fingerprint.tls_ciphers = names(hello.ciphers, Fingerprints::CIPHERS, "cipher", warnings)
      fingerprint.tls_extension_order = order(hello, warnings)
      fingerprint.tls_supported_groups = names(hello.groups, Fingerprints::CURVES, "group", warnings)
      fingerprint.tls_signature_hashes = names(hello.signature_algorithms, SIGNATURE_ALGORITHMS, "signature algorithm", warnings)
      fingerprint.tls_delegated_credentials = names(hello.delegated_credentials, SIGNATURE_ALGORITHMS, "signature algorithm", warnings)
      fingerprint.tls_cert_compression = names(hello.cert_compression, CERT_COMPRESSION, "certificate compression", warnings)
      fingerprint.tls_version = min_version(hello)
      fingerprint.tls_trust_anchors = hello.trust_anchors
      fingerprint.tls_alpn = hello.extensions.includes?(16)
      fingerprint.tls_alps = hello.extensions.includes?(ALPS) || hello.extensions.includes?(ALPS_NEW)
      fingerprint.tls_use_new_alps_codepoint = hello.extensions.includes?(ALPS_NEW)
      fingerprint.tls_session_ticket = hello.extensions.includes?(35)
      fingerprint.tls_signed_cert_timestamps = hello.extensions.includes?(18)
      fingerprint.tls_ech = hello.extensions.includes?(ECH) ? "grease" : nil
      fingerprint.tls_record_size_limit = hello.record_size_limit
      fingerprint.tls_key_shares_limit = hello.key_shares if hello.key_shares > 0
      fingerprint
    end

    private def self.http(fingerprint : Fingerprint, request : Request) : Fingerprint
      fingerprint.http_version = request.http_version
      fingerprint.http2_settings = request.settings.join(';') { |(id, value)| "#{id}:#{value}" }
      fingerprint.http2_window_update = request.window_update.to_i32
      if priority = request.priority
        fingerprint.http2_stream_weight, exclusive = priority
        fingerprint.http2_stream_exclusive = exclusive ? 1 : 0
      else
        fingerprint.http2_no_priority = request.http_version == "v2"
      end
      fingerprint.http2_pseudo_headers_order = request.headers.compact_map { |(name, _)| PSEUDO_HEADERS[name]? }.join
      headers = request.headers.reject(&.[0].starts_with?(':'))
      fingerprint.header_order = headers.join(',', &.[0])
      fingerprint.headers = headers.each_with_object({} of String => String) do |(name, value), hash|
        hash[name] = value.gsub("HeadlessChrome", "Chrome") unless SKIPPED_HEADERS.includes?(name.downcase)
      end
      fingerprint
    end

    # Fills client, version and OS from the User-Agent header.
    private def self.describe(fingerprint : Fingerprint) : Fingerprint
      agent = fingerprint.headers.find { |name, _| name.compare("user-agent", case_insensitive: true) == 0 }.try(&.[1]) || return fingerprint
      fingerprint.client, fingerprint.client_version = client(agent)
      fingerprint.os = case agent
                       when /Android/     then "android"
                       when /iPhone|iPad/ then "ios"
                       when /Windows/     then "windows"
                       when /Macintosh/   then "macos"
                       when /Linux|X11/   then "linux"
                       else                    ""
                       end
      fingerprint
    end

    private def self.client(agent : String) : {String, String}
      case agent
      when %r{Edg[A-Z]?/(\d+)}          then {"edge", $1}
      when %r{OPR/(\d+)}                then {"opera", $1}
      when %r{Firefox/(\d+)}            then {"firefox", $1}
      when %r{Chrome/(\d+)}             then {"chrome", $1}
      when %r{Version/([\d.]+).*Safari} then {"safari", $1}
      when %r{okhttp/([\d.]+)}i         then {"okhttp", $1}
      when %r{^([\w-]+)/([\d.]+)}       then {$1.downcase, $2}
      else                                   {"", ""}
      end
    end

    # QUIC transport parameters whose value curl-impersonate generates per connection.
    QUIC_INITIAL_SCID   =   0x0f_u64
    QUIC_INITIAL_RTT    = 0x3127_u64
    QUIC_VERSION_INFO   = {0x11_u64, 0xff73db_u64}
    QUIC_GOOGLE_VERSION = 0x4752_u64
    QUIC_GREASE_TP_BASE =     27_u64
    QUIC_GREASE_TP_STEP =     31_u64
    HTTP3_GREASE_BASE   =   0x21_u64
    HTTP3_GREASE_STEP   =   0x1f_u64

    # Returns *fingerprint* with the HTTP/3 fields of *connections* (at least one), the first
    # with a path without query giving the HTTP part.
    def self.http3(fingerprint : Fingerprint, connections : Array(QuicConnection), warnings : Array(String)) : Fingerprint
      connection = connections.find { |each| !each.path.includes?('?') } || connections.first
      hello = connection.hello
      fingerprint.http3_tls_extension_order = order(hello)
      fingerprint.http3_tls_supported_groups = names(hello.groups, Fingerprints::CURVES, "group", warnings)
      fingerprint.quic_transport_parameters = transport_parameters(hello.transport_parameters || Bytes.empty)
      fingerprint.quic_cid_length = cid_length(connection, warnings)
      numbers = connections.map(&.packet_number).uniq
      fingerprint.quic_initial_packet_number = numbers.size == 1 ? numbers.first.to_i32 : -1
      fingerprint.http3_settings = connection.settings.join(';') do |(id, value)|
        http3_grease?(id) ? "GREASE" : "#{id}:#{value}"
      end
      fingerprint.http3_pseudo_headers_order = connection.headers.compact_map { |(name, _)| PSEUDO_HEADERS[name]? }.join
      headers = connection.headers.reject(&.[0].starts_with?(':'))
      fingerprint.http3_header_order = headers.join(',', &.[0])
      fingerprint.http3_headers = headers.each_with_object({} of String => String) do |(name, value), hash|
        hash[name] = value.gsub("HeadlessChrome", "Chrome") unless SKIPPED_HEADERS.includes?(name.downcase)
      end
      fingerprint
    end

    # Returns the curl-impersonate transport parameter string for the encoded *parameters*.
    private def self.transport_parameters(parameters : Bytes) : String
      io = IO::Memory.new(parameters)
      tokens = [] of String
      while io.pos < parameters.size
        id = varint(io) || break
        length = varint(io) || break
        break if io.pos + length > parameters.size
        value = parameters[io.pos, length]
        io.skip(length)
        tokens << transport_parameter(id, value)
      end
      tokens.join(';')
    end

    private def self.transport_parameter(id : UInt64, value : Bytes) : String
      return "GREASE" if id >= QUIC_GREASE_TP_BASE && (id - QUIC_GREASE_TP_BASE) % QUIC_GREASE_TP_STEP == 0
      return "#{id}:" if id == QUIC_INITIAL_SCID && value.empty?
      return "#{id}:AUTO" if id == QUIC_INITIAL_SCID || id == QUIC_INITIAL_RTT
      return "#{id}" if value.empty?
      if QUIC_VERSION_INFO.includes?(id) && value.size >= 8 && value.size % 4 == 0
        versions = (0...value.size // 4).map { |index| version(IO::ByteFormat::BigEndian.decode(UInt32, value[index * 4, 4])) }
        return "#{id}:#{versions.first}@#{versions[1..].join(',')}"
      end
      return "#{id}:#{IO::ByteFormat::BigEndian.decode(UInt32, value)}" if id == QUIC_GOOGLE_VERSION && value.size == 4
      io = IO::Memory.new(value)
      number = varint(io)
      if number && io.pos == value.size && minimal_varint_size(number) == value.size
        "#{id}:#{number}"
      else
        "#{id}:0x#{value.hexstring}"
      end
    end

    private def self.version(value : UInt32) : String
      value & 0x0f0f0f0f_u32 == 0x0a0a0a0a_u32 ? "GREASE" : value.to_s
    end

    private def self.varint(io : IO) : UInt64?
      first = io.read_byte || return nil
      value = (first & 0x3f).to_u64
      ((1 << (first >> 6)) - 1).times do
        value = (value << 8) | (io.read_byte || return nil)
      end
      value
    end

    private def self.minimal_varint_size(value : UInt64) : Int32
      case value
      when .< 1_u64 << 6  then 1
      when .< 1_u64 << 14 then 2
      when .< 1_u64 << 30 then 4
      else                     8
      end
    end

    # Maps connection ID lengths to a curl-impersonate profile; ngtcp2's default is 20 and 20.
    private def self.cid_length(connection : QuicConnection, warnings : Array(String)) : String?
      case {connection.dcid_length, connection.scid_length}
      when {20, 20} then nil
      when {8, 0}   then "webkit"
      else
        return "firefox" if connection.scid_length == 3
        warnings << "Skipped unsupported QUIC connection ID lengths #{connection.dcid_length}/#{connection.scid_length}"
        nil
      end
    end

    private def self.http3_grease?(id : UInt64) : Bool
      id >= HTTP3_GREASE_BASE && (id - HTTP3_GREASE_BASE) % HTTP3_GREASE_STEP == 0
    end

    # The extension order without GREASE values.
    private def self.order(hello : Hello, warnings : Array(String)? = nil) : String
      hello.extensions.reject do |type|
        next true if Hello.grease?(type)
        next false unless UNSUPPORTED_EXTENSIONS.includes?(type)
        warnings.try &.<<("Skipped unsupported extension #{type}")
        true
      end.join('-')
    end

    private def self.min_version(hello : Hello) : String
      versions = hello.versions.reject { |version| Hello.grease?(version) }
      version = versions.min? || hello.legacy_version
      VERSIONS[version.to_i]? || "1.2"
    end

    private def self.names(ids : Array(UInt16), table : Hash(Int32, String), kind : String, warnings : Array(String)) : Array(String)
      ids.compact_map do |id|
        next if Hello.grease?(id)
        table[id.to_i]? || begin
          warnings << "Skipped unsupported #{kind} 0x#{id.to_s(16).rjust(4, '0')}"
          nil
        end
      end
    end
  end
end
