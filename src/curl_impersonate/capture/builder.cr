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
