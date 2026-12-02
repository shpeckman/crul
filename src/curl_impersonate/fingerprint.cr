require "json"

module CurlImpersonate
  # :nodoc:
  # Marks an instance variable that sets the libcurl option *opt*. Arrays are joined with *join*;
  # characters in *strip* are deleted from strings; empty strings and arrays are skipped unless
  # *empty* is true.
  annotation Setting
  end

  # :nodoc:
  # Applies every `Setting`-annotated instance variable of the including type to a `Curl`.
  module Settings
    protected def apply_settings(curl : Curl) : Nil
      {% for ivar in @type.instance_vars %}
        {% if ann = ivar.annotation(Setting) %}
          Settings.set(curl, {{ann[:opt]}}, @{{ivar.id}}, {{ann[:join] || ","}}, {{ann[:strip] || ""}}, {{ann[:empty] || false}})
        {% end %}
      {% end %}
    end

    protected def self.set(curl : Curl, opt : Opt, value : Nil, join : String, strip : String, empty : Bool) : Nil
    end

    protected def self.set(curl : Curl, opt : Opt, value : Bool | Int32, join : String, strip : String, empty : Bool) : Nil
      curl.setopt(opt, value)
    end

    protected def self.set(curl : Curl, opt : Opt, value : String, join : String, strip : String, empty : Bool) : Nil
      value = value.delete(strip) unless strip.empty?
      curl.setopt(opt, value) if empty || !value.empty?
    end

    protected def self.set(curl : Curl, opt : Opt, value : Array(String), join : String, strip : String, empty : Bool) : Nil
      set(curl, opt, value.join(join), join, strip, empty)
    end

    protected def self.set(curl : Curl, opt : Opt, value : Hash(String, String), join : String, strip : String, empty : Bool) : Nil
      curl.setopt(opt, value.map { |name, content| "#{name}: #{content}" }) unless value.empty?
    end

    # `CURL_SSLVERSION_*` for a TLS version written as `"1.2"`, `"tlsv1_2"` or `"1"`, combined
    # with `CURL_SSLVERSION_MAX_DEFAULT`.
    protected def self.ssl_version(version : String) : Int32
      value = case version.downcase.lchop("tlsv").tr("_", ".")
              when "1", "1.0" then 4
              when "1.1"      then 5
              when "1.2"      then 6
              when "1.3"      then 7
              else                 raise ImpersonateError.new("Unsupported TLS version: #{version}")
              end
      value | (1 << 16)
    end
  end

  # A complete browser fingerprint, usable as `impersonate:` value in place of a built-in target.
  #
  # Every field maps to libcurl-impersonate options; fields left at their defaults keep
  # libcurl's behavior. The JSON form uses the same field names, so fingerprints can be stored
  # and loaded with `.from_json` and `#to_json`.
  #
  # ```
  # fingerprint = CurlImpersonate::Fingerprint.from_json(File.read("chrome.json"))
  # session = CurlImpersonate::Session.new(impersonate: fingerprint)
  # ```
  struct Fingerprint
    include JSON::Serializable
    include Settings

    property client : String = ""
    property client_version : String = ""
    property os : String = ""
    property os_version : String = ""
    property header_lang : String = ""

    # The HTTP version the browser prefers, such as `"v2"` or `"v3"`. Requests choose their
    # version through the `http_version:` option.
    property http_version : String = "v2"

    # The highest TLS version, such as `"1.2"` or `"1.3"`.
    property tls_version : String = "1.2"

    @[Setting(opt: Opt::SSL_CIPHER_LIST, join: ":")]
    property tls_ciphers : Array(String) = [] of String

    @[Setting(opt: Opt::SSL_ENABLE_ALPN)]
    property tls_alpn : Bool = true

    property tls_alps : Bool = false

    @[Setting(opt: Opt::SSL_CERT_COMPRESSION, empty: true)]
    property tls_cert_compression : Array(String) = [] of String

    @[Setting(opt: Opt::SSL_SIG_HASH_ALGS)]
    property tls_signature_hashes : Array(String) = [] of String

    @[Setting(opt: Opt::TLS_KEY_SHARES_LIMIT)]
    property tls_key_shares_limit : Int32 = 2

    property tls_supported_groups : Array(String) = [] of String

    @[Setting(opt: Opt::SSL_ENABLE_TICKET)]
    property tls_session_ticket : Bool = false

    # Extension ids separated by `-`; ignored when `#tls_permute_extensions` is set.
    property tls_extension_order : String = ""

    @[Setting(opt: Opt::TLS_DELEGATED_CREDENTIALS, join: ":")]
    property tls_delegated_credentials : Array(String) = [] of String

    @[Setting(opt: Opt::TLS_RECORD_SIZE_LIMIT)]
    property tls_record_size_limit : Int32? = nil

    @[Setting(opt: Opt::TLS_GREASE)]
    property tls_grease : Bool = false

    property tls_use_new_alps_codepoint : Bool = false

    @[Setting(opt: Opt::TLS_SIGNED_CERT_TIMESTAMPS)]
    property tls_signed_cert_timestamps : Bool = false

    @[Setting(opt: Opt::ECH)]
    property tls_ech : String? = nil

    @[Setting(opt: Opt::SSL_PERMUTE_EXTENSIONS)]
    property tls_permute_extensions : Bool = false

    @[Setting(opt: Opt::TLS_TRUST_ANCHORS, empty: true)]
    property tls_trust_anchors : Array(String)? = nil

    # Default request headers; request headers with the same name replace them.
    property headers : Hash(String, String) = {} of String => String

    @[Setting(opt: Opt::HTTPHEADER_ORDER)]
    property header_order : String = ""

    @[Setting(opt: Opt::SPLIT_COOKIES)]
    property split_cookies : Bool = false

    @[Setting(opt: Opt::FORM_BOUNDARY)]
    property form_boundary : String = ""

    @[Setting(opt: Opt::HTTP2_SETTINGS)]
    property http2_settings : String = ""

    @[Setting(opt: Opt::HTTP2_WINDOW_UPDATE)]
    property http2_window_update : Int32 = 0

    @[Setting(opt: Opt::HTTP2_PSEUDO_HEADERS_ORDER, strip: ",")]
    property http2_pseudo_headers_order : String = ""

    @[Setting(opt: Opt::STREAM_WEIGHT)]
    property http2_stream_weight : Int32? = nil

    @[Setting(opt: Opt::STREAM_EXCLUSIVE)]
    property http2_stream_exclusive : Int32? = nil

    @[Setting(opt: Opt::HTTP2_NO_PRIORITY)]
    property http2_no_priority : Bool = false

    @[Setting(opt: Opt::HTTP3_SETTINGS)]
    property http3_settings : String = ""

    @[Setting(opt: Opt::HTTP3_PSEUDO_HEADERS_ORDER, strip: ",")]
    property http3_pseudo_headers_order : String = ""

    @[Setting(opt: Opt::HTTP3_TLS_EXTENSION_ORDER)]
    property http3_tls_extension_order : String = ""

    @[Setting(opt: Opt::HTTP3_HTTPHEADER)]
    property http3_headers : Hash(String, String) = {} of String => String

    @[Setting(opt: Opt::HTTP3_HTTPHEADER_ORDER)]
    property http3_header_order : String = ""

    @[Setting(opt: Opt::HTTP3_SSL_EC_CURVES, join: ":")]
    property http3_tls_supported_groups : Array(String) = [] of String

    @[Setting(opt: Opt::QUIC_TRANSPORT_PARAMETERS)]
    property quic_transport_parameters : String = ""

    @[Setting(opt: Opt::QUIC_CID_LENGTH)]
    property quic_cid_length : String? = nil

    @[Setting(opt: Opt::QUIC_INITIAL_PACKET_NUMBER)]
    property quic_initial_packet_number : Int32? = nil

    @[Setting(opt: Opt::WS_HTTPHEADER)]
    property ws_headers : Hash(String, String) = {} of String => String

    @[Setting(opt: Opt::WS_HTTPHEADER_ORDER)]
    property ws_header_order : String = ""

    @[Setting(opt: Opt::WS_SSL_DISABLE_TICKET)]
    property ws_disable_session_ticket : Bool = false

    @[Setting(opt: Opt::WS_SSL_CERT_COMPRESSION)]
    property ws_tls_cert_compression : Array(String)? = nil

    def initialize
    end

    # Applies the fingerprint except `#headers`, which the request merges with its own headers.
    protected def apply(curl : Curl) : Nil
      curl.setopt(Opt::SSLVERSION, Settings.ssl_version(tls_version))
      unless tls_permute_extensions || tls_extension_order.empty?
        curl.setopt(Opt::TLS_EXTENSION_ORDER, Fingerprints.without_padding(tls_extension_order))
      end
      curl.setopt(Opt::SSL_ENABLE_ALPS, tls_alps || tls_use_new_alps_codepoint)
      curl.setopt(Opt::TLS_USE_NEW_ALPS_CODEPOINT, true) if tls_use_new_alps_codepoint
      curl.setopt(Opt::TLS_STATUS_REQUEST, true)
      unless tls_supported_groups.empty?
        groups = tls_supported_groups.map { |group| group == "X25519Kyber768" ? "X25519Kyber768Draft00" : group }
        curl.setopt(Opt::SSL_EC_CURVES, groups.join(":"))
      end
      apply_settings(curl)
    end
  end

  # Fingerprint details applied on top of an `impersonate:` target or a `ja3:` string.
  #
  # Every field is optional; `nil` keeps the value of the target.
  struct ExtraFingerprint
    include Settings

    # Lowest TLS version, such as `"1.2"`.
    getter tls_min_version : String?

    @[Setting(opt: Opt::TLS_GREASE)]
    getter tls_grease : Bool?

    @[Setting(opt: Opt::SSL_PERMUTE_EXTENSIONS)]
    getter tls_permute_extensions : Bool?

    # `"zlib"` or `"brotli"`.
    @[Setting(opt: Opt::SSL_CERT_COMPRESSION)]
    getter tls_cert_compression : String?

    @[Setting(opt: Opt::SSL_SIG_HASH_ALGS)]
    getter tls_signature_algorithms : Array(String)?

    @[Setting(opt: Opt::TLS_DELEGATED_CREDENTIALS)]
    getter tls_delegated_credential : String?

    @[Setting(opt: Opt::TLS_RECORD_SIZE_LIMIT)]
    getter tls_record_size_limit : Int32?

    @[Setting(opt: Opt::STREAM_WEIGHT)]
    getter http2_stream_weight : Int32?

    @[Setting(opt: Opt::STREAM_EXCLUSIVE)]
    getter http2_stream_exclusive : Int32?

    @[Setting(opt: Opt::HTTP2_NO_PRIORITY)]
    getter http2_no_priority : Bool?

    @[Setting(opt: Opt::HTTPHEADER_ORDER)]
    getter header_order : String?

    @[Setting(opt: Opt::SPLIT_COOKIES)]
    getter split_cookies : Bool?

    @[Setting(opt: Opt::FORM_BOUNDARY)]
    getter form_boundary : String?

    @[Setting(opt: Opt::HTTP3_SIG_HASH_ALGS)]
    getter http3_sig_hash_algs : String?

    @[Setting(opt: Opt::HTTP3_TLS_EXTENSION_ORDER)]
    getter http3_tls_extension_order : String?

    @[Setting(opt: Opt::QUIC_INITIAL_PACKET_NUMBER)]
    getter quic_initial_packet_number : Int32?

    def initialize(*, @tls_min_version = nil, @tls_grease = nil, @tls_permute_extensions = nil,
                   @tls_cert_compression = nil, @tls_signature_algorithms = nil,
                   @tls_delegated_credential = nil, @tls_record_size_limit = nil,
                   @http2_stream_weight = nil, @http2_stream_exclusive = nil, @http2_no_priority = nil,
                   @header_order = nil, @split_cookies = nil, @form_boundary = nil,
                   @http3_sig_hash_algs = nil, @http3_tls_extension_order = nil,
                   @quic_initial_packet_number = nil)
    end

    protected def apply(curl : Curl) : Nil
      tls_min_version.try { |version| curl.setopt(Opt::SSLVERSION, Settings.ssl_version(version)) }
      apply_settings(curl)
    end
  end

  # :nodoc:
  # Parsers for the ja3, akamai and perk fingerprint strings.
  module Fingerprints
    CIPHERS = {
      0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
      0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
      0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
      0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
      0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
      0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
      0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
      0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
      0x006B => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
      0x008C => "TLS_PSK_WITH_AES_128_CBC_SHA",
      0x008D => "TLS_PSK_WITH_AES_256_CBC_SHA",
      0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256",
      0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
      0x009E => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
      0x009F => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
      0x1301 => "TLS_AES_128_GCM_SHA256",
      0x1302 => "TLS_AES_256_GCM_SHA384",
      0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
      0xC008 => "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
      0xC009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
      0xC00A => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
      0xC012 => "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
      0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
      0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
      0xC023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
      0xC024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
      0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
      0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
      0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
      0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
      0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
      0xC035 => "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
      0xC036 => "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
      0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
      0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
      0xCCAC => "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
    }

    CURVES = {
         19 => "P-192",
         21 => "P-224",
         23 => "P-256",
         24 => "P-384",
         25 => "P-521",
         29 => "X25519",
        256 => "ffdhe2048",
        257 => "ffdhe3072",
       4588 => "X25519MLKEM768",
      25497 => "X25519Kyber768Draft00",
    }

    # TLS record version number in a ja3 string → `CURL_SSLVERSION_*`.
    TLS_VERSIONS = {0x0301 => 4, 0x0302 => 5, 0x0303 => 6, 0x0304 => 7}

    # Removes the padding extension (21), whose presence the TLS library decides.
    def self.without_padding(extensions : String) : String
      extensions.split('-').reject("21").join('-')
    end

    # Applies a ja3 string `version,ciphers,extensions,curves,point_formats`.
    def self.apply_ja3(curl : Curl, ja3 : String, permute : Bool) : Nil
      parts = ja3.split(',')
      raise ImpersonateError.new("Invalid ja3 string: #{ja3}") unless parts.size == 5
      version, ciphers, extensions, curves, formats = parts
      ssl_version = TLS_VERSIONS[version.to_i]? || raise ImpersonateError.new("Unsupported ja3 TLS version: #{version}")
      curl.setopt(Opt::SSLVERSION, ssl_version | (1 << 16))
      curl.setopt(Opt::SSL_CIPHER_LIST, names(ciphers, CIPHERS, "cipher").join(':'))
      curl.setopt(Opt::TLS_EXTENSION_ORDER, without_padding(extensions)) unless permute
      curl.setopt(Opt::SSL_EC_CURVES, names(curves, CURVES, "curve").join(':'))
      raise ImpersonateError.new("Only ja3 point format 0 is supported") unless formats.empty? || formats == "0"
    end

    # Applies an akamai HTTP/2 fingerprint `settings|window_update|streams|pseudo_header_order`.
    def self.apply_akamai(curl : Curl, akamai : String) : Nil
      parts = akamai.split('|')
      raise ImpersonateError.new("Invalid akamai string: #{akamai}") unless parts.size == 4
      settings, window_update, streams, header_order = parts
      curl.setopt(Opt::HTTP_VERSION, HttpVersion::V2.value)
      curl.setopt(Opt::HTTP2_SETTINGS, settings.tr(",", ";"))
      curl.setopt(Opt::HTTP2_WINDOW_UPDATE, window_update.to_i)
      curl.setopt(Opt::HTTP2_STREAMS, streams) unless streams == "0"
      curl.setopt(Opt::HTTP2_PSEUDO_HEADERS_ORDER, header_order.delete(','))
    end

    # Applies a perk HTTP/3 fingerprint `settings|pseudo_header_order|quic_transport_parameters`.
    def self.apply_perk(curl : Curl, perk : String) : Nil
      parts = perk.split('|')
      raise ImpersonateError.new("Invalid perk string: #{perk}") unless parts.size == 3
      settings, header_order, transport_parameters = parts
      curl.setopt(Opt::HTTP3_SETTINGS, settings)
      curl.setopt(Opt::HTTP3_PSEUDO_HEADERS_ORDER, header_order.delete(','))
      curl.setopt(Opt::QUIC_TRANSPORT_PARAMETERS, transport_parameters)
    end

    private def self.names(ids : String, table : Hash(Int32, String), kind : String) : Array(String)
      ids.split('-').map do |id|
        table[id.to_i]? || raise ImpersonateError.new("Unknown ja3 #{kind}: 0x#{id.to_i.to_s(16)}")
      end
    end
  end
end
