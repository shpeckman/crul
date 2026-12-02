require "json"

class CurlImpersonate::Capture
  # :nodoc:
  # Reads the JSON that TrackMe servers (`https://tls.peet.ws/api/all`) report into the
  # `Hello` and `Request` the capture server records itself.
  module Peet
    VERSIONS = {"TLS 1.0" => 0x0301_u16, "TLS 1.1" => 0x0302_u16, "TLS 1.2" => 0x0303_u16, "TLS 1.3" => 0x0304_u16}

    private CIPHER_IDS    = Fingerprints::CIPHERS.to_h { |id, name| {name, id.to_u16} }
    private SIGNATURE_IDS = Builder::SIGNATURE_ALGORITHMS.to_h { |id, name| {name, id.to_u16} }

    # Returns the hello and request of one TrackMe document; unknown names add *warnings*.
    def self.parse(json : String, warnings : Array(String)) : {Hello, Request}
      document = JSON.parse(json)
      tls = document["tls"]? || raise ImpersonateError.new("Not a TrackMe document: no \"tls\" key")
      {hello(tls, warnings), request(document)}
    rescue error : JSON::ParseException | TypeCastError
      raise ImpersonateError.new("Invalid TrackMe document: #{error.message}")
    end

    private def self.hello(tls : JSON::Any, warnings : Array(String)) : Hello
      hello = Hello.new
      hello.legacy_version = tls["tls_version_record"]?.try { |version| number(version) }.try(&.to_u16) || 0x0303_u16
      hello.ciphers = tls["ciphers"].as_a.compact_map { |cipher| id(cipher.as_s, CIPHER_IDS, "cipher", warnings) }
      tls["extensions"].as_a.each do |extension|
        type = code(extension["name"].as_s) || next
        hello.extensions << type
        extension(hello, type, extension, warnings)
      end
      hello
    end

    private def self.extension(hello : Hello, type : UInt16, extension : JSON::Any, warnings : Array(String)) : Nil
      case type
      when 10 then hello.groups = strings(extension, "supported_groups").compact_map { |group| code(group) }
      when 13 then hello.signature_algorithms = names(strings(extension, "signature_algorithms"), warnings)
      when 16 then hello.alpn = strings(extension, "protocols")
      when 27 then hello.cert_compression = strings(extension, "algorithms").compact_map { |algorithm| code(algorithm) }
      when 28 then hello.record_size_limit = integer(extension)
      when 34 then hello.delegated_credentials = names(extension.as_h.values.flat_map { |value| value.as_a?.try(&.compact_map(&.as_s?)) || [] of String }, warnings)
      when 43 then hello.versions = strings(extension, "versions").compact_map { |version| VERSIONS[version]? || code(version) }
      when 51
        shares = extension["shared_keys"]?.try(&.as_a) || [] of JSON::Any
        hello.key_shares = shares.count { |share| share.as_h.each_key.none? { |name| code(name).try { |group| Hello.grease?(group) } } }
      end
    end

    private def self.request(document : JSON::Any) : Request
      request = Request.new
      version = document["http_version"]?.try(&.as_s) || "h2"
      if version.in?("h2", "HTTP/2.0", "HTTP/2")
        http2 = document["http2"]
        akamai(request, http2["akamai_fingerprint"].as_s)
        if headers = http2["sent_frames"].as_a.find { |frame| frame["frame_type"]? == "HEADERS" }
          request.headers = headers["headers"].as_a.map { |line| header(line.as_s) }
          if priority = headers["priority"]?
            request.priority = {number(priority["weight"]) || 256, priority["exclusive"]?.try { |value| value.as_bool? || value.as_i? == 1 } || false}
          end
        end
      else
        request.http_version = "v1"
        request.headers = (document["http1"]?.try(&.["headers"]?).try(&.as_a) || [] of JSON::Any).map { |line| header(line.as_s) }
      end
      request.target = request.headers.find { |(name, _)| name == ":path" }.try(&.[1]) || "/"
      request
    end

    # Reads settings, window update and pseudo-header order from an Akamai fingerprint
    # (`settings|window_update|priority|pseudo_headers`).
    private def self.akamai(request : Request, akamai : String) : Nil
      settings, window_update, _, pseudo_headers = akamai.split('|') + ["", "", "", ""]
      request.settings = settings.split(';', remove_empty: true).map do |setting|
        id, _, value = setting.partition(':')
        {id.to_u16, value.to_u32}
      end
      request.window_update = window_update.to_u32? || 0_u32
      pseudo = {'m' => ":method", 'a' => ":authority", 's' => ":scheme", 'p' => ":path"}
      request.headers = pseudo_headers.split(',', remove_empty: true).compact_map { |letter| pseudo[letter[0]]?.try { |name| {name, ""} } }
    end

    private def self.header(line : String) : {String, String}
      split = line.index(':', 1) || return {line, ""}
      {line[0, split], line[split + 1..].lstrip}
    end

    # Returns the code in `name (29)` or `TLS_GREASE (0x0a0a)`.
    private def self.code(name : String) : UInt16?
      return nil unless match = name.match(/\((0x[0-9a-fA-F]+|\d+)\)\s*$/)
      number = match[1]
      (number.starts_with?("0x") ? number[2..].to_u16?(16) : number.to_u16?)
    end

    private def self.id(name : String, ids : Hash(String, UInt16), kind : String, warnings : Array(String)) : UInt16?
      ids[name]? || code(name) || begin
        warnings << "Skipped unknown #{kind} #{name}"
        nil
      end
    end

    private def self.names(names : Array(String), warnings : Array(String)) : Array(UInt16)
      names.compact_map { |name| id(name, SIGNATURE_IDS, "signature algorithm", warnings) }
    end

    private def self.strings(extension : JSON::Any, key : String) : Array(String)
      extension[key]?.try(&.as_a?).try(&.compact_map(&.as_s?)) || [] of String
    end

    private def self.integer(extension : JSON::Any) : Int32?
      extension.as_h.each { |key, value| number(value).try { |found| return found } unless key == "name" }
      nil
    end

    # TrackMe reports some numbers as strings.
    private def self.number(value : JSON::Any) : Int32?
      value.as_i? || value.as_s?.try(&.to_i?)
    end
  end

  # Returns the fingerprint described by TrackMe JSON *documents*, such as the responses of
  # `https://tls.peet.ws/api/all`, one per connection; the HTTP part comes from the first.
  #
  # Two or more documents detect TLS extension permutation. Values the fingerprint cannot
  # express are skipped with a message added to *warnings*. Raises `ImpersonateError` if a
  # document is invalid.
  def self.import(documents : Array(String), warnings : Array(String) = [] of String) : Fingerprint
    raise ArgumentError.new("No documents to import") if documents.empty?
    parsed = documents.map { |document| Peet.parse(document, warnings) }
    fingerprint, skipped = Builder.build(parsed.map(&.[0]), parsed.first[1])
    warnings.concat(skipped)
    fingerprint
  end
end
