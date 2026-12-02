module CurlImpersonate
  struct Fingerprint
    # Fields that describe the client rather than its traffic.
    private METADATA = {"client", "client_version", "os", "os_version", "header_lang"}

    @@cache : {Time, Hash(String, Fingerprint)}? = nil
    @@cache_lock = Mutex.new

    # Returns the configuration directory: `$IMPERSONATE_CONFIG_DIR`, else
    # `$XDG_CONFIG_HOME/impersonate`, else `~/.config/impersonate`.
    #
    # The directory is shared with Python curl_cffi.
    def self.config_dir : Path
      if dir = ENV["IMPERSONATE_CONFIG_DIR"]?.presence
        Path[dir]
      elsif dir = ENV["XDG_CONFIG_HOME"]?.presence
        Path[dir, "impersonate"]
      else
        Path.home / ".config" / "impersonate"
      end
    end

    # Returns the path of the fingerprint store, `fingerprints.json` in `.config_dir`.
    def self.store_path : Path
      config_dir / "fingerprints.json"
    end

    # Returns every stored fingerprint by name.
    #
    # Raises `ImpersonateError` if the store is not valid JSON.
    def self.stored : Hash(String, Fingerprint)
      path = store_path
      @@cache_lock.synchronize do
        mtime = File.info?(path).try(&.modification_time)
        return {} of String => Fingerprint unless mtime
        cache = @@cache
        return cache[1].dup if cache && cache[0] == mtime
        fingerprints = read_store(path)
        @@cache = {mtime, fingerprints}
        fingerprints.dup
      end
    end

    # Returns the stored fingerprint *name*.
    #
    # Raises `ImpersonateError` if there is none.
    def self.load(name : String) : Fingerprint
      load?(name) || raise ImpersonateError.new("Fingerprint not found: #{name}")
    end

    # Returns the stored fingerprint *name*, or `nil`.
    def self.load?(name : String) : Fingerprint?
      stored[name]?
    end

    # Stores the fingerprint as *name*, replacing a stored fingerprint of that name.
    #
    # A stored fingerprint can be used by name: `impersonate: name`. Built-in targets take
    # precedence over stored fingerprints of the same name.
    def save(name : String) : Nil
      Fingerprint.update_store { |fingerprints| fingerprints[name] = self }
    end

    # Deletes the stored fingerprint *name*. Returns whether it existed.
    def self.delete(name : String) : Bool
      found = false
      update_store { |fingerprints| found = !fingerprints.delete(name).nil? }
      found
    end

    # Returns the names of the fields whose values differ from *other*, ignoring the fields
    # that describe the client (`#client`, `#client_version`, `#os`, `#os_version`,
    # `#header_lang`). When both permute TLS extensions, `#tls_extension_order`,
    # `#http3_tls_extension_order` and `#quic_transport_parameters` are compared regardless of
    # order, and `#tls_trust_anchors` always is.
    def differences(other : Fingerprint) : Array(String)
      names = [] of String
      {% for ivar in @type.instance_vars %}
        names << {{ivar.name.stringify}} unless METADATA.includes?({{ivar.name.stringify}}) || @{{ivar.id}} == other.@{{ivar.id}}
      {% end %}
      if tls_permute_extensions && other.tls_permute_extensions
        names.delete("tls_extension_order") if extensions == other.extensions
        names.delete("http3_tls_extension_order") if http3_extensions == other.http3_extensions
        names.delete("quic_transport_parameters") if transport_parameters == other.transport_parameters
      end
      # libcurl-impersonate shuffles trust anchor IDs on every connection.
      names.delete("tls_trust_anchors") if tls_trust_anchors.try(&.sort) == other.tls_trust_anchors.try(&.sort)
      names
    end

    protected def extensions : Array(String)
      tls_extension_order.split('-').sort!
    end

    protected def http3_extensions : Array(String)
      http3_tls_extension_order.split('-').sort!
    end

    protected def transport_parameters : Array(String)
      quic_transport_parameters.split(';').sort!
    end

    protected def self.update_store(& : Hash(String, Fingerprint) ->) : Nil
      path = store_path
      @@cache_lock.synchronize do
        fingerprints = File.exists?(path) ? read_store(path) : {} of String => Fingerprint
        yield fingerprints
        Dir.mkdir_p(path.parent)
        temporary = "#{path}.#{Process.pid}.tmp"
        File.write(temporary, fingerprints.to_pretty_json)
        File.rename(temporary, path)
        @@cache = nil
      end
    end

    private def self.read_store(path : Path) : Hash(String, Fingerprint)
      Hash(String, Fingerprint).from_json(File.read(path))
    rescue error : JSON::ParseException
      raise ImpersonateError.new("Invalid fingerprint store #{path}: #{error.message}")
    end
  end
end
