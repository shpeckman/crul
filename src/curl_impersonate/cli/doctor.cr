module CurlImpersonate::CLI
  # :nodoc:
  # The `doctor` command: prints versions and the fingerprint store location.
  module Doctor
    # Prints the report to *output* and returns 0.
    def self.run(output : IO) : Int32
      path = Fingerprint.store_path
      output.puts "curl_impersonate doctor"
      output.puts "-----------------------"
      output.puts "crystal: #{Crystal::VERSION}"
      output.puts "platform: #{platform}"
      output.puts "curl_impersonate: #{VERSION}"
      output.puts "libcurl: #{Curl.version}"
      output.puts "config_path: #{Fingerprint.config_dir}"
      output.puts "fingerprint_path: #{path}"
      output.puts "fingerprint_present: #{File.exists?(path)}"
      begin
        output.puts "fingerprint_count: #{Fingerprint.stored.size}"
      rescue ex
        output.puts "fingerprint_count_error: #{ex.class}: #{ex.message}"
      end
      0
    end

    private def self.platform : String
      text = Process.run("uname", ["-srm"], &.output.gets_to_end).strip
      text.presence || "unknown"
    rescue IO::Error | File::Error
      "unknown"
    end
  end
end
