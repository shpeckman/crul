require "digest/sha256"
require "file_utils"
require "socket"

class CurlImpersonate::Capture
  # :nodoc:
  # Creates the capture CA and per-host server certificates with the `openssl` command.
  module Certificate
    CA_DAYS     = "3650"
    SERVER_DAYS = "825"

    # Returns the CA certificate, server certificate and server key paths for *hostname* in
    # *dir*, creating missing files.
    def self.ensure(dir : Path, hostname : String) : {String, String, String}
      Dir.mkdir_p(dir)
      ca_certificate = (dir / "ca.pem").to_s
      ca_key = (dir / "ca.key").to_s
      unless File.exists?(ca_certificate) && File.exists?(ca_key)
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
          "-keyout", ca_key, "-out", ca_certificate, "-days", CA_DAYS,
          "-subj", "/CN=curl_impersonate capture CA",
          "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign")
      end
      base = dir / hostname.gsub(/[^\w.-]/, '_')
      certificate = "#{base}.pem"
      key = "#{base}.key"
      unless File.exists?(certificate) && File.exists?(key)
        request = "#{base}.csr"
        extensions = "#{base}.ext"
        File.write(extensions, "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=#{alt_names(hostname)}\n")
        begin
          openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", key, "-out", request, "-subj", "/CN=#{hostname}")
          openssl("x509", "-req", "-in", request, "-CA", ca_certificate, "-CAkey", ca_key, "-set_serial",
            Random::Secure.rand(1_i64..Int64::MAX).to_s, "-days", SERVER_DAYS, "-out", certificate, "-extfile", extensions)
        ensure
          File.delete?(request)
          File.delete?(extensions)
        end
      end
      {ca_certificate, certificate, key}
    end

    # Returns the base64 SHA-256 hash of the public key of the PEM *certificate* file.
    def self.spki_hash(certificate : String) : String
      public_key = openssl("x509", "-in", certificate, "-noout", "-pubkey")
      der = openssl("pkey", "-pubin", "-outform", "der", input: IO::Memory.new(public_key))
      Digest::SHA256.base64digest(der)
    end

    private def self.alt_names(hostname : String) : String
      names = ["DNS:localhost", "IP:127.0.0.1", "IP:::1"]
      if Socket::IPAddress.valid?(hostname)
        names << "IP:#{hostname}"
      else
        names << "DNS:#{hostname}"
      end
      names.uniq.join(',')
    end

    private def self.openssl(*arguments : String, input : IO? = nil) : String
      executable = Process.find_executable("openssl") || raise Error.new("Creating capture certificates requires the openssl command")
      output = IO::Memory.new
      error = IO::Memory.new
      status = Process.run(executable, arguments.to_a, input: input || Process::Redirect::Close, output: output, error: error)
      raise Error.new("openssl #{arguments.first} failed: #{error.to_s.strip}") unless status.success?
      output.to_s
    end
  end
end
