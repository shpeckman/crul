module CurlImpersonate::CLI
  # :nodoc:
  # One request of the command line, and the printing of its response.
  struct Call
    private VERSION_LABELS = {
      HttpVersion::V1_0               => "1.0",
      HttpVersion::V1_1               => "1.1",
      HttpVersion::V2                 => "2",
      HttpVersion::V2TLS              => "2",
      HttpVersion::V2_PRIOR_KNOWLEDGE => "2",
      HttpVersion::V3                 => "3",
      HttpVersion::V3ONLY             => "3",
    }

    getter method : String
    getter url : String
    getter headers : Hash(String, String)
    getter params : URI::Params
    getter cookies : Hash(String, String)
    getter json : Hash(String, JSON::Any)?
    getter form : Hash(String, String)?
    getter multipart : Multipart?
    getter body : String?

    def initialize(@method, @url, *, @headers = {} of String => String, @params = URI::Params.new,
                   @cookies = {} of String => String, @json = nil, @form = nil, @multipart = nil, @body = nil)
    end

    # Sends the request in *session*, prints it and its response per *flags* and returns the
    # exit status: 1 when the request fails or the response is 4xx/5xx.
    def execute(session : Session, flags : Flags, output : IO, error : IO) : Int32
      parts = flags.print_parts(output)
      print_request(parts, output)
      status = if flags.download?
                 session.request(method, url, **arguments) { |response| download(response, flags, parts, output, error) }
               else
                 response = session.request(method, url, **arguments)
                 print_head(response, output) if parts.includes?('h')
                 print_body(response, output, error) if parts.includes?('b')
                 response.status_code
               end
      status >= 400 ? 1 : 0
    rescue ex : Error | IO::Error | File::Error
      error.puts "Error: #{ex.message}"
      1
    end

    private def arguments
      {headers: headers, params: params, cookies: cookies, json: json, form: form, multipart: multipart, body: body}
    end

    private def print_request(parts : String, output : IO) : Nil
      if parts.includes?('H')
        output.puts "#{method} #{url}"
        headers.each { |name, value| output.puts "#{name}: #{value}" }
        output.puts
      end
      if parts.includes?('B') && (text = body_text)
        output.puts text
        output.puts
      end
    end

    private def body_text : String?
      json.try(&.to_pretty_json) || form.try { |fields| URI::Params.encode(fields) } || body
    end

    private def print_head(response : Response, output : IO) : Nil
      version = response.http_version.try { |value| VERSION_LABELS[value]? } || "1.1"
      output.puts "HTTP/#{version} #{response.status_code} #{response.status_message}"
      response.headers.each { |name, values| values.each { |value| output.puts "#{name}: #{value}" } }
      output.puts
    end

    private def print_body(response : Response, output : IO, error : IO) : Nil
      type = response.headers["Content-Type"]? || ""
      if type.includes?("json")
        begin
          output.puts response.json.to_pretty_json
          return
        rescue JSON::ParseException
        end
      end
      if type.starts_with?("image/")
        error.puts "Binary image data (#{type}, #{response.body_bytes.size} bytes)"
      else
        output.puts response.body
      end
    end

    private def download(response : Response, flags : Flags, parts : String, output : IO, error : IO) : Int32
      print_head(response, output) if parts.includes?('h')
      path = flags.output_path || Call.download_name(response, url)
      File.open(path, "w") { |file| IO.copy(response.body_io, file) }
      error.puts "Downloaded to #{path}" unless flags.quiet?
      response.status_code
    end

    # Returns a safe file name from the Content-Disposition of *response*, else from the last
    # segment of *url*.
    def self.download_name(response : Response, url : String) : String
      disposition = response.headers["Content-Disposition"]? || ""
      name = if index = disposition.index("filename=")
               disposition[index + 9..].split(';').first.strip.strip('"').strip('\'')
             else
               URI.parse(url).path.rstrip('/').rpartition('/')[2]
             end
      name = name.delete('\0').rpartition('/')[2].rpartition('\\')[2]
      name.gsub(/[^\w.\-]/, '_').presence || "download"
    end
  end
end
