module CurlImpersonate::CLI
  # :nodoc:
  # The `run` command: sends the requests of an .http file (HTTP Request in Editor format).
  module HttpFile
    private enum Section
      Request
      Headers
      Body
    end

    # Sends the requests of the file named in *arguments* and returns the exit status, 1 when
    # any request fails.
    def self.run(arguments : Array(String), output : IO, error : IO) : Int32
      flags = Flags.new
      shared = true
      parser = OptionParser.new do |options|
        options.banner = "Usage: curl_impersonate run FILE [options]\n\nSends the requests of an .http file, separated by ###.\n\nOptions:"
        options.on("--no-session", "Send each request in its own session, without shared cookies") { shared = false }
        flags.define(options)
      end
      CLI.guard(parser, error) do
        files = arguments.dup
        parser.parse(files)
        if flags.help?
          output.puts parser
          next 0
        end
        path = files.first? || raise ArgumentError.new("run needs a FILE")
        calls = parse(File.read(path), File.dirname(path))
        raise Error.new("No requests in #{path}") if calls.empty?
        status = 0
        if shared
          flags.session do |session|
            calls.each_with_index do |call, index|
              output.puts unless index == 0
              status = Math.max(status, call.execute(session, flags, output, error))
            end
          end
        else
          calls.each_with_index do |call, index|
            output.puts unless index == 0
            status = Math.max(status, flags.session { |session| call.execute(session, flags, output, error) })
          end
        end
        status
      end
    end

    # Returns the requests of an .http file; `< path` body includes resolve against
    # *directory*.
    def self.parse(text : String, directory : String) : Array(Call)
      blocks = [[] of String]
      text.each_line do |line|
        if line.lstrip.starts_with?("###")
          blocks << [] of String
        else
          blocks.last << line
        end
      end
      blocks.compact_map { |lines| parse_block(lines, directory) }
    end

    private def self.parse_block(lines : Array(String), directory : String) : Call?
      method = "GET"
      url = ""
      headers = {} of String => String
      body = [] of String
      section = Section::Request
      lines.each do |line|
        stripped = line.strip
        next if stripped.starts_with?('#') || stripped.starts_with?("//")
        case section
        in .request?
          next if stripped.empty?
          first, _, rest = stripped.partition(/\s+/)
          if RequestCommand::METHODS.includes?(first.upcase)
            method = first.upcase
            url = rest.split.first? || ""
          else
            url = first
          end
          section = Section::Headers
        in .headers?
          if stripped.empty?
            section = Section::Body
          elsif index = stripped.index(':')
            headers[stripped[0, index].strip] = stripped[index + 1..].strip
          else
            section = Section::Body
            body << line
          end
        in .body?
          break if stripped.starts_with?("> ") || stripped.starts_with?("<> ")
          if stripped.starts_with?("< ")
            body << File.read(Path[stripped[2..].strip].expand(directory))
          else
            body << line
          end
        end
      end
      return if url.empty?
      Call.new(method, CLI.expand_url(url), headers: headers, body: body.join('\n').strip.presence)
    end
  end
end
