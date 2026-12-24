require "option_parser"
require "../crul"
require "./cli/flags"
require "./cli/call"
require "./cli/request_command"
require "./cli/http_file"
require "./cli/doctor"
require "./cli/fingerprint_command"

# :nodoc:
# Command-line tool: sends requests, runs .http files and manages stored fingerprints.
module Crul::CLI
  USAGE = <<-TEXT
    Usage:
      crul METHOD URL [ITEM...] [options]  Send a request (#{RequestCommand::METHODS.map(&.downcase).join(", ")})
      crul run FILE [options]              Send the requests of an .http file
      crul fingerprint COMMAND [options]   Capture and manage stored fingerprints
      crul doctor                          Print versions and paths

    Run a command with --help for its options.
    TEXT

  # Runs the command line *arguments* and returns the exit status: 0 on success, 1 when a
  # request fails or answers 4xx/5xx, 2 for usage errors.
  def self.run(arguments : Array(String), output : IO = STDOUT, error : IO = STDERR) : Int32
    command = arguments.first?
    rest = arguments.size > 1 ? arguments[1..] : [] of String
    case command
    when "fingerprint" then FingerprintCommand.run(rest, output, error)
    when "run"         then HttpFile.run(rest, output, error)
    when "doctor"      then Doctor.run(output)
    when "-h", "--help", "help"
      output.puts USAGE
      0
    when nil
      error.puts USAGE
      2
    else
      if RequestCommand::METHODS.includes?(command.upcase)
        RequestCommand.run(command.upcase, rest, output, error)
      elsif FingerprintCommand::COMMANDS.includes?(command)
        FingerprintCommand.run(arguments, output, error)
      else
        error.puts "Error: Unknown command: #{command}"
        error.puts USAGE
        2
      end
    end
  end

  # Runs the block and turns its errors into an exit status, printing *parser*'s help for
  # usage errors.
  def self.guard(parser : OptionParser, error : IO, &) : Int32
    yield
  rescue ex : ArgumentError | OptionParser::Exception
    error.puts "Error: #{ex.message}"
    error.puts parser
    2
  rescue ex : Error | IO::Error | File::Error
    error.puts "Error: #{ex.message}"
    1
  end

  # Returns *url* with a scheme: `:port/path` means localhost, and a bare host gets `https`
  # unless it names a port other than 443.
  def self.expand_url(url : String) : String
    return "http://localhost#{url}" if url.starts_with?(':')
    return url if url.includes?("://")
    host = url.partition('/')[0]
    port = host.rpartition(':')[2] if host.includes?(':')
    scheme = port.nil? || port == "443" ? "https" : "http"
    "#{scheme}://#{url}"
  end
end
