module CurlImpersonate::CLI
  # :nodoc:
  # The request command: `curl_impersonate METHOD URL [ITEM...]`, with httpie-style items.
  module RequestCommand
    METHODS = %w(GET POST PUT PATCH DELETE HEAD OPTIONS TRACE QUERY)

    # Item separators; at the same position the longer one wins.
    private SEPARATORS = {":=", "==", "=", "@", ":", ";"}

    private ITEMS = <<-TEXT
      Items:
        Name:Value     Header
        Name;          Header with an empty value
        name==value    Query parameter
        name=value     Data field: a JSON string, or a form field with --form
        name:=json     Raw JSON field
        name@path      File upload, sent as multipart; @path uses the field name "file"
        +name=value    Cookie

      Options:
      TEXT

    # Sends *method* with the URL and items of *arguments* and returns the exit status.
    def self.run(method : String, arguments : Array(String), output : IO, error : IO) : Int32
      flags = Flags.new
      parser = OptionParser.new do |options|
        options.banner = "Usage: curl_impersonate #{method.downcase} URL [ITEM...] [options]\n\n#{ITEMS}"
        flags.define(options)
      end
      CLI.guard(parser, error) do
        items = arguments.dup
        parser.parse(items)
        if flags.help?
          output.puts parser
          next 0
        end
        url = items.shift? || raise ArgumentError.new("#{method.downcase} needs a URL")
        call = build(method, CLI.expand_url(url), items, flags.body_mode)
        flags.session { |session| call.execute(session, flags, output, error) }
      end
    end

    # Returns the request for *items*, with data fields encoded per *mode*.
    def self.build(method : String, url : String, items : Array(String), mode : Flags::BodyMode) : Call
      headers = {} of String => String
      params = URI::Params.new
      cookies = {} of String => String
      data = [] of {String, String}
      json = {} of String => JSON::Any
      files = [] of {String, String}
      items.each do |item|
        if item.starts_with?('+') && item.includes?('=')
          name, _, value = item.lchop.partition('=')
          cookies[name] = value
          next
        end
        separator, name, value = split(item)
        case separator
        when ":="
          json[name] = parse_json(item, value)
        when "==" then params.add(name, value)
        when "="  then data << {name, value}
        when "@"  then files << {name.presence || "file", value}
        when ":"
          raise ArgumentError.new("Header #{name} needs a value; use '#{name};' for an empty header") if value.empty?
          headers[name] = value
        else
          raise ArgumentError.new("Unknown request item: #{item}") unless value.empty?
          headers[name] = ""
        end
      end
      body = encode_body(mode, data, json, files)
      Call.new(method, url, headers: headers, params: params, cookies: cookies,
        json: body[:json], form: body[:form], multipart: body[:multipart])
    end

    private def self.encode_body(mode : Flags::BodyMode, data : Array({String, String}), json : Hash(String, JSON::Any), files : Array({String, String}))
      if mode.multipart? || !files.empty?
        raise ArgumentError.new("Raw JSON fields (:=) cannot be sent as multipart") unless json.empty?
        multipart = Multipart.new
        data.each { |(name, value)| multipart.add(name, value) }
        files.each do |(name, path)|
          raise ArgumentError.new("File not found: #{path}") unless File.file?(path)
          multipart.add_file(name, path)
        end
        {json: nil, form: nil, multipart: multipart}
      elsif mode.form?
        raise ArgumentError.new("Raw JSON fields (:=) cannot be sent as a form") unless json.empty?
        {json: nil, form: data.empty? ? nil : data.to_h, multipart: nil}
      elsif data.empty? && json.empty?
        {json: nil, form: nil, multipart: nil}
      else
        object = {} of String => JSON::Any
        data.each { |(name, value)| object[name] = JSON::Any.new(value) }
        {json: object.merge(json), form: nil, multipart: nil}
      end
    end

    # Returns the earliest separator of *item* with the text before and after it; an item
    # without separator raises.
    private def self.split(item : String) : {String, String, String}
      best = nil
      SEPARATORS.each do |separator|
        index = item.index(separator)
        best = {separator, index} if index && (best.nil? || index < best[1])
      end
      raise ArgumentError.new("Unknown request item: #{item}") unless best
      separator, index = best
      {separator, item[0, index], item[index + separator.size..]}
    end

    private def self.parse_json(item : String, value : String) : JSON::Any
      JSON.parse(value)
    rescue ex : JSON::ParseException
      raise ArgumentError.new("Invalid JSON in #{item}: #{ex.message}")
    end
  end
end
