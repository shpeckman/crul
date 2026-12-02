module CurlImpersonate
  # A `multipart/form-data` request body.
  #
  # ```
  # form = CurlImpersonate::Multipart.new
  #   .add("name", "value")
  #   .add_file("upload", "photo.jpg", content_type: "image/jpeg")
  # session.post("https://httpbin.org/post", multipart: form)
  # ```
  class Multipart
    private record Part,
      name : String,
      data : Bytes?,
      path : String?,
      content_type : String?,
      filename : String?

    @parts = [] of Part

    # Adds a field named *name* with *value*.
    def add(name : String, value : String | Bytes, content_type : String? = nil, filename : String? = nil) : self
      @parts << Part.new(name, value.to_slice, nil, content_type, filename)
      self
    end

    # Adds a field named *name* whose content libcurl reads from the file at *path* while sending.
    def add_file(name : String, path : String | Path, content_type : String? = nil, filename : String? = File.basename(path)) : self
      @parts << Part.new(name, nil, path.to_s, content_type, filename)
      self
    end

    # :nodoc:
    # A `curl_mime` owned by the `Curl` it was built for.
    struct Handle
      def initialize(@mime : LibCurl::Mime)
      end

      def to_unsafe : LibCurl::Mime
        @mime
      end

      def free : Nil
        LibCurl.mime_free(@mime)
      end
    end

    protected def build(curl : Curl) : Handle
      handle = Handle.new(LibCurl.mime_init(curl.handle))
      @parts.each do |part|
        mime_part = LibCurl.mime_addpart(handle)
        check LibCurl.mime_name(mime_part, part.name)
        if data = part.data
          check LibCurl.mime_data(mime_part, data, data.size)
        end
        part.path.try { |path| check LibCurl.mime_filedata(mime_part, path) }
        part.content_type.try { |type| check LibCurl.mime_type(mime_part, type) }
        part.filename.try { |filename| check LibCurl.mime_filename(mime_part, filename) }
      end
      handle
    rescue ex
      handle.try &.free
      raise ex
    end

    private def check(code : Code) : Nil
      raise Error.from(code, action: "build multipart body") unless code.ok?
    end
  end
end
