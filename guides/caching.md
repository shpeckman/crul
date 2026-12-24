# Caching

The `cache` option answers repeated requests from stored responses. A request is looked up by method, URL and body when its method is in `Cache#methods` (`GET` by default); a 2xx or 3xx response is stored. Streamed requests, requests with an `IO` or multipart body and all requests of a session with a `guard:` bypass the cache. Cookies of a cached response go to the session's jar, and `raise_for_status` applies as usual.

```crystal
cache = CurlImpersonate::FileCache.new("/tmp/http-cache", expires: 1.hour, ignored_params: ["utm_source"])
session = CurlImpersonate::Session.new(cache: cache)
session.get("https://example.com/feed")              # sent and stored
session.get("https://example.com/feed?utm_source=x") # from the cache
cache.clear
```

`cache: 1.hour` is short for a `FileCache` at the default path whose entries expire after an hour.

| Argument         | Default             | Meaning |
| ---------------- | ------------------- | ------- |
| `path`           | `Dir.tempdir/curl_impersonate_cache` | Directory of the entries (`FileCache` only) |
| `expires`        | `Time::Span.zero`   | Age after which an entry is dropped; zero keeps entries forever |
| `methods`        | `{"GET"}`           | Methods answered from the cache |
| `ignored_params` | none                | Query parameters that do not tell URLs apart |

`FileCache` keeps one JSON file per entry and writes it atomically; unreadable entries are dropped.

## Custom stores

Other stores subclass `CurlImpersonate::Cache` and implement `get`, `set`, `delete` and `clear` over `Cache::Entry` values:

```crystal
class MemoryCache < CurlImpersonate::Cache
  @entries = {} of String => Entry

  def get(key : String) : Entry?
    @entries[key]?
  end

  def set(key : String, entry : Entry) : Nil
    @entries[key] = entry
  end

  def delete(key : String) : Nil
    @entries.delete(key)
  end

  def clear : Nil
    @entries.clear
  end
end

session = CurlImpersonate::Session.new(cache: MemoryCache.new(expires: 10.minutes))
```

`Cache#key(method, url, body)` returns the key of a request, for example to drop one entry:

```crystal
cache.delete(cache.key("GET", "https://example.com/feed"))
```
