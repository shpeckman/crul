# Cookies

`Session#cookies` is a `CookieJar`, an `Enumerable(HTTP::Cookie)`. Cookies set by responses are kept per domain and path, and sent only to matching requests:

```crystal
jar = session.cookies
jar["token"] = "abc"                                   # no domain: sent to every host
jar["token"]?                                          # => "abc"
jar.set("lang", "en", "example.com", "/docs", secure: true)
jar << HTTP::Cookie.new("theme", "dark", domain: "example.com")
jar.update({"a" => "1", "b" => "2"})
jar.get("sid", "example.com")                          # value for one domain
jar.to_h("example.com")                                # => {"lang" => "en", ...}
jar.delete("sid", "example.com")
jar.clear("example.com")                               # one domain; clear without arguments empties the jar
jar.each { |cookie| puts "#{cookie.domain} #{cookie.path} #{cookie.name}" }
```

| Method | Effect |
| ------ | ------ |
| `[](name)`, `[]?(name)` | Value of the cookie named *name*; `[]` raises `KeyError` when missing |
| `get(name, domain = nil, path = nil)` | Value of the cookie, optionally for one domain and path |
| `[]=(name, value)` | Sets a cookie without a domain, sent to every host |
| `set(name, value, domain = nil, path = "/", *, secure, http_only, expires)` | Sets a scoped cookie |
| `<<(cookie)` | Adds an `HTTP::Cookie`; without a domain it is sent to every host |
| `update(cookies)` | Adds a `Hash(String, String)` or `HTTP::Cookie`s |
| `delete(name, domain = nil, path = nil)` | Removes matching cookies |
| `clear(domain = nil, path = nil)` | Removes the cookies of a domain and path, or all of them |
| `to_h(domain = nil, path = nil)` | Names and values, optionally for one domain and path |

`jar[name]` and `jar.get(name)` raise `CookieConflict` when the name has different values for several domains or paths; pass the domain and path to choose.

The `cookies:` option adds cookies without a domain: on a session it seeds the jar, on a request it is sent with that request only. Cookies set while following redirects are kept. `discard_cookies: true` leaves the jar unchanged by a request, or by every request of a session.

Each `Response#cookies` holds the cookies that response set.
