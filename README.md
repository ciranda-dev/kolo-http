# kolo-http

HTTP between Kolo peers, and a gateway that lets a browser or any HTTP client reach a peer.

[![status: experimental](https://img.shields.io/badge/status-experimental-orange)](#status)
[![license: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![go: 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8)](go.mod)

## What it is

kolo-http carries [HTTP/1.1 (RFC 9112)](https://www.rfc-editor.org/info/rfc9112) over the streams of an authenticated Kolo connection, such as a [kolo-secure](https://github.com/ciranda-dev/kolo-secure) connection or a [kolo-swarm](https://github.com/ciranda-dev/kolo-swarm) peer. A peer serves an ordinary `http.Handler` with `Serve`, and the other side calls it with an ordinary `http.Client` whose transport is `NewTransport`. Each HTTP connection is one stream, already encrypted and bound to both peers' [kolo-id](https://github.com/ciranda-dev/kolo-id) keys, so there is no TLS of its own and the host in the URL is ignored.

A browser cannot open the UDP connections peers use. A `Gateway` answers HTTP for it: it runs on a public server, peers you admit dial it, and it forwards every request for `https://<label>.<domain>/` to the peer whose key the label names. A peer behind a NAT is reachable this way with no port open, which is what an OAuth callback, a webhook or a small web page served from a desktop app need. The gateway reads requests and responses as a reverse proxy does, so it sees their content: run your own, or one you trust.

It is Go only, standard library first (`net/http` and `net/http/httputil`), and builds without cgo.

## Install

```sh
go get github.com/ciranda-dev/kolo-http
```

## Quick start

On the peer that serves, over any connection `conn`:

```go
mux := http.NewServeMux()
mux.HandleFunc("GET /hello", func(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "hello, %s\n", r.RemoteAddr) // the caller's kolo-id key in hex
})
err := kolohttp.Serve(ctx, conn, mux) // until ctx ends or conn ends
```

On the other end of that connection:

```go
client := &http.Client{Transport: kolohttp.NewTransport(conn)}
resp, err := client.Get("http://peer/hello")
```

## Gateway

Run the command on a public host, behind a TLS proxy (or with `-tls-cert` and `-tls-key`), with a wildcard DNS record `*.gw.example.com` pointing at it:

```sh
go install github.com/ciranda-dev/kolo-http/cmd/kolo-http-gateway@latest
kolo-http-gateway -domain gw.example.com -allow peers.txt -identity gateway.key -listen 0.0.0.0:7448 -http 127.0.0.1:8080 -trusted-proxy 127.0.0.1
```

`peers.txt` lists the keys it serves, in hex, one per line. `-trusted-proxy` names the TLS proxy, so peers see the client's address first in `X-Forwarded-For` and `https` in `X-Forwarded-Proto`; leave it out when the gateway serves TLS itself. It prints its own key. A peer dials it and serves:

```go
conn, err := kolosecure.Dial(ctx, "gw.example.com:7448", id, gatewayKey, nil)
if err != nil {
	return err
}
fmt.Println("https://" + kolohttp.Label(id.PublicKey()) + ".gw.example.com/")
err = kolohttp.Serve(ctx, conn, mux)
```

Dial again when `Serve` returns: the newest connection of a key replaces the older one. `Attach` does not close the one it replaces; the command leaves it to end on its own. To embed the gateway in a program of your own, make one with `NewGateway`, call `Attach` for each connection your policy admits, and serve it with `http.Server`.

## API

| Symbol | What it does |
|---|---|
| `Conn` | The connection kolo-http needs: `*kolosecure.Conn` and `koloswarm.Conn` fit. `Serve` and `Listen` take every stream the peer opens, so give HTTP a connection of its own. |
| `Serve(ctx, conn, h)` | Answers the peer's requests with `h`, with header size and time limits. |
| `Listen(conn)` | The streams the peer opens as a `net.Listener`, for an `http.Server` of your own. |
| `NewTransport(conn)` | An `http.Transport` that sends every request to the peer of `conn`. |
| `Addr` | A stream's end: `Request.RemoteAddr` is the caller's key in hex. |
| `Label`, `ParseLabel` | A key as a 52-character DNS label (lowercase base32) and back. |
| `NewGateway`, `Gateway.Attach`, `Gateway.Attached` | The public side: routes `<label>.<domain>` to an attached peer. |
| `Config` | The gateway's limits, `MaxRequestBody` (10 MiB), `MaxResponseBody` (100 MiB) and `Timeout` (30 s), and its `TrustedProxies`. |

The gateway answers 404 for a host outside its domain, 502 when the peer is not attached or fails, 504 past `Timeout` and 413 for a request body over `MaxRequestBody`. A response that declares a body over `MaxResponseBody` gets 502, and a longer streamed one is cut off at the limit. `NewGateway` takes a domain only as a DNS name (no wildcard, no empty label), and an IPv4-mapped trusted proxy (`::ffff:127.0.0.1`) counts as its IPv4 address.

Upgrades such as WebSocket pass through: `Timeout` bounds everything up to the peer's `101 Switching Protocols`, and the upgraded connection then lasts until either side closes it, with no size limit. Each one holds one of the streams the peer accepts (16 at once by default in kolo-transport); while all of them are taken, the peer's other requests wait and end in 504, so a peer that accepts upgrades should cap them. The command's HTTP server also reads each request and writes each response within 40 seconds, limits an upgraded connection no longer has.

## Security notes

- The gateway is a public endpoint. `Attach` only peers your policy admits; the command refuses every key that is not in `-allow`. An open gateway is a free tunnel for anyone.
- The gateway decrypts the Kolo connection and handles plain HTTP, so it sees every request and response that crosses it. Use it for what may be seen by whoever runs it, or encrypt the content end to end above HTTP.
- The gateway's domain must be on the [Public Suffix List](https://publicsuffix.org) before it serves peers that do not trust each other. Each peer gets its own origin (`<label>.<domain>`), and the gateway drops the `Domain` attribute of every cookie a peer sets in a response, but a peer's own page can still set a cookie for the whole domain from JavaScript (`document.cookie` with `Domain=<domain>`), and the browser then sends it to every other peer. Only a public suffix stops that. Until the domain is listed, serve only peers that trust each other.
- `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` sent by a client are dropped and replaced by the gateway's own, except that from a proxy in `TrustedProxies` (`-trusted-proxy`) the gateway keeps the address it added to `X-Forwarded-For`, the last one, and its `X-Forwarded-Proto`. The peer then sees the client's address first and the proxy's after it. `X-Real-IP` and `True-Client-IP` are dropped. The peer's handler sees the gateway's key in `RemoteAddr`, never the client's: a request that came through the gateway is not authenticated by Kolo.
- A peer that keeps its connection open but stops serving makes the gateway's requests wait until `Timeout`.

## Documentation

- [Limits](docs/limits.md): every bound with its value and reason.
- [Kolo documentation](https://docs.kolo.ciranda.dev/libraries/kolo-http/): the same in English, Spanish and Portuguese, with the rest of the stack.

## Status

Experimental. The API may change before v1.0.0.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE) or the [MIT license](LICENSE-MIT), at your option.
