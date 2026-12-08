# Limits

Every bound of kolo-http, with the reason for it.

| Limit | Value | Why |
|---|---|---|
| `Config.MaxRequestBody` of the gateway | 10 MiB; past it 413 | Memory and abuse: the gateway is a public endpoint |
| `Config.MaxResponseBody` of the gateway | 100 MiB; a larger declared body gets 502, a longer streamed one is cut off at it | Bandwidth: a peer cannot stream without end through the gateway |
| `Config.Timeout` of the gateway | 30 s; past it 504 | A slow or silent peer does not hold a request forever |
| `Config.TrustedProxies` | none; an IPv4-mapped address counts as its IPv4 address | Security: `X-Forwarded-*` from anyone else is replaced |
| Domain | a plain DNS name, no wildcard and no empty label | Correctness: a domain that can never match a host is refused at start |
| Upgraded connection (WebSocket) | `Timeout` bounds everything up to the `101`; then no time or size limit, and it holds one of the peer's streams (16 by default) | Upgrades are long lived by design; the peer should cap them |
| Request read and response write (`kolo-http-gateway`) | 40 s each, not on an upgraded connection | Slow clients do not hold the public server |
| Request headers (`Serve`) | 64 KiB, read within 10 s | Memory and slow clients |
| Idle HTTP connection (`Serve`) | closed after 1 minute | Streams are a bounded resource of the connection |
| Idle HTTP connections kept by `NewTransport` | 4 to the peer, 30 s each | Same |
| Label | 52 characters, the 32-byte key in lowercase base32 | DNS: a label holds at most 63 characters, case-insensitive |
| HTTP version | HTTP/1.1, one stream for each HTTP connection | Simplicity: the streams already multiplex |

The [Kolo documentation](https://docs.kolo.ciranda.dev/libraries/kolo-http/) has the same limits with examples.
