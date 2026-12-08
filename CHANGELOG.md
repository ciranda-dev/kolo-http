# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-08

### Added

- `Serve`, `Listen` and `NewTransport`: HTTP/1.1 over the streams of a Kolo connection, one stream per HTTP connection.
- `Gateway`: a public `http.Handler` that forwards requests for `<label>.<domain>` to the attached peer of that key,
  with limits on request body, response body and time, host-only cookies (only the `Domain` attribute is dropped) and
  its own `X-Forwarded-*` headers. A response that declares a body over the limit gets 502, and a longer streamed one
  is cut off at it.
  Upgrades such as WebSocket pass through, with `Timeout` bounding everything up to the switch.
  `Config.TrustedProxies` keeps the client address and `X-Forwarded-Proto` that a proxy in front adds.
  `X-Real-IP` and `True-Client-IP` are dropped.
- `Label` and `ParseLabel`: a key as a DNS label.
- `cmd/kolo-http-gateway`: the gateway as a command, with an allow list of peer keys, `-trusted-proxy` for the TLS
  proxy in front and read and write timeouts on its HTTP server.
