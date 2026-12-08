// Package kolohttp carries HTTP/1.1 over an authenticated Kolo connection, and lets a browser or any HTTP client
// reach a peer through a public Gateway.
//
// Each request and its response use streams of the connection, so a peer serves an ordinary http.Handler with
// Serve and calls the other side with an ordinary http.Client whose Transport is NewTransport. The streams are
// already encrypted and bound to both peers' kolo-id keys: use http:// URLs; the host part is ignored.
//
// A Gateway is the public side for clients that do not speak Kolo, such as a browser or a webhook sender. A peer
// dials the Gateway and the application attaches that connection; the Gateway then forwards every request for
// https://<label>.<domain>/ to the peer whose key the label encodes (Label), with limits on size and time.
//
// Experimental: the API may change before v1.0.0.
package kolohttp
