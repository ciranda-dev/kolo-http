package kolohttp

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"time"

	kolotransport "github.com/ciranda-dev/kolo-transport"
)

// Conn is an authenticated connection to one peer, such as a *kolosecure.Conn or a koloswarm.Conn; RemotePublicKey
// must return the key the peer proved in the end-to-end handshake.
type Conn interface {
	RemotePublicKey() ed25519.PublicKey
	OpenStream(ctx context.Context) (*kolotransport.Stream, error)
	AcceptStream(ctx context.Context) (*kolotransport.Stream, error)
	Context() context.Context
}

// Addr is the address of a stream's end: a peer's kolo-id key. It prints as the key in hex, so a handler served by
// Serve finds the caller's key in Request.RemoteAddr.
type Addr struct {
	Key ed25519.PublicKey
}

// Network returns "kolo".
func (Addr) Network() string { return "kolo" }

// String returns the key in hex.
func (a Addr) String() string { return hex.EncodeToString(a.Key) }

type streamConn struct {
	*kolotransport.Stream
	remote Addr
}

func (c *streamConn) LocalAddr() net.Addr  { return Addr{} }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

// Close ends both directions; Stream.Close alone ends only the sending one.
func (c *streamConn) Close() error {
	err := c.Stream.Close()
	c.Stream.CancelRead(0)
	return err
}

type listener struct {
	conn   Conn
	ctx    context.Context
	cancel context.CancelFunc
}

// Listen returns a net.Listener whose connections are the bidirectional streams the peer of conn opens, for an
// http.Server of your own. Closing it does not close conn. It takes every stream the peer opens, so conn carries
// HTTP only.
func Listen(conn Conn) net.Listener {
	ctx, cancel := context.WithCancel(conn.Context())
	return &listener{conn: conn, ctx: ctx, cancel: cancel}
}

func (l *listener) Accept() (net.Conn, error) {
	st, err := l.conn.AcceptStream(l.ctx)
	if err != nil {
		if l.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	return &streamConn{Stream: st, remote: Addr{Key: l.conn.RemotePublicKey()}}, nil
}

func (l *listener) Close() error   { l.cancel(); return nil }
func (l *listener) Addr() net.Addr { return Addr{} }

// Serve answers the requests the peer of conn sends with h until ctx is canceled or conn ends, then closes the
// streams it was serving. It returns ctx's error, or the error that ended conn. Like Listen, it takes every stream
// the peer opens, so conn carries HTTP only.
func Serve(ctx context.Context, conn Conn, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err := srv.Serve(Listen(conn))
	srv.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, net.ErrClosed) {
		return context.Cause(conn.Context())
	}
	return err
}

// NewTransport returns an http.Transport that sends every request to the peer of conn, one stream per HTTP
// connection, whatever the URL's host. It uses no proxy and no TLS of its own: the stream is already encrypted.
func NewTransport(conn Conn) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			st, err := conn.OpenStream(ctx)
			if err != nil {
				return nil, err
			}
			return &streamConn{Stream: st, remote: Addr{Key: conn.RemotePublicKey()}}, nil
		},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
}
