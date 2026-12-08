package kolohttp

import (
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Default limits of a Gateway.
const (
	DefaultMaxRequestBody  = 10 << 20
	DefaultMaxResponseBody = 100 << 20
	DefaultTimeout         = 30 * time.Second
)

// Config sets the limits of a Gateway. A zero field takes its default; a negative one is ErrInvalidConfig.
type Config struct {
	// MaxRequestBody caps the body a client may send to a peer, in bytes. Default DefaultMaxRequestBody.
	MaxRequestBody int64
	// MaxResponseBody caps the body a peer may send back, in bytes. Default DefaultMaxResponseBody.
	MaxResponseBody int64
	// Timeout bounds one request, from its arrival to the end of the response body; for an upgrade, such as a
	// WebSocket, up to the peer's switch. Default DefaultTimeout.
	Timeout time.Duration
	// TrustedProxies are the addresses of the proxies in front of the Gateway, such as a TLS proxy on 127.0.0.1.
	// From them the last address of X-Forwarded-For and X-Forwarded-Proto are kept; from anyone else they are
	// replaced.
	TrustedProxies []netip.Prefix
}

var labelEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Label returns the DNS label that names pub at a Gateway: the key in lowercase base32 without padding, 52
// characters, so a peer's public address is https://<Label(pub)>.<domain>/.
func Label(pub ed25519.PublicKey) string {
	return strings.ToLower(labelEncoding.EncodeToString(pub))
}

// ParseLabel returns the key a label names, or ErrInvalidLabel. It takes only the exact form Label returns.
func ParseLabel(label string) (ed25519.PublicKey, error) {
	if len(label) != 52 || strings.ToLower(label) != label {
		return nil, ErrInvalidLabel
	}
	b, err := labelEncoding.DecodeString(strings.ToUpper(label))
	if err != nil || Label(b) != label {
		return nil, ErrInvalidLabel
	}
	return ed25519.PublicKey(b), nil
}

// Gateway is an http.Handler, run on a public HTTPS server, that forwards each request for <label>.<domain> to
// the attached peer whose key the label encodes. It is safe for concurrent use.
type Gateway struct {
	domain string
	cfg    Config

	mu    sync.Mutex
	peers map[string]*gatewayPeer
}

type gatewayPeer struct {
	conn  Conn
	proxy *httputil.ReverseProxy
	tr    *http.Transport
}

// NewGateway returns a Gateway for the hosts under domain, such as "gw.example.com". A nil cfg takes the defaults.
func NewGateway(domain string, cfg *Config) (*Gateway, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if !hostname(domain) {
		return nil, fmt.Errorf("%w: bad domain %q", ErrInvalidConfig, domain)
	}
	var c Config
	if cfg != nil {
		c = *cfg
	}
	if c.MaxRequestBody < 0 || c.MaxResponseBody < 0 || c.Timeout < 0 {
		return nil, fmt.Errorf("%w: negative limit", ErrInvalidConfig)
	}
	if slices.ContainsFunc(c.TrustedProxies, func(p netip.Prefix) bool { return !p.IsValid() }) {
		return nil, fmt.Errorf("%w: invalid trusted proxy", ErrInvalidConfig)
	}
	c.TrustedProxies = slices.Clone(c.TrustedProxies)
	for i, p := range c.TrustedProxies {
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("%w: trusted proxy %s mixes IPv4-mapped and IPv6 addresses", ErrInvalidConfig, p)
			}
			c.TrustedProxies[i] = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
	}
	if c.MaxRequestBody == 0 {
		c.MaxRequestBody = DefaultMaxRequestBody
	}
	if c.MaxResponseBody == 0 {
		c.MaxResponseBody = DefaultMaxResponseBody
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	return &Gateway{domain: domain, cfg: c, peers: make(map[string]*gatewayPeer)}, nil
}

// Attach makes conn the route to its peer's key until conn ends or another connection of that key is attached.
// Call it only for keys your own policy admits: the Gateway serves every attached peer. It does not close a
// connection it replaces: close it yourself when nothing else uses it.
func (g *Gateway) Attach(conn Conn) {
	label := Label(conn.RemotePublicKey())
	tr := NewTransport(conn)
	p := &gatewayPeer{conn: conn, tr: tr, proxy: g.newProxy(tr)}
	g.mu.Lock()
	old := g.peers[label]
	g.peers[label] = p
	g.mu.Unlock()
	if old != nil {
		old.tr.CloseIdleConnections()
	}
	context.AfterFunc(conn.Context(), func() {
		g.mu.Lock()
		if g.peers[label] == p {
			delete(g.peers, label)
		}
		g.mu.Unlock()
		tr.CloseIdleConnections()
	})
}

// Attached reports whether a live connection to pub is attached.
func (g *Gateway) Attached(pub ed25519.PublicKey) bool {
	return g.peer(Label(pub)) != nil
}

func (g *Gateway) peer(label string) *gatewayPeer {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.peers[label]
	if p == nil || p.conn.Context().Err() != nil {
		return nil
	}
	return p
}

// ServeHTTP forwards r to the peer its host names, or answers 404 for a host outside the domain, 502 when the peer
// is not attached or fails, 504 past Config.Timeout and 413 for a body over Config.MaxRequestBody. A response that
// declares a body over Config.MaxResponseBody gets 502, and a longer streamed one is cut off at the limit. An
// upgraded connection, such as a WebSocket, lasts until either side closes it.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	label, ok := g.label(r.Host)
	if !ok {
		http.Error(w, "unknown host", http.StatusNotFound)
		return
	}
	p := g.peer(label)
	if p == nil {
		http.Error(w, "peer not connected", http.StatusBadGateway)
		return
	}
	if r.ContentLength > g.cfg.MaxRequestBody {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, g.cfg.MaxRequestBody)
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	t := time.AfterFunc(g.cfg.Timeout, func() { cancel(context.DeadlineExceeded) })
	defer t.Stop()
	p.proxy.ServeHTTP(w, r.WithContext(context.WithValue(ctx, timerKey{}, t)))
}

// timerKey holds a request's Timeout timer, which a switch to another protocol stops.
type timerKey struct{}

// hostname reports whether s is a DNS name of letters, digits and hyphens, with no empty label.
func hostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// label returns the label of host when host is <label>.<domain> with one label that names a key.
func (g *Gateway) label(host string) (string, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	label, ok := strings.CutSuffix(host, "."+g.domain)
	if !ok {
		return "", false
	}
	if _, err := ParseLabel(label); err != nil {
		return "", false
	}
	return label, true
}

func (g *Gateway) newProxy(tr *http.Transport) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "peer"
			pr.Out.Header.Del("X-Real-Ip")
			pr.Out.Header.Del("True-Client-Ip")
			trusted := g.trusted(pr.In.RemoteAddr)
			if trusted {
				if client, err := netip.ParseAddr(lastForwardedFor(pr.In.Header)); err == nil {
					pr.Out.Header.Set("X-Forwarded-For", client.String())
				}
			}
			pr.SetXForwarded()
			if proto := last(pr.In.Header.Values("X-Forwarded-Proto")); trusted && (proto == "http" || proto == "https") {
				pr.Out.Header.Set("X-Forwarded-Proto", proto)
			}
		},
		Transport:      tr,
		ModifyResponse: g.checkResponse,
		ErrorHandler:   proxyError,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
}

// trusted reports whether addr, a request's RemoteAddr, is one of Config.TrustedProxies.
func (g *Gateway) trusted(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(g.cfg.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(ap.Addr().Unmap()) })
}

// lastForwardedFor returns the last address of h's X-Forwarded-For: the one a trusted proxy added, unlike those
// before it, which its client wrote.
func lastForwardedFor(h http.Header) string {
	list := last(h.Values("X-Forwarded-For"))
	return strings.TrimSpace(list[strings.LastIndexByte(list, ',')+1:])
}

func last(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

func (g *Gateway) checkResponse(resp *http.Response) error {
	hostOnlyCookies(resp.Header)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if t, _ := resp.Request.Context().Value(timerKey{}).(*time.Timer); t == nil || !t.Stop() {
			return context.DeadlineExceeded
		}
		return nil
	}
	if resp.ContentLength > g.cfg.MaxResponseBody {
		return errResponseTooLarge
	}
	resp.Body = &limitedBody{rc: resp.Body, n: g.cfg.MaxResponseBody}
	return nil
}

// hostOnlyCookies drops the Domain attribute of every cookie a peer sets, so one peer cannot set cookies on its
// siblings' hosts under the shared domain. The rest of each cookie passes as the peer wrote it.
func hostOnlyCookies(h http.Header) {
	cookies := h["Set-Cookie"]
	for i, v := range cookies {
		parts := strings.Split(v, ";")
		attrs := slices.DeleteFunc(parts[1:], func(a string) bool {
			name, _, _ := strings.Cut(a, "=")
			return strings.EqualFold(strings.TrimSpace(name), "domain")
		})
		cookies[i] = strings.Join(append(parts[:1], attrs...), ";")
	}
}

var errResponseTooLarge = errors.New("kolohttp: response body too large")

func proxyError(w http.ResponseWriter, r *http.Request, err error) {
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(context.Cause(r.Context()), context.DeadlineExceeded):
		http.Error(w, "peer timed out", http.StatusGatewayTimeout)
	default:
		http.Error(w, "peer failed", http.StatusBadGateway)
	}
}

type limitedBody struct {
	rc io.ReadCloser
	n  int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.n <= 0 {
		// At the limit, the body is within it only if it ends here.
		var one [1]byte
		n, err := b.rc.Read(one[:])
		if n > 0 {
			return 0, errResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.n+1 {
		p = p[:b.n+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.n {
		n, err = int(b.n), errResponseTooLarge
	}
	b.n -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }
