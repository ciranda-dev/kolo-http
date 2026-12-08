package kolohttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	koloid "github.com/ciranda-dev/kolo-id"
	kolosecure "github.com/ciranda-dev/kolo-secure"
)

const domain = "gw.example"

type gatewayEnv struct {
	gw     *Gateway
	srv    *httptest.Server
	peer   *koloid.Identity
	gwID   *koloid.Identity
	toPeer *kolosecure.Conn // the gateway's end of the peer's connection
}

// newGateway starts a Gateway on loopback with one peer attached that serves h.
func newGateway(t *testing.T, cfg *Config, h http.Handler) *gatewayEnv {
	t.Helper()
	gw, err := NewGateway(domain, cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &gatewayEnv{gw: gw, peer: identity(t), gwID: identity(t)}
	fromPeer, toPeer := pair(t, e.peer, e.gwID)
	e.toPeer = toPeer
	serve(t, fromPeer, h)
	gw.Attach(toPeer)
	e.srv = httptest.NewServer(gw)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *gatewayEnv) do(t *testing.T, host string, r *http.Request) (int, string) {
	t.Helper()
	r.Host = host
	resp, err := e.srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (e *gatewayEnv) get(t *testing.T, host, path string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest("GET", e.srv.URL+path, nil)
	return e.do(t, host, r)
}

func (e *gatewayEnv) host() string { return Label(e.peer.PublicKey()) + "." + domain }

func TestLabel(t *testing.T) {
	key := identity(t).PublicKey()
	l := Label(key)
	if len(l) != 52 || strings.ToLower(l) != l {
		t.Fatalf("Label = %q", l)
	}
	got, err := ParseLabel(l)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("ParseLabel = %x, %v", got, err)
	}
	for _, bad := range []string{"", strings.ToUpper(l), l[:51], l + "a", l[:51] + "9", l[:51] + "b"} {
		if _, err := ParseLabel(bad); !errors.Is(err, ErrInvalidLabel) {
			t.Errorf("ParseLabel(%q) = %v, want ErrInvalidLabel", bad, err)
		}
	}
}

func FuzzParseLabel(f *testing.F) {
	f.Add(Label(make([]byte, ed25519.PublicKeySize)))
	f.Add("x")
	f.Fuzz(func(t *testing.T, s string) {
		key, err := ParseLabel(s)
		if err == nil && (len(key) != ed25519.PublicKeySize || Label(key) != s) {
			t.Fatalf("ParseLabel(%q) = %x", s, key)
		}
	})
}

func TestNewGatewayConfig(t *testing.T) {
	for _, c := range []struct {
		domain string
		cfg    *Config
	}{
		{"", nil},
		{"gw.example:443", nil},
		{"https://gw.example", nil},
		{"*.gw.example", nil},
		{".gw.example", nil},
		{"gw..example", nil},
		{"gw example", nil},
		{"-gw.example", nil},
		{domain, &Config{MaxRequestBody: -1}},
		{domain, &Config{MaxResponseBody: -1}},
		{domain, &Config{Timeout: -1}},
		{domain, &Config{TrustedProxies: []netip.Prefix{{}}}},
		{domain, &Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("::ffff:0:0/80")}}},
	} {
		if _, err := NewGateway(c.domain, c.cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NewGateway(%q, %+v) = %v, want ErrInvalidConfig", c.domain, c.cfg, err)
		}
	}
}

func TestGatewayForwards(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s from=%s host=%s xff=%s", r.URL.Path, r.RemoteAddr, r.Host, r.Header.Values("X-Forwarded-For"))
	}))
	r, _ := http.NewRequest("GET", e.srv.URL+"/oauth/callback?code=1", nil)
	r.Header.Set("X-Forwarded-For", "6.6.6.6")
	code, body := e.do(t, strings.ToUpper(e.host())+".:8443", r)
	want := fmt.Sprintf("/oauth/callback from=%s host=%s xff=[127.0.0.1]", e.gwID.PublicKeyString(), strings.ToUpper(e.host())+".:8443")
	if code != 200 || body != want {
		t.Fatalf("got %d %q, want 200 %q", code, body, want)
	}
}

func TestGatewayTrustedProxies(t *testing.T) {
	checkGoroutines(t)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "xff=%s proto=%s real=%s", r.Header.Values("X-Forwarded-For"), r.Header.Get("X-Forwarded-Proto"),
			r.Header.Values("X-Real-Ip"))
	})
	for _, c := range []struct {
		trusted []netip.Prefix
		want    string
	}{
		{nil, "xff=[127.0.0.1] proto=http real=[]"},
		{[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, "xff=[127.0.0.1] proto=http real=[]"},
		{[]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, "xff=[203.0.113.7, 127.0.0.1] proto=https real=[]"},
		{[]netip.Prefix{netip.MustParsePrefix("::ffff:127.0.0.1/128")}, "xff=[203.0.113.7, 127.0.0.1] proto=https real=[]"},
	} {
		e := newGateway(t, &Config{TrustedProxies: c.trusted}, h)
		r, _ := http.NewRequest("GET", e.srv.URL+"/", nil)
		r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7") // the client wrote the first, the proxy the last
		r.Header.Add("X-Forwarded-Proto", "http")               // the client's, before the proxy's
		r.Header.Add("X-Forwarded-Proto", "https")
		r.Header.Set("X-Real-Ip", "6.6.6.6")
		if code, body := e.do(t, e.host(), r); code != 200 || body != c.want {
			t.Errorf("trusted %v: %d %q, want %q", c.trusted, code, body, c.want)
		}
	}
}

func TestGatewayUnknownHosts(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, nil, http.HandlerFunc(echo))
	other := Label(identity(t).PublicKey())
	for _, c := range []struct {
		host string
		code int
	}{
		{"gw.example", 404},
		{"example.com", 404},
		{"x" + e.host(), 404},
		{Label(e.peer.PublicKey()) + ".evil" + domain, 404},
		{"a." + e.host(), 404},
		{other + "." + domain, 502},
	} {
		if code, _ := e.get(t, c.host, "/"); code != c.code {
			t.Errorf("host %q: %d, want %d", c.host, code, c.code)
		}
	}
}

func TestGatewayDetachesEndedConn(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, nil, http.HandlerFunc(echo))
	if code, _ := e.get(t, e.host(), "/"); code != 200 {
		t.Fatalf("before close: %d", code)
	}
	e.toPeer.Close()
	deadline := time.Now().Add(5 * time.Second)
	for e.gw.Attached(e.peer.PublicKey()) {
		if time.Now().After(deadline) {
			t.Fatal("still attached after the connection ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, _ := e.get(t, e.host(), "/"); code != 502 {
		t.Fatalf("after close: %d, want 502", code)
	}
}

func TestGatewayReattach(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "old") }))
	fromPeer, toPeer := pair(t, e.peer, e.gwID)
	serve(t, fromPeer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "new") }))
	e.gw.Attach(toPeer)
	if _, body := e.get(t, e.host(), "/"); body != "new" {
		t.Fatalf("got %q, want the newest connection", body)
	}
	e.toPeer.Close()
	time.Sleep(50 * time.Millisecond)
	if _, body := e.get(t, e.host(), "/"); body != "new" {
		t.Fatalf("closing the old connection detached the new one: %q", body)
	}
}

func TestGatewayRequestLimit(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, &Config{MaxRequestBody: 10}, http.HandlerFunc(echo))
	r, _ := http.NewRequest("POST", e.srv.URL+"/", strings.NewReader("0123456789"))
	if code, body := e.do(t, e.host(), r); code != 200 || !strings.HasSuffix(body, "body=0123456789") {
		t.Fatalf("at the limit: %d %q", code, body)
	}
	r, _ = http.NewRequest("POST", e.srv.URL+"/", strings.NewReader("0123456789a"))
	if code, _ := e.do(t, e.host(), r); code != 413 {
		t.Fatalf("declared over the limit: %d, want 413", code)
	}
	r, _ = http.NewRequest("POST", e.srv.URL+"/", io.MultiReader(strings.NewReader("0123456789a")))
	r.ContentLength = -1
	if code, _ := e.do(t, e.host(), r); code == 200 {
		t.Fatal("chunked over the limit: 200")
	}
}

func TestGatewayResponseLimit(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, &Config{MaxResponseBody: 10}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exact" {
			io.WriteString(w, strings.Repeat("x", 10))
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond) // the end comes after the data, in a read of its own
			return
		}
		if r.URL.Path == "/declared" {
			w.Header().Set("Content-Length", "11")
		}
		io.WriteString(w, "x")
		w.(http.Flusher).Flush()
		io.WriteString(w, strings.Repeat("x", 10))
	}))
	if code, _ := e.get(t, e.host(), "/declared"); code != 502 {
		t.Fatalf("declared over the limit: %d, want 502", code)
	}
	exact, _ := http.NewRequest("GET", e.srv.URL+"/exact", nil)
	exact.Host = e.host()
	resp, err := e.srv.Client().Do(exact)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(body) != 10 || err != nil {
		t.Fatalf("streamed exactly the limit: %d, %d bytes, %v; want 200, 10 bytes, no error", resp.StatusCode, len(body), err)
	}
	r, _ := http.NewRequest("GET", e.srv.URL+"/streamed", nil)
	r.Host = e.host()
	resp, err = e.srv.Client().Do(r)
	if err == nil {
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if n > 10 {
			t.Fatalf("streamed %d bytes past a limit of 10", n)
		}
	}
}

func TestGatewayTimeout(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, &Config{Timeout: 100 * time.Millisecond}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	if code, _ := e.get(t, e.host(), "/"); code != 504 {
		t.Fatalf("got %d, want 504", code)
	}
}

// TestGatewayHostOnlyCookies checks that no cookie a peer sets through the gateway reaches another host: the
// gateway drops every Domain, the parent's and a sibling's alike.
func TestGatewayHostOnlyCookies(t *testing.T) {
	checkGoroutines(t)
	sibling := Label(identity(t).PublicKey()) + "." + domain
	e := newGateway(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Domain=gw.example; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "b=2; Secure")
		w.Header().Add("Set-Cookie", "c=3; Domain=."+sibling)
		w.Header().Add("Set-Cookie", "d=4; Priority=High; domain=gw.example; Expires=someday")
		w.Header().Add("Set-Cookie", "domain=5; Path=/")
	}))
	r, _ := http.NewRequest("GET", e.srv.URL+"/", nil)
	r.Host = e.host()
	resp, err := e.srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got := resp.Header.Values("Set-Cookie")
	want := []string{"a=1; Path=/; HttpOnly", "b=2; Secure", "c=3", "d=4; Priority=High; Expires=someday", "domain=5; Path=/"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Set-Cookie = %q, want %q", got, want)
	}
}

func TestGatewayCanceledServe(t *testing.T) {
	checkGoroutines(t)
	gw, _ := NewGateway(domain, &Config{Timeout: 200 * time.Millisecond})
	peer, gwID := identity(t), identity(t)
	fromPeer, toPeer := pair(t, peer, gwID)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, fromPeer, http.HandlerFunc(echo)) }()
	gw.Attach(toPeer)
	cancel()
	<-done
	srv := httptest.NewServer(gw)
	defer srv.Close()
	r, _ := http.NewRequest("GET", srv.URL+"/", nil)
	r.Host = Label(peer.PublicKey()) + "." + domain
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 504 {
		t.Fatalf("a peer that stopped serving: %d, want 504", resp.StatusCode)
	}
}

// upgrade sends a WebSocket-style upgrade request for host to the gateway at addr and returns the connection and
// the response.
func upgrade(t *testing.T, addr, host string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r, _ := http.NewRequest("GET", "http://"+host+"/ws", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	if err := r.Write(c); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, r)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Time{})
	return c, br, resp
}

// echoUpgrade switches to an echo of the bytes it gets, with a cookie for the whole gateway domain.
func echoUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "websocket" {
		http.Error(w, "no upgrade", http.StatusBadRequest)
		return
	}
	c, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
		"Set-Cookie: s=1; Domain=" + domain + "\r\n\r\n")
	brw.Flush()
	io.Copy(c, brw)
}

// TestGatewayUpgrade switches a request to a two-way connection that outlives Config.Timeout.
func TestGatewayUpgrade(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, &Config{Timeout: 100 * time.Millisecond}, http.HandlerFunc(echoUpgrade))
	c, br, resp := upgrade(t, e.srv.Listener.Addr().String(), e.host())
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("got %d, want 101", resp.StatusCode)
	}
	if got := resp.Header.Values("Set-Cookie"); fmt.Sprint(got) != "[s=1]" {
		t.Fatalf("Set-Cookie on the switch = %q, want host-only", got)
	}
	time.Sleep(300 * time.Millisecond)
	for _, msg := range []string{"ping", "pong"} {
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(br, got); err != nil || string(got) != msg {
			t.Fatalf("echo %q: %q, %v", msg, got, err)
		}
	}
}

// TestGatewayUpgradeTimeout answers 504 when the peer never answers an upgrade.
func TestGatewayUpgradeTimeout(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, &Config{Timeout: 100 * time.Millisecond}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	_, _, resp := upgrade(t, e.srv.Listener.Addr().String(), e.host())
	resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("got %d, want 504", resp.StatusCode)
	}
}

// TestGatewayUpgradeStreamsFull answers 504 within Config.Timeout when upgraded connections hold every stream the
// peer accepts.
func TestGatewayUpgradeStreamsFull(t *testing.T) {
	checkGoroutines(t)
	e := newGateway(t, &Config{Timeout: 300 * time.Millisecond}, http.HandlerFunc(echoUpgrade))
	for i := range 16 {
		if _, _, resp := upgrade(t, e.srv.Listener.Addr().String(), e.host()); resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("upgrade %d: %d", i, resp.StatusCode)
		}
	}
	if _, _, resp := upgrade(t, e.srv.Listener.Addr().String(), e.host()); resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("upgrade past the peer's streams: %d, want 504", resp.StatusCode)
	}
}
