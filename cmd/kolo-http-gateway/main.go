// Command kolo-http-gateway runs a kolohttp.Gateway: Kolo peers on an allow list dial it, and it forwards the HTTP
// requests for <label>.<domain> to them. Run it behind a TLS proxy, or give it a certificate with -tls-cert and
// -tls-key.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	kolohttp "github.com/ciranda-dev/kolo-http"
	koloid "github.com/ciranda-dev/kolo-id"
	kolosecure "github.com/ciranda-dev/kolo-secure"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, "kolo-http-gateway:", err)
		os.Exit(1)
	}
}

// run starts the gateway and blocks until ctx ends; ready, if set, gets the two bound addresses.
func run(ctx context.Context, args []string, out io.Writer, ready func(kolo, web net.Addr)) error {
	fl := flag.NewFlagSet("kolo-http-gateway", flag.ContinueOnError)
	fl.SetOutput(out)
	domain := fl.String("domain", "", "serve <label>.`domain`, such as gw.example.com (required)")
	allowPath := fl.String("allow", "", "`file` of the peer keys to serve, in hex, one per line (required)")
	keyPath := fl.String("identity", "gateway.key", "key `file`, created when missing")
	koloAddr := fl.String("listen", "0.0.0.0:7448", "UDP `address` where peers dial in")
	webAddr := fl.String("http", "127.0.0.1:8080", "TCP `address` of the HTTP server")
	certPath := fl.String("tls-cert", "", "certificate `file`; with -tls-key, serve HTTPS")
	tlsKeyPath := fl.String("tls-key", "", "private key `file` of -tls-cert")
	proxies := fl.String("trusted-proxy", "", "comma-separated `addresses` or prefixes of the TLS proxy in front, such as 127.0.0.1; the client address and X-Forwarded-Proto they add are kept")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *domain == "" || *allowPath == "" || (*certPath == "") != (*tlsKeyPath == "") {
		fl.Usage()
		return errors.New("-domain and -allow are required, and -tls-cert goes with -tls-key")
	}
	allow, err := loadAllow(*allowPath)
	if err != nil {
		return err
	}
	trusted, err := parsePrefixes(*proxies)
	if err != nil {
		return err
	}
	gw, err := kolohttp.NewGateway(*domain, &kolohttp.Config{TrustedProxies: trusted})
	if err != nil {
		return err
	}
	id, err := loadIdentity(*keyPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, err := kolosecure.Listen(ctx, *koloAddr, id, nil)
	if err != nil {
		return err
	}
	defer l.Close()
	web, err := net.Listen("tcp", *webAddr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       kolohttp.DefaultTimeout + 10*time.Second, // past the gateway's own 504
		WriteTimeout:      kolohttp.DefaultTimeout + 10*time.Second,
		IdleTimeout:       time.Minute,
	}
	fmt.Fprintf(out, "kolo-http-gateway: key %s, peers dial %s, http on %s\n", id.PublicKeyString(), l.Addr(), web.Addr())
	if ready != nil {
		ready(l.Addr(), web.Addr())
	}

	go accept(ctx, l, gw, allow)
	errc := make(chan error, 1)
	go func() {
		if *certPath != "" {
			errc <- srv.ServeTLS(web, *certPath, *tlsKeyPath)
		} else {
			errc <- srv.Serve(web)
		}
	}()
	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	shut, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	srv.Shutdown(shut)
	return err
}

func accept(ctx context.Context, l *kolosecure.Listener, gw *kolohttp.Gateway, allow map[string]bool) {
	for {
		c, err := l.Accept(ctx)
		if err != nil {
			return
		}
		if !allow[string(c.RemotePublicKey())] {
			c.CloseWithError(1, "not allowed")
			continue
		}
		gw.Attach(c)
	}
}

// parsePrefixes reads a comma-separated list of addresses and prefixes.
func parsePrefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for s := range strings.SplitSeq(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("-trusted-proxy: %q is not an address or a prefix", s)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

func loadAllow(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	allow := make(map[string]bool)
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, err := hex.DecodeString(line)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s:%d: not a key in hex", path, n)
		}
		allow[string(key)] = true
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(allow) == 0 {
		return nil, fmt.Errorf("%s: no keys", path)
	}
	return allow, nil
}

func loadIdentity(path string) (*koloid.Identity, error) {
	id, err := koloid.Load(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return id, err
	}
	if id, err = koloid.Generate(); err != nil {
		return nil, err
	}
	return id, id.SaveNew(path)
}
