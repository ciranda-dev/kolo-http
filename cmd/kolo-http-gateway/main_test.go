package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kolohttp "github.com/ciranda-dev/kolo-http"
	koloid "github.com/ciranda-dev/kolo-id"
	kolosecure "github.com/ciranda-dev/kolo-secure"
)

func TestGateway(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	peer, _ := koloid.Generate()
	stranger, _ := koloid.Generate()
	allow := filepath.Join(dir, "allow")
	os.WriteFile(allow, []byte("# peers\n"+peer.PublicKeyString()+"\n"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	type addrs struct{ kolo, web net.Addr }
	ready := make(chan addrs, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-domain", "gw.example", "-allow", allow, "-identity", filepath.Join(dir, "gw.key"),
			"-listen", "127.0.0.1:0", "-http", "127.0.0.1:0", "-trusted-proxy", "::1, 127.0.0.1"}, io.Discard, func(k, w net.Addr) { ready <- addrs{k, w} })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	var a addrs
	select {
	case a = <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	gwKey, err := koloid.Load(filepath.Join(dir, "gw.key"))
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []*koloid.Identity{peer, stranger} {
		c, err := kolosecure.Dial(ctx, a.kolo.String(), id, gwKey.PublicKey(), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go kolohttp.Serve(ctx, c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello over "+r.Header.Get("X-Forwarded-Proto"))
		}))
	}

	get := func(id *koloid.Identity) (int, string) {
		r, _ := http.NewRequest("GET", "http://"+a.web.String()+"/", nil)
		r.Host = kolohttp.Label(id.PublicKey()) + ".gw.example"
		r.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, body := get(peer)
		if code == 200 && body == "hello over https" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("allowed peer: %d %q", code, body)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code, _ := get(stranger); code != http.StatusBadGateway {
		t.Fatalf("stranger: %d, want 502", code)
	}
}

func TestFlags(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("zz\n"), 0o600)
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o600)
	good := filepath.Join(dir, "good")
	id, _ := koloid.Generate()
	os.WriteFile(good, []byte(id.PublicKeyString()+"\n"), 0o600)
	for _, args := range [][]string{
		{"-allow", bad},
		{"-domain", "gw.example"},
		{"-domain", "gw.example", "-allow", bad},
		{"-domain", "gw.example", "-allow", empty},
		{"-domain", "gw.example", "-allow", empty, "-tls-cert", "c.pem"},
		{"-domain", "gw.example", "-allow", good, "-trusted-proxy", "localhost"},
		{"-domain", "gw.example", "-allow", good, "-trusted-proxy", "127.0.0.1/33"},
	} {
		if err := run(context.Background(), args, io.Discard, nil); err == nil {
			t.Errorf("run(%s) = nil", strings.Join(args, " "))
		}
	}
}
