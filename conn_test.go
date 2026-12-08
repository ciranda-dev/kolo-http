package kolohttp

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func echo(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	fmt.Fprintf(w, "%s %s from=%s host=%s body=%s", r.Method, r.URL.Path, r.RemoteAddr, r.Host, body)
}

func serve(t *testing.T, conn Conn, h http.Handler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, conn, h) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err == nil {
			t.Error("Serve returned nil")
		}
	})
}

func TestRoundTrip(t *testing.T) {
	checkGoroutines(t)
	a, b := identity(t), identity(t)
	ab, ba := pair(t, a, b)
	serve(t, ba, http.HandlerFunc(echo))
	tr := NewTransport(ab)
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}

	resp, err := client.Post("http://anything.example/hello", "text/plain", strings.NewReader("hi"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	want := "POST /hello from=" + hex.EncodeToString(a.PublicKey()) + " host=anything.example body=hi"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestConcurrentRequests(t *testing.T) {
	checkGoroutines(t)
	ab, ba := pair(t, identity(t), identity(t))
	serve(t, ba, http.HandlerFunc(echo))
	tr := NewTransport(ab)
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			resp, err := client.Get(fmt.Sprintf("http://peer/%d", i))
			if err != nil {
				t.Error(err)
				return
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !strings.HasPrefix(string(got), fmt.Sprintf("GET /%d ", i)) {
				t.Errorf("request %d got %q", i, got)
			}
		})
	}
	wg.Wait()
}

func TestServeEndsWithConn(t *testing.T) {
	checkGoroutines(t)
	ab, ba := pair(t, identity(t), identity(t))
	done := make(chan error, 1)
	go func() { done <- Serve(context.Background(), ba, http.HandlerFunc(echo)) }()
	ab.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve returned nil")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the connection ended")
	}
}

func TestAddr(t *testing.T) {
	key := identity(t).PublicKey()
	a := Addr{Key: key}
	if a.Network() != "kolo" || a.String() != hex.EncodeToString(key) {
		t.Fatalf("Addr = %s %s", a.Network(), a)
	}
}
