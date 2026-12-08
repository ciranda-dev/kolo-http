package kolohttp

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	koloid "github.com/ciranda-dev/kolo-id"
	kolosecure "github.com/ciranda-dev/kolo-secure"
)

// checkGoroutines fails the test if goroutines it started are still running after its cleanups.
func checkGoroutines(t *testing.T) {
	t.Helper()
	before := goroutines()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			var leaked []string
			for id, stack := range goroutines() {
				if _, ok := before[id]; !ok {
					leaked = append(leaked, stack)
				}
			}
			if len(leaked) == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("%d goroutines leaked:\n%s", len(leaked), strings.Join(leaked, "\n\n"))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

func goroutines() map[string]string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	out := make(map[string]string)
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		header, _, _ := strings.Cut(g, "\n")
		id, _, _ := strings.Cut(strings.TrimPrefix(header, "goroutine "), " ")
		out[id] = g
	}
	return out
}

func identity(t *testing.T) *koloid.Identity {
	t.Helper()
	id, err := koloid.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// pair connects a dialer as a to a listener as b on loopback and returns both ends.
func pair(t *testing.T, a, b *koloid.Identity) (ab, ba *kolosecure.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, err := kolosecure.Listen(context.Background(), "127.0.0.1:0", b, nil)
	if err != nil {
		t.Fatal(err)
	}
	acc := make(chan *kolosecure.Conn, 1)
	go func() {
		c, _ := l.Accept(ctx)
		acc <- c
	}()
	ab, err = kolosecure.Dial(ctx, l.Addr().String(), a, b.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ba = <-acc
	if ba == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		ab.Close()
		ba.Close()
		l.Close()
	})
	return ab, ba
}
