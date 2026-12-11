package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestMeteredProxyStopsAtGrantedBytes(t *testing.T) {
	client, upstream := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	var remaining int64 = 5
	conn := &meteredConn{
		Conn: client, ctx: context.Background(), token: "fixture",
		charge: func(_ context.Context, _ string, requested int64) (int64, error) {
			allowed := min(requested, remaining)
			remaining -= allowed
			return allowed, nil
		},
	}
	received := make(chan string, 1)
	go func() {
		data := make([]byte, 3)
		_, _ = io.ReadFull(upstream, data)
		received <- string(data)
		_, _ = upstream.Write([]byte("response"))
	}()
	if written, err := conn.Write([]byte("abc")); written != 3 || err != nil {
		t.Fatalf("write = %d, %v", written, err)
	}
	if data := <-received; data != "abc" {
		t.Fatalf("upstream read = %q", data)
	}
	response := make([]byte, 16)
	n, err := conn.Read(response)
	if got := string(response[:n]); got != "re" || !errors.Is(err, errDataLimit) {
		t.Fatalf("read = %q, %v", got, err)
	}
}
