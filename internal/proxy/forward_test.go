package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestForwardTarget(t *testing.T) {
	for _, tc := range []struct{ uri, target string }{
		{"http://example.com/path?q=1", "example.com:80"},
		{"http://example.com:8080/", "example.com:8080"},
		{"http://example.com:00080/", "example.com:80"},
		{"http://[2001:4860:4860::8888]/", "[2001:4860:4860::8888]:80"},
	} {
		t.Run(tc.uri, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.uri, nil)
			r.Host = "untrusted-host.example"
			got, err := forwardTarget(r)
			if err != nil || got != tc.target {
				t.Fatalf("target = %q, %v; want %q", got, err, tc.target)
			}
		})
	}
	for _, uri := range []string{"/relative", "https://example.com/", "ftp://example.com/", "http://user:secret@example.com/", "http://example.com:0/", "http://example.com:65536/", "http://example.com:/", "http://example.com/#fragment", "http://[example.com]/"} {
		t.Run("reject "+uri, func(t *testing.T) {
			u, err := url.Parse(uri)
			if err != nil {
				return
			}
			if _, err := forwardTarget(&http.Request{URL: u}); err == nil {
				t.Fatalf("accepted %s", uri)
			}
		})
	}
}

type staticForwardResolver struct {
	ips []net.IPAddr
	err error
}

func (r staticForwardResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.ips, r.err
}

func TestForwardResolutionRejectsPrivateOrMixedAnswers(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "0.0.0.0", "224.0.0.1", "ff02::1"} {
		t.Run(ip, func(t *testing.T) {
			resolver := staticForwardResolver{ips: []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP(ip)}}}
			_, err := resolveForwardAddresses(context.Background(), "example.com:80", resolver, nil)
			if !errors.Is(err, errForbiddenForwardTarget) {
				t.Fatalf("expected forbidden target for %s, got %v", ip, err)
			}
		})
	}
}

func TestForwardResolutionPinsIPsAndRetainsExplicitMeshPolicy(t *testing.T) {
	resolver := staticForwardResolver{ips: []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}}
	got, err := resolveForwardAddresses(context.Background(), "example.com:8080", resolver, nil)
	if err != nil || len(got) != 1 || got[0] != "93.184.216.34:8080" {
		t.Fatalf("expected a pinned IP, got %v, %v", got, err)
	}
	resolver.ips = []net.IPAddr{{IP: net.ParseIP("10.200.0.7")}}
	if _, err := resolveForwardAddresses(context.Background(), "mesh.example:80", resolver, nil); !errors.Is(err, errForbiddenForwardTarget) {
		t.Fatalf("mesh was implicitly allowed: %v", err)
	}
	allowed := func(ip net.IP) bool { return ip.Equal(net.ParseIP("10.200.0.7")) }
	if _, err := resolveForwardAddresses(context.Background(), "mesh.example:80", resolver, allowed); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"localhost:80", "LOCALHOST.:80", "host.local:80", "host.localhost:80"} {
		if _, err := resolveForwardAddresses(context.Background(), host, resolver, allowed); !errors.Is(err, errForbiddenForwardTarget) {
			t.Fatalf("accepted private hostname %s", host)
		}
	}
	for _, resolver := range []staticForwardResolver{{}, {err: errors.New("DNS unavailable")}} {
		if _, err := resolveForwardAddresses(context.Background(), "example.com:80", resolver, nil); err == nil {
			t.Fatal("resolution failure was accepted")
		}
	}
}

func forwardFixture(t *testing.T, origin http.Handler) (*http.Client, string) {
	t.Helper()
	target := httptest.NewServer(origin)
	t.Cleanup(target.Close)
	targetURL, _ := url.Parse(target.URL)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveForwardHTTP(w, r, func(ctx context.Context, target string) (net.Conn, error) {
			if target != "example.com:80" {
				return nil, errors.New("unexpected destination")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", targetURL.Host)
		})
	}))
	t.Cleanup(proxy.Close)
	proxyURL, _ := url.Parse(proxy.URL)
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, proxyURL.Host
}

func TestForwardHTTPPreservesRequestAndStripsProxyCredentials(t *testing.T) {
	observed := make(chan *http.Request, 1)
	body := make(chan string, 1)
	client, _ := forwardFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		observed <- r.Clone(context.Background())
		body <- string(data)
		w.Header().Set("Connection", "X-Response-Hop")
		w.Header().Set("X-Response-Hop", "remove-me")
		w.Header().Set("Proxy-Authenticate", "remove-me")
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte("origin-response"))
	}))
	r, _ := http.NewRequest(http.MethodPost, "http://example.com/a%2Fb?x=1&x=2&q=a%2Bb", strings.NewReader("request-body"))
	r.Header.Set("Proxy-Authorization", "Basic fixture-proxy-token")
	r.Header.Set("Authorization", "Bearer fixture-origin-token")
	r.Header.Set("Connection", "X-Request-Hop")
	r.Header.Set("X-Request-Hop", "remove-me")
	r.Header.Set("Forwarded", "for=private-client")
	r.Header.Set("X-Forwarded-For", "private-client")
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated || string(data) != "origin-response" {
		t.Fatalf("response = %d %q", resp.StatusCode, data)
	}
	request := <-observed
	if request.Host != "example.com" || request.Method != http.MethodPost || request.RequestURI != "/a%2Fb?x=1&x=2&q=a%2Bb" || <-body != "request-body" {
		t.Fatalf("request changed: %#v", request)
	}
	for _, key := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Request-Hop", "Forwarded", "X-Forwarded-For"} {
		if request.Header.Get(key) != "" {
			t.Fatalf("forwarded hop or proxy header %s", key)
		}
	}
	if request.Header.Get("Authorization") != "Bearer fixture-origin-token" {
		t.Fatal("origin authorization was removed")
	}
	if resp.Header.Get("Proxy-Authenticate") != "" || resp.Header.Get("X-Response-Hop") != "" {
		t.Fatalf("upstream hop headers reached the client: %v", resp.Header)
	}
}

func TestForwardHTTPDoesNotFollowRedirects(t *testing.T) {
	client, _ := forwardFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://127.0.0.1/private")
		w.WriteHeader(http.StatusFound)
	}))
	resp, err := client.Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://127.0.0.1/private" {
		t.Fatal("redirect response was changed or followed")
	}
}

func TestForwardHTTPRejectsInvalidTargetsAndUnavailableUpstream(t *testing.T) {
	for _, tc := range []struct {
		uri  string
		err  error
		code int
	}{
		{"/relative", nil, http.StatusBadRequest},
		{"https://example.com/", nil, http.StatusBadRequest},
		{"http://example.com/", errForbiddenForwardTarget, http.StatusForbidden},
		{"http://example.com/", errors.New("upstream unavailable"), http.StatusBadGateway},
	} {
		t.Run(tc.uri+http.StatusText(tc.code), func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.uri, nil)
			w := httptest.NewRecorder()
			serveForwardHTTP(w, r, func(context.Context, string) (net.Conn, error) {
				if tc.err == nil {
					t.Error("invalid request attempted a dial")
				}
				return nil, tc.err
			})
			if w.Code != tc.code {
				t.Fatalf("status = %d, want %d", w.Code, tc.code)
			}
		})
	}
}

func TestForwardWebSocketUpgradeRelaysBufferedAndBidirectionalData(t *testing.T) {
	client, proxyAddress := forwardFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "invalid upgrade headers", http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nupstream-first")
		rw.Flush()
		io.Copy(conn, rw)
	}))
	_ = client
	conn, err := net.DialTimeout("tcp", proxyAddress, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET http://example.com/socket HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nProxy-Authorization: fixture-token\r\n\r\n")
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", response.StatusCode)
	}
	first := make([]byte, len("upstream-first"))
	if _, err := io.ReadFull(reader, first); err != nil || string(first) != "upstream-first" {
		t.Fatalf("lost buffered bytes: %q, %v", first, err)
	}
	io.WriteString(conn, "client-data")
	echo := make([]byte, len("client-data"))
	if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != "client-data" {
		t.Fatalf("relay failed: %q, %v", echo, err)
	}
}
