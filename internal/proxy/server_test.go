package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/proxytoken"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuthenticatedTunnelsCloseAtCredentialExpiry(t *testing.T) {
	testAuthenticatedTunnelClosure(t, "expired")
}

func TestAuthenticatedTunnelsCloseWhenDeviceAccessEnds(t *testing.T) {
	for _, outcome := range []string{"revoked", "unavailable"} {
		t.Run(outcome, func(t *testing.T) { testAuthenticatedTunnelClosure(t, outcome) })
	}
}

func testAuthenticatedTunnelClosure(t *testing.T, outcome string) {
	t.Helper()
	for _, tc := range []struct {
		method, target, upgrade string
		status                  int
	}{
		{http.MethodConnect, "example.com:80", "", http.StatusOK},
		{http.MethodGet, "http://example.com/socket", "Connection: Upgrade\r\nUpgrade: websocket\r\n", http.StatusSwitchingProtocols},
	} {
		t.Run(tc.method, func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				conn, buffer, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				fmt.Fprint(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				if err := buffer.Flush(); err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, conn)
			}))
			defer origin.Close()
			signer, verifier := proxyTestCredentials(t)
			serverID, clusterID := uuid.New(), uuid.New()
			s := New(&config.Config{
				ProxyServerID: serverID.String(), TransportClusterID: clusterID.String(),
				ProxyMaxConnsPerUser: 1, ProxyHTTPForwardEnabled: true,
			}, verifier)
			var stopAccess atomic.Bool
			ttl := 2 * time.Second
			if outcome != "expired" {
				ttl = time.Minute
				s.RequireDeviceAccess(context.Background(), func(context.Context, string) (bool, error) {
					if stopAccess.Load() {
						if outcome == "unavailable" {
							return false, errors.New("test access provider unavailable")
						}
						return false, nil
					}
					return true, nil
				})
			}
			s.resolver = fixedResolver{ips: []net.IP{net.ParseIP("93.184.216.34")}}
			s.dialer = fixtureOriginDialer{origin: strings.TrimPrefix(origin.URL, "http://")}
			proxy := httptest.NewServer(s)
			defer proxy.Close()
			conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxy.URL, "http://"), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			token, err := signer.Issue(proxytoken.AudienceVPNProxy, uuid.New(), uuid.New(), serverID, clusterID, ttl)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: example.com:80\r\nProxy-Authorization: Bearer %s\r\n%s\r\n",
				tc.method, tc.target, token, tc.upgrade); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: tc.method})
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != tc.status {
				t.Fatalf("tunnel start = %d, want %d", response.StatusCode, tc.status)
			}
			stopAccess.Store(true)
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("expected proxy to close tunnel after %s, got %v", outcome, err)
			}
			if outcome != "expired" {
				request := httptest.NewRequest(tc.method, "http://example.com:80/", nil)
				request.Header.Set("Proxy-Authorization", "Bearer "+token)
				next := httptest.NewRecorder()
				s.ServeHTTP(next, request)
				want := http.StatusForbidden
				if outcome == "unavailable" {
					want = http.StatusServiceUnavailable
				}
				if next.Code != want {
					t.Fatalf("previously issued credential status = %d, want %d", next.Code, want)
				}
			}
		})
	}
}

const fixtureProxyUser = "9ece6049-5261-485e-9663-c97130aac708"

func authenticatedProxyFixture(t *testing.T, enabled bool) (*Server, string) {
	t.Helper()
	signer, verifier := proxyTestCredentials(t)
	serverID, clusterID := uuid.New(), uuid.New()
	cfg := &config.Config{
		ProxyServerID: serverID.String(), TransportClusterID: clusterID.String(),
		ConfigDir: t.TempDir(), ProxyMaxConnsPerUser: 2, ProxyHTTPForwardEnabled: enabled,
	}
	token, err := signer.Issue(proxytoken.AudienceVPNProxy, uuid.MustParse(fixtureProxyUser), uuid.New(), serverID, clusterID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return New(cfg, verifier), token
}

type fixtureOriginDialer struct{ origin string }

func (d fixtureOriginDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != "93.184.216.34:80" {
		return nil, fmt.Errorf("unexpected unpinned destination")
	}
	return (&net.Dialer{}).DialContext(ctx, network, d.origin)
}

func TestServerSignedForwardingPreservesOriginRequest(t *testing.T) {
	observed := make(chan string, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		observed <- r.Method + " " + r.Host + " " + r.RequestURI + " " + string(body) + " " + r.Header.Get("Proxy-Authorization") + " " + r.Header.Get("Authorization")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("fixture-origin"))
	}))
	defer origin.Close()
	s, token := authenticatedProxyFixture(t, true)
	s.resolver = fixedResolver{ips: []net.IP{net.ParseIP("93.184.216.34")}}
	s.dialer = fixtureOriginDialer{origin: strings.TrimPrefix(origin.URL, "http://")}
	proxy := httptest.NewServer(s)
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request, err := http.NewRequest(http.MethodPost, "http://example.com/a%2Fb?x=1&x=2", strings.NewReader("original-body"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Proxy-Authorization", "Bearer "+token)
	request.Header.Set("Authorization", "Bearer origin-only")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("signed forwarding status: %d", response.StatusCode)
	}
	if got := <-observed; got != "POST example.com /a%2Fb?x=1&x=2 original-body  Bearer origin-only" {
		t.Fatalf("origin request changed or proxy credential leaked: %q", got)
	}
}

func TestServerForwardingRejectsNonTransportCredentials(t *testing.T) {
	s, _ := authenticatedProxyFixture(t, true)
	for _, token := range []string{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature", "mpx_untrusted-public-branch-credential"} {
		r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		r.Header.Set("Proxy-Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusProxyAuthRequired {
			t.Fatalf("non-transport credential status: %d", w.Code)
		}
	}
}

func TestForwardingFailsClosedWhenExitRouteStoreUnavailable(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://fixture:fixture@127.0.0.1:1/fixture?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close() // Real pool failure without a network connection or fixture DB.
	s := NewWithDB(&config.Config{}, pool, nil)
	if conn, err := s.dialForwardTarget(context.Background(), fixtureProxyUser, "1.1.1.1:80"); err == nil || conn != nil || !strings.Contains(err.Error(), "exit route lookup unavailable") {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("store failure permitted direct fallback: %v", err)
	}
}

func TestServerHTTPForwardingIsOptIn(t *testing.T) {
	s := New(&config.Config{ProxyMaxConnsPerUser: 2}, nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodConnect {
		t.Fatalf("disabled forwarding changed: status %d, headers %v", w.Code, w.Header())
	}
}

func TestServerRequiresAuthenticationBeforeForwarding(t *testing.T) {
	s := New(&config.Config{ProxyHTTPForwardEnabled: true, ProxyMaxConnsPerUser: 2}, nil)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodConnect} {
		r := httptest.NewRequest(method, "http://example.com/", nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusProxyAuthRequired || !strings.Contains(w.Header().Get("Proxy-Authenticate"), "Basic") {
			t.Fatalf("unauthenticated %s accepted: %d", method, w.Code)
		}
	}
}

func TestServerAuthenticatedForwardingCannotReachLoopback(t *testing.T) {
	s, token := authenticatedProxyFixture(t, true)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodConnect} {
		r := httptest.NewRequest(method, "http://127.0.0.1:8080/private", nil)
		r.Host = "127.0.0.1:8080"
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("midorivpn:"+token)))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s loopback status = %d", method, w.Code)
		}
	}
	if len(s.active) != 0 {
		t.Fatal("request concurrency slots were not released")
	}
}

func TestServerForwardRequestsShareConcurrencyLimit(t *testing.T) {
	s, token := authenticatedProxyFixture(t, true)
	s.acquireSlot(fixtureProxyUser)
	s.acquireSlot(fixtureProxyUser)
	defer s.releaseSlot(fixtureProxyUser)
	defer s.releaseSlot(fixtureProxyUser)
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Proxy-Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("forward request bypassed limit: %d", w.Code)
	}
}
