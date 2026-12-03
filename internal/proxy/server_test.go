package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/db"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func authenticatedProxyFixture(t *testing.T, enabled bool) (*Server, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL required for scoped proxy integration")
	}
	if err := db.RunMigrations(dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	userID, serverID := uuid.New(), uuid.New()
	if _, err := pool.Exec(context.Background(), `INSERT INTO users(id,authentik_uid) VALUES ($1,$2)`, userID, userID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO vpn_servers(id,name,host,proxy_port) VALUES ($1,'fixture','proxy.test',8888)`, serverID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID)
		pool.Exec(context.Background(), `DELETE FROM vpn_servers WHERE id=$1`, serverID)
	})
	token, err := repo.NewProxyCredentialRepo(pool).Issue(context.Background(), userID, uuid.New(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ProxyServerID: serverID.String(), ProxyMaxConnsPerUser: 2, ProxyHTTPForwardEnabled: enabled}
	return NewWithDB(cfg, nil, pool), token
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
	authRequest := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
	authRequest.Header.Set("Proxy-Authorization", "Bearer "+token)
	principal, err := s.authenticate(authRequest)
	if err != nil {
		t.Fatal(err)
	}
	s.acquireSlot(principal.UserID.String())
	s.acquireSlot(principal.UserID.String())
	defer s.releaseSlot(principal.UserID.String())
	defer s.releaseSlot(principal.UserID.String())
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Proxy-Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("forward request bypassed limit: %d", w.Code)
	}
}

func TestServerSessionRoutesThroughHTTPConnect(t *testing.T) {
	if os.Getenv("PROXY_TEST_ISOLATED_NETWORK") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	s, tokenA := authenticatedProxyFixture(t, true)
	ctx := context.Background()
	serverID := uuid.MustParse(s.cfg.ProxyServerID)
	credentials := repo.NewProxyCredentialRepo(s.pool)
	principal, err := credentials.Authenticate(ctx, tokenA, serverID)
	if err != nil {
		t.Fatal(err)
	}
	tokenB, err := credentials.Issue(ctx, principal.UserID, uuid.New(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "10.200.250.254:80" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("invalid upstream CONNECT")
			w.WriteHeader(400)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		rw.Flush()
		request, err := http.ReadRequest(rw.Reader)
		if err != nil {
			return
		}
		if request.URL.Path != "/session-route" || request.Header.Get("Proxy-Authorization") != "" {
			t.Error("origin request changed or credential leaked")
		}
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nsession-a")
		rw.Flush()
	}))
	defer upstream.Close()
	host, _, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	port := upstream.Listener.Addr().(*net.TCPAddr).Port
	meshID := uuid.New()
	if _, err := s.pool.Exec(ctx, `INSERT INTO mesh_networks(id,name,owner_id,subnet,invite_code) VALUES($1,'route fixture',$2,'10.200.250.0/24',$3)`, meshID, principal.UserID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO mesh_members(mesh_id,user_id,mesh_ip,is_exit_node,proxy_port,proxy_scheme,supports_tcp)
        VALUES($1,$2,$3,true,$4,'http-connect',true)`, meshID, principal.UserID, host, port); err != nil {
		t.Fatal(err)
	}
	if err := credentials.SetExitNode(ctx, principal.UserID, principal.SessionID, host, port); err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(s)
	defer proxyServer.Close()
	send := func(token string) (int, string) {
		t.Helper()
		proxyURL, _ := url.Parse(proxyServer.URL)
		proxyURL.User = url.UserPassword("midorivpn", token)
		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
		response, err := client.Get("http://10.200.250.254/session-route")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	}
	if status, body := send(tokenA); status != 200 || body != "session-a" {
		t.Fatalf("session A did not use exit node: %d %s", status, body)
	}
	if status, _ := send(tokenB); status != 502 {
		t.Fatalf("session B inherited A's exit node: %d", status)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE mesh_members SET is_exit_node=false WHERE mesh_id=$1`, meshID); err != nil {
		t.Fatal(err)
	}
	if status, _ := send(tokenA); status != 502 {
		t.Fatalf("removed exit node bypassed: %d", status)
	}
}
