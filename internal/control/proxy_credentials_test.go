package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/control"
	"github.com/goastian/midori-vpn-core/internal/proxy"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/google/uuid"
)

func TestProxyCredentialLifecycleAndSessionIsolation(t *testing.T) {
	pool := handlerTestPool(t)
	user, stranger := insertUser(t, pool), insertUser(t, pool)
	ctx := context.Background()
	serverID, otherServerID := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{serverID, otherServerID} {
		if _, err := pool.Exec(ctx, `INSERT INTO vpn_servers(id,name,host,proxy_port) VALUES($1,'fixture','proxy.test',8888)`, id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Exec(ctx, `DELETE FROM vpn_servers WHERE id=$1`, id) })
	}
	handler := control.NewProxyCredentialsHandler(pool)
	router := chi.NewRouter()
	router.Post("/proxy-credentials", handler.Issue)
	router.Delete("/proxy-sessions/{sessionID}", handler.Revoke)
	router.Put("/proxy-sessions/{sessionID}/exit-node", handler.SetExitNode)
	router.Delete("/proxy-sessions/{sessionID}/exit-node", handler.SetExitNode)
	request := func(method, path string, body any, foreign bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, jsonBody(t, body))
		if foreign {
			req = withUser(req, stranger)
		} else {
			req = withUser(req, user)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	sessionA, sessionB := uuid.New(), uuid.New()
	issue := func(session uuid.UUID) string {
		t.Helper()
		w := request(http.MethodPost, "/proxy-credentials", map[string]any{"session_id": session, "server_id": serverID}, false)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("issue: %d %s", w.Code, w.Body)
		}
		var envelope struct {
			Data struct {
				Token    string `json:"proxy_token"`
				Audience string `json:"audience"`
				Scope    string `json:"scope"`
				Expires  int    `json:"expires_in"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope.Data.Audience != "midori-proxy" || envelope.Data.Scope != "proxy:connect" || envelope.Data.Expires != 300 {
			t.Fatalf("unexpected contract: %s", w.Body)
		}
		return envelope.Data.Token
	}
	tokenA, tokenB := issue(sessionA), issue(sessionB)
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/control/me", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+tokenA)
	apiResponse := httptest.NewRecorder()
	auth.JWTMiddleware(&config.Config{}, pool, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("proxy credential authorized a control request") })).ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusUnauthorized || auth.ValidateTokenOnly(&config.Config{}, nil, tokenA) {
		t.Fatal("proxy credential escaped its audience")
	}
	if _, err := auth.ValidateTokenAndExtractClaims(&config.Config{}, nil, tokenA); err == nil {
		t.Fatal("proxy credential authorized WebSocket")
	}

	credentials := repo.NewProxyCredentialRepo(pool)
	principalA, err := credentials.Authenticate(ctx, tokenA, serverID)
	if err != nil {
		t.Fatal(err)
	}
	principalB, err := credentials.Authenticate(ctx, tokenB, serverID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credentials.Authenticate(ctx, tokenA, otherServerID); err == nil {
		t.Fatal("credential accepted by another core")
	}
	if _, err := credentials.Authenticate(ctx, tokenA+"tamper", serverID); err == nil {
		t.Fatal("tampered token accepted")
	}
	if w := request(http.MethodPost, "/proxy-credentials", map[string]any{"session_id": sessionA, "server_id": serverID}, true); w.Code < 400 {
		t.Fatal("foreign user took over session")
	}
	meshID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mesh_networks(id,name,owner_id,subnet,invite_code) VALUES($1,'test',$2,'10.200.250.0/24',$3)`, meshID, user.ID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mesh_members(mesh_id,user_id,mesh_ip,is_exit_node,proxy_port,proxy_scheme,supports_tcp)
        VALUES($1,$2,'10.200.250.2',true,8080,'http-connect',true)`, meshID, user.ID); err != nil {
		t.Fatal(err)
	}
	pathA := "/proxy-sessions/" + sessionA.String() + "/exit-node"
	node := map[string]any{"mesh_ip": "10.200.250.2", "proxy_port": 8080, "proxy_scheme": "http-connect"}
	if w := request(http.MethodPut, pathA, node, true); w.Code < 400 {
		t.Fatal("foreign user changed route")
	}
	if w := request(http.MethodPut, pathA, node, false); w.Code != 200 {
		t.Fatalf("set route: %s", w.Body)
	}
	selectedA, err := credentials.ExitNode(ctx, principalA)
	if err != nil || selectedA == nil {
		t.Fatalf("missing route: %v", err)
	}
	selectedB, err := credentials.ExitNode(ctx, principalB)
	if err != nil || selectedB != nil {
		t.Fatalf("session B changed: %v", err)
	}
	node["proxy_scheme"] = "socks5"
	if w := request(http.MethodPut, pathA, node, false); w.Code != 400 {
		t.Fatal("SOCKS5 silently accepted")
	}
	if _, err := pool.Exec(ctx, `UPDATE mesh_members SET is_exit_node=false WHERE mesh_id=$1`, meshID); err != nil {
		t.Fatal(err)
	}
	if _, err := credentials.ExitNode(ctx, principalA); err == nil {
		t.Fatal("unavailable exit fell back to direct")
	}
	if w := request(http.MethodDelete, pathA, nil, false); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if selected, err := credentials.ExitNode(ctx, principalA); err != nil || selected != nil {
		t.Fatal("explicit clear failed")
	}

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)
	core := proxy.NewWithDB(&config.Config{ProxyServerID: serverID.String(), ProxyMaxConnsPerUser: 2}, nil, pool)
	proxyRequest := func(token string) int {
		r := httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:8080", nil)
		r.Host = "127.0.0.1:8080"
		r.RemoteAddr = "198.51.100.123:5555"
		r.Header.Set("Proxy-Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		core.ServeHTTP(w, r)
		return w.Code
	}
	if proxyRequest("general-access-token") != 407 || proxyRequest(tokenA) != 403 {
		t.Fatal("proxy credential boundary failed")
	}
	if w := request(http.MethodDelete, "/proxy-sessions/"+sessionA.String(), nil, true); w.Code < 400 {
		t.Fatal("foreign session revocation")
	}
	if w := request(http.MethodDelete, "/proxy-sessions/"+sessionA.String(), nil, false); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if proxyRequest(tokenA) != 407 || proxyRequest(tokenB) != 403 {
		t.Fatal("revocation crossed sessions or was ignored")
	}
	if _, err := pool.Exec(ctx, `UPDATE proxy_credentials SET expires_at=NOW()-INTERVAL '1 second' WHERE session_id=$1`, sessionB); err != nil {
		t.Fatal(err)
	}
	if proxyRequest(tokenB) != 407 {
		t.Fatal("expired credential accepted")
	}
	for _, sensitive := range []string{user.ID.String(), "127.0.0.1", "198.51.100.123", tokenA, tokenB} {
		if strings.Contains(logs.String(), sensitive) {
			t.Fatalf("proxy log includes sensitive field %q", sensitive)
		}
	}
}

func TestServerHealthMeasurementContract(t *testing.T) {
	pool := handlerTestPool(t)
	coreHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			t.Errorf("unexpected health path %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer coreHealth.Close()
	control.InitCoreClient(false, true, "127.0.0.1")
	defer control.InitCoreClient(false, false, "")
	serverID := uuid.New()
	if _, err := pool.Exec(context.Background(), `INSERT INTO vpn_servers(id,name,host) VALUES($1,'health fixture',$2)`, serverID, coreHealth.URL); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), `DELETE FROM vpn_servers WHERE id=$1`, serverID)
	h := control.NewHandler(pool, &config.Config{})
	w := httptest.NewRecorder()
	h.PingServers(w, httptest.NewRequest(http.MethodGet, "/api/v1/control/servers/ping", nil))
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	var response struct{ Data []control.ServerPingResult }
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, result := range response.Data {
		if result.ServerID == serverID {
			if !result.Available || result.LatencyMs < 0 || result.MeasurementSource != "control" || result.MeasurementTarget != "core_health" || time.Since(result.MeasuredAt) > time.Minute {
				t.Fatalf("invalid health provenance: %+v", result)
			}
			return
		}
	}
	t.Fatal("health fixture missing from response")
}
