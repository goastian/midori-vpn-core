package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
)

func TestManagementHandlerLimitsMethodsAndNamespaces(t *testing.T) {
	called := 0
	original := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := nodeauth.NewSigner("test", base64.RawURLEncoding.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := nodeauth.NewVerifier("test="+signer.PublicKey(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	for _, test := range []struct {
		profile, method, path string
		allowed               bool
	}{
		{"principal", "POST", "/api/v1/node/enroll", true},
		{"principal", "POST", "/api/v1/node/heartbeat", true},
		{"principal", "POST", "/api/v1/node/proxy-access", true},
		{"principal", "GET", "/api/v1/node/proxy-access", false},
		{"core-node", "POST", "/api/v1/node/proxy-access", false},
		{"principal", "GET", "/api/v1/node/desired-state", true},
		{"core-node", "POST", "/api/v1/node/enroll", false},
		{"principal", "DELETE", "/api/v1/node/heartbeat", false},
		{"core-node", "GET", "/api/v1/stats", true},
		{"principal", "POST", "/api/v1/peers", true},
		{"core-node", "DELETE", "/api/v1/peers/a%2Fb%2Bc%3D", true},
		{"core-node", "PUT", "/api/v1/peers/a%2Fb%2Bc%3D", true},
		{"core-node", "GET", "/api/v1/peers/a%2Fb%2Bc%3D/stats", true},
		{"core-node", "POST", "/api/v1/peers/x/stats", false},
		{"core-node", "GET", "/api/v1/peers/x/extra/stats", false},
		{"principal", "GET", "/api/v1/admin/users", false},
		{"principal", "GET", "/api/v1/auth/config", false},
		{"principal", "POST", "/api/v1/billing/notifications", false},
		{"core-node", "GET", "/metrics", false},
		{"core-node", "GET", "/readyz", false},
		{"unknown", "GET", "/api/v1/stats", false},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		before := called
		response := httptest.NewRecorder()
		ManagementHandler(test.profile, original, verifier).ServeHTTP(response, request)
		want := http.StatusNotFound
		if test.allowed {
			want = http.StatusNoContent
		}
		if response.Code != want || (called > before) != test.allowed {
			t.Fatalf("%s %s %s = %d; dispatched=%v", test.profile, test.method, test.path, response.Code, called > before)
		}
	}
}

func TestManagementUsesRealRouterSignaturesAndRejectsReplayAndTampering(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := nodeauth.NewSigner("test", base64.RawURLEncoding.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := nodeauth.NewVerifier("test="+signer.PublicKey(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	router := newRouter(&config.Config{CORSAllowedOrigins: "https://vpn.test"}, nil, nil, nil, verifier, nil, nil, nil, false)
	handler := ManagementHandler("core-node", router, verifier)
	body := `{"probe":"signed"}`
	request := httptest.NewRequest("GET", "/health?probe=one", strings.NewReader(body))
	if err := signer.Sign(request, []byte(body)); err != nil {
		t.Fatal(err)
	}
	headers := request.Header.Clone()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("signed health = %d: %s", response.Code, response.Body.String())
	}
	for _, test := range []struct {
		target, body string
		headers      http.Header
	}{
		{"/health?probe=one", body, headers},     // replay
		{"/health", "", make(http.Header)},       // no signature
		{"/api/v1/peers", "", make(http.Header)}, // original peer middleware
	} {
		req := httptest.NewRequest("GET", test.target, strings.NewReader(test.body))
		req.Header = test.headers.Clone()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d", test.target, rec.Code)
		}
	}
	for _, mutation := range []string{"body", "query"} {
		req := httptest.NewRequest("GET", "/health?probe=one", strings.NewReader(body))
		if err := signer.Sign(req, []byte(body)); err != nil {
			t.Fatal(err)
		}
		if mutation == "body" {
			req.Body = io.NopCloser(strings.NewReader(`{"probe":"forged"}`))
		} else {
			req.URL.RawQuery = "probe=two"
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("fresh %s tampering accepted: %d", mutation, rec.Code)
		}
	}
}

func TestPublicHTTPHasNoManagementBypassAndKeepsOIDCAndProbes(t *testing.T) {
	handler := WithoutManagement(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, path := range []string{"/api/v1/node/enroll", "/api/v1/node/heartbeat", "/api/v1/peers", "/api/v1/peers/x", "/api/v1/stats", "/api/v1/%6eode/enroll"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("plaintext bypass %s = %d", path, response.Code)
		}
	}
	for _, path := range []string{"/health", "/readyz", "/livez", "/api/v1/auth/config", "/api/v1/control/me", "/api/v1/billing/notifications"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		if response.Code != http.StatusNoContent {
			t.Fatalf("public route changed: %s", path)
		}
	}
}
