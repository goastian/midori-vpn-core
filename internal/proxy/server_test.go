package proxy

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/config"
)

func authenticatedProxyFixture(t *testing.T, enabled bool) (*Server, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "fixture", "alg": "RS256", "use": "sig",
			"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(jwks.Close)
	cfg := &config.Config{
		AuthentikIssuer: "https://auth.example.test/", AuthentikJWKSURL: jwks.URL,
		ConfigDir: t.TempDir(), ProxyMaxConnsPerUser: 2, ProxyHTTPForwardEnabled: enabled,
	}
	provider, err := auth.NewJWKSProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "fixture"})
	claims, _ := json.Marshal(map[string]any{"iss": cfg.AuthentikIssuer, "sub": "fixture-user", "exp": time.Now().Add(time.Hour).Unix()})
	payload := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(payload))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return New(cfg, provider), payload + "." + encode(signature)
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
	s.acquireSlot("fixture-user")
	s.acquireSlot("fixture-user")
	defer s.releaseSlot("fixture-user")
	defer s.releaseSlot("fixture-user")
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Proxy-Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("forward request bypassed limit: %d", w.Code)
	}
}
