package api

import (
	"net/http"
	"strings"

	"github.com/goastian/midori-vpn-core/internal/core"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
	"github.com/goastian/midori-vpn-core/internal/nodeplane"
)

func coreManagementRoute(method, path string) bool {
	if method == http.MethodGet && (path == "/health" || path == "/api/v1/stats") {
		return true
	}
	if path == "/api/v1/peers" {
		return method == http.MethodGet || method == http.MethodPost
	}
	if !strings.HasPrefix(path, "/api/v1/peers/") {
		return false
	}
	segments := strings.Split(strings.TrimPrefix(path, "/api/v1/peers/"), "/")
	if segments[0] == "" || segments[0] == "." || segments[0] == ".." {
		return false
	}
	if len(segments) == 1 {
		return method == http.MethodDelete || method == http.MethodPut
	}
	return len(segments) == 2 && segments[1] == "stats" && method == http.MethodGet
}

// ManagementHandler only dispatches management routes to the original router.
// Existing node-plane authentication and signed peer-operation middleware remain
// authoritative; the backend transport neither synthesizes nor replaces them.
func ManagementHandler(profile string, original http.Handler, verifier *nodeauth.Verifier) http.Handler {
	signedHealth := core.AuthMiddleware(verifier)(original)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		allowed := coreManagementRoute(r.Method, path)
		if profile == "principal" {
			allowed = allowed || (r.Method == http.MethodPost &&
				(path == "/api/v1/node/enroll" || path == "/api/v1/node/heartbeat" ||
					path == nodeplane.ProxyAccessPath || path == nodeplane.ProxyDataPath)) ||
				(r.Method == http.MethodGet && path == "/api/v1/node/desired-state")
		}
		if (profile != "principal" && profile != "core-node") || !allowed {
			http.NotFound(w, r)
			return
		}
		if path == "/health" {
			signedHealth.ServeHTTP(w, r)
			return
		}
		original.ServeHTTP(w, r)
	})
}

// WithoutManagement prevents the ordinary HTTP listener from becoming a
// plaintext bypass once the dedicated mTLS backend is configured. Public
// readiness/liveness and user-facing Control/OIDC routes remain unchanged.
func WithoutManagement(original http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		for _, namespace := range []string{"/api/v1/node", "/api/v1/peers", "/api/v1/stats"} {
			if path == namespace || strings.HasPrefix(path, namespace+"/") {
				http.NotFound(w, r)
				return
			}
		}
		original.ServeHTTP(w, r)
	})
}
