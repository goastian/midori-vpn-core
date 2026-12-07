// pq-signed-probe exercises real Core node authentication through disposable
// sidecars. It never initializes WireGuard, databases or production routes.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/goastian/midori-vpn-core/internal/api"
	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/core"
	"github.com/goastian/midori-vpn-core/internal/httpx"
	"github.com/goastian/midori-vpn-core/internal/management"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
)

func main() {
	mode := flag.String("mode", "check", "init, serve, check, serve-management or check-management (disposable lab only)")
	dir := flag.String("dir", "", "private laboratory directory")
	flag.Parse()
	if *dir == "" {
		log.Fatal("-dir is required")
	}
	if err := run(*mode, *dir); err != nil {
		log.Fatal(err)
	}
}

func run(mode, dir string) error {
	switch mode {
	case "init":
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		// Exclusive creation prevents overwriting an existing identity.
		for name, contents := range map[string]string{
			"node.key": base64.RawURLEncoding.EncodeToString(private),
			"node.pub": "signed-sidecar-lab=" + base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)),
		} {
			file, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			_, writeErr := file.WriteString(contents)
			closeErr := file.Close()
			if err := errors.Join(writeErr, closeErr); err != nil {
				return err
			}
		}
		return nil
	case "serve":
		return serve(dir)
	case "check":
		return check(dir)
	case "serve-management":
		if err := managementLab(dir); err != nil {
			return err
		}
		return serveManagement(dir)
	case "check-management":
		if err := managementLab(dir); err != nil {
			return err
		}
		return checkPath(dir, true)
	default:
		return fmt.Errorf("unknown laboratory mode %q", mode)
	}
}

func managementLab(dir string) error {
	marker, err := os.ReadFile(filepath.Join(dir, "LAB_ONLY"))
	if err != nil || string(marker) != "disposable-management-sidecar-test\n" {
		return errors.New("management probe requires its disposable LAB_ONLY marker")
	}
	return nil
}

// managementProbeRoute constrains the disposable direct-host test to the two
// approved overlay peers. It cannot turn the probe into an arbitrary-origin
// client or a host listener. These variables are not production Core settings.
func managementProbeRoute() (role, origin, route string, err error) {
	role = os.Getenv("LAB_MANAGEMENT_ROLE")
	if role == "" {
		role = "principal"
	}
	targetRole := os.Getenv("LAB_MANAGEMENT_TARGET_ROLE")
	if targetRole == "" {
		targetRole = "principal"
	}
	port := os.Getenv("LAB_MANAGEMENT_PORT")
	if port == "" {
		port = "8443"
	}
	if (role != "principal" && role != "regional") ||
		(targetRole != "principal" && targetRole != "regional") ||
		(role == "regional" && targetRole == "regional") ||
		(port != "8443" && port != "28443") {
		return "", "", "", errors.New("invalid disposable management role, target or port")
	}
	ip := "10.254.240.1"
	if targetRole == "regional" {
		ip = "10.254.240.2"
	}
	origin = "https://" + ip + ":" + port
	local := "127.0.0.1:24444"
	if role == "principal" && targetRole == "principal" {
		local = "127.0.0.1:24445"
	}
	return role, origin, origin + "=" + local, nil
}

func managementProbeProfile(role string) string {
	// TLS identities use "regional"; the production deployment profile is
	// named "core-node". Do not pass a TLS role as a router profile.
	if role == "regional" {
		return "core-node"
	}
	return role
}

// serveManagement is still a disposable probe, not the vpn-core entrypoint.
// It uses the production TLS, routing and signed Health middleware but never
// initializes WireGuard, a database or real peer operations.
func serveManagement(dir string) error {
	role, _, _, err := managementProbeRoute()
	if err != nil {
		return err
	}
	public, err := os.ReadFile(filepath.Join(dir, "node.pub"))
	if err != nil {
		return err
	}
	verifier, err := nodeauth.NewVerifier(strings.TrimSpace(string(public)), "", "")
	if err != nil {
		return err
	}
	defer verifier.Close()
	cfg := &config.Config{CORSAllowedOrigins: "https://vpn.test"}
	router := api.NewRouter(cfg, nil, verifier, nil)
	handler := api.ManagementHandler(managementProbeProfile(role), router, verifier)
	server := httpx.NewAPIServer("127.0.0.1:24446", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
			r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
			http.Error(w, "unexpected backend TLS profile in test", http.StatusInternalServerError)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLSConfig, err = management.NewTLSConfig(
		filepath.Join(dir, "backend-server.crt"), filepath.Join(dir, "backend-server.key"),
		filepath.Join(dir, "local-root.crt"), "spiffe://vpn.astian.org/local-management/"+role+"/backend-client",
	)
	if err != nil {
		return err
	}
	server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.WriteFile("/tmp/midorivpn-management-probe-ready", []byte("bound\n"), 0o600); err != nil {
		return err
	}
	return server.ServeTLS(listener, "", "")
}

func serve(dir string) error {
	public, err := os.ReadFile(filepath.Join(dir, "node.pub"))
	if err != nil {
		return err
	}
	verifier, err := nodeauth.NewVerifier(strings.TrimSpace(string(public)), "", "")
	if err != nil {
		return err
	}
	defer verifier.Close()
	ca, err := os.ReadFile(filepath.Join(dir, "local-root.crt"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return errors.New("invalid backend client CA")
	}
	handler := core.NewHandler(&config.Config{}, nil)
	mux := http.NewServeMux()
	// Only the real Health handler is exposed; no WireGuard manager is created.
	mux.Handle("/pq-lab/", core.AuthMiddleware(verifier)(http.HandlerFunc(handler.Health)))
	server := &http.Server{
		Addr: "127.0.0.1:24445", Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || state.PeerCertificates[0].SerialNumber.Text(16) != "33" {
					return errors.New("backend sidecar identity is not authorized")
				}
				log.Printf("verified backend mTLS: group=%s cipher=%s", state.CurveID, tls.CipherSuiteName(state.CipherSuite))
				return nil
			},
		},
	}
	return server.ListenAndServeTLS(filepath.Join(dir, "backend-server.crt"), filepath.Join(dir, "backend-server.key"))
}

func check(dir string) error {
	return checkPath(dir, false)
}

func checkPath(dir string, protectedManagement bool) error {
	key, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil {
		return err
	}
	signer, err := nodeauth.NewSigner("signed-sidecar-lab", strings.TrimSpace(string(key)))
	if err != nil {
		return err
	}
	client, err := httpx.NewClientWithAdditionalCA(15*time.Second, filepath.Join(dir, "local-root.crt"),
		filepath.Join(dir, "local-client.crt"), filepath.Join(dir, "local-client.key"))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	target := "https://127.0.0.1:24444/pq-lab/?probe=1"
	managementOrigin := ""
	if protectedManagement {
		_, origin, route, err := managementProbeRoute()
		if err != nil {
			return err
		}
		managementOrigin = origin
		target = origin + "/health?probe=1&encoded=a%2Fb%2Bc%3D"
		if err := httpx.ConfigureManagementLocalRoutes(client, route); err != nil {
			return err
		}
	}
	newRequest := func() (*http.Request, error) {
		body := []byte("signed-body")
		req, err := http.NewRequest(http.MethodGet, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.GetBody = nil // Do not regenerate signed payloads during transport retries.
		return req, signer.Sign(req, body)
	}
	var validHeaders http.Header
	for _, name := range []string{"valid", "replay", "modified-body", "modified-query", "missing-signature", "valid-again"} {
		req, err := newRequest()
		if err != nil {
			return err
		}
		expected := http.StatusUnauthorized
		switch name {
		case "valid", "valid-again":
			expected = http.StatusOK
			validHeaders = req.Header.Clone()
		case "replay":
			req.Header = validHeaders.Clone()
		case "modified-body":
			req.Body = io.NopCloser(strings.NewReader("evil---body"))
		case "modified-query":
			req.URL.RawQuery = "probe=2"
		case "missing-signature":
			req.Header.Del(nodeauth.HeaderSignature)
		}
		response, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		body, readErr := httpx.ReadBody(response.Body, 4096)
		closeErr := response.Body.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return err
		}
		if response.StatusCode != expected {
			return fmt.Errorf("%s: HTTP %d, expected %d", name, response.StatusCode, expected)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.TLS.CurveID != tls.X25519MLKEM768 ||
			response.TLS.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
			return errors.New("unverified or unexpected local TLS parameters")
		}
		if !protectedManagement && (response.Header.Get("X-Lab-PQ-Group") != "X25519MLKEM768" ||
			response.Header.Get("X-Lab-PQ-Cipher") != "TLS_AES_256_GCM_SHA384") {
			return errors.New("missing expected remote sidecar TLS diagnostics")
		}
		if expected == http.StatusOK {
			var health struct {
				OK   bool `json:"ok"`
				Data struct {
					Status string `json:"status"`
				} `json:"data"`
			}
			if err := json.Unmarshal(body, &health); err != nil || !health.OK || health.Data.Status != "ok" {
				return fmt.Errorf("unexpected real Core health response: %q", body)
			}
		}
		fmt.Printf("PASS %s: HTTP %d\n", name, response.StatusCode)
	}
	if protectedManagement {
		req, err := http.NewRequest(http.MethodGet, managementOrigin+"/api/v1/auth/config", nil)
		if err != nil {
			return err
		}
		response, err := client.Do(req)
		if err != nil {
			return err
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			return errors.New("sidecar exposed a non-management route")
		}
		fmt.Println("PASS non-management route: HTTP 404")
	}
	return nil
}
