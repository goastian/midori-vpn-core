package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
)

func TestWireGuardHealthUsesSignedManagementStats(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	verifier, err := nodeauth.NewVerifier("health-test="+encoding.EncodeToString(publicKey), "", "")
	if err != nil {
		t.Fatal(err)
	}
	previousSigner, previousClient := coreSigner, coreHTTP
	previousHosts, previousHTTP := coreAllowedHosts, coreAllowInsecureHTTP
	t.Cleanup(func() {
		coreSigner, coreHTTP = previousSigner, previousClient
		coreAllowedHosts, coreAllowInsecureHTTP = previousHosts, previousHTTP
	})
	if err := InitCoreSigningIdentity("health-test", encoding.EncodeToString(privateKey)); err != nil {
		t.Fatal(err)
	}
	validSigner := coreSigner
	coreAllowedHosts, coreAllowInsecureHTTP = nil, false
	wgKey := base64.StdEncoding.EncodeToString(publicKey)
	for _, tc := range []struct {
		name     string
		body     string
		status   int
		unsigned bool
		want     string
	}{
		{"signed interface stats", "", 200, false, "healthy"},
		{"missing signing identity", "", 200, true, "degraded"},
		{"unauthorized", "", 401, false, "degraded"},
		{"forbidden route", "", 404, false, "degraded"},
		{"HTML response", "<html>login</html>", 200, false, "degraded"},
		{"missing interface data", `{"ok":true,"data":{}}`, 200, false, "degraded"},
		{"application failure", `{"ok":false,"data":{}}`, 200, false, "degraded"},
		{"wrong interface key", `{"ok":true,"data":{"interface":"wg0","public_key":"another-node","listen_port":61973}}`, 200, false, "degraded"},
		{"wrong listener", `{"ok":true,"data":{"interface":"wg0","public_key":"` + wgKey + `","listen_port":51820}}`, 200, false, "degraded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statsRequests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/stats" {
					// Protected management never exposes public /readyz.
					http.NotFound(w, r)
					return
				}
				verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					statsRequests++
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					if tc.body != "" {
						_, _ = w.Write([]byte(tc.body))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"ok": true, "data": CoreServerStatsResponse{
							Interface: "wg0", PublicKey: wgKey, ListenPort: 61973,
						},
					})
				})).ServeHTTP(w, r)
			}))
			defer server.Close()
			coreHTTP, coreSigner = server.Client(), validSigner
			if tc.unsigned {
				coreSigner = nil
			}
			inventory := &models.VPNServer{Host: server.URL, Port: 443, PublicKey: wgKey, WGPort: 61973}
			got, checked := probeTransport(context.Background(), inventory, models.TransportCapability{Protocol: "wireguard"})
			if !checked || got != tc.want {
				t.Fatalf("WireGuard health = %q, %t; want %q, true", got, checked, tc.want)
			}
			if tc.want == "healthy" && statsRequests != 1 {
				t.Fatalf("health must use exactly one authenticated stats response, got %d", statsRequests)
			}
		})
	}
}

func TestWireGuardHealthHonorsDeadline(t *testing.T) {
	server, cleanup := useTestCoreServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	got, checked := probeTransport(ctx, server, models.TransportCapability{Protocol: "wireguard"})
	if !checked || got != "degraded" {
		t.Fatalf("canceled health = %q, %t; want degraded, true", got, checked)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("health ignored caller deadline: %s", elapsed)
	}
}

func TestProbeTransportKeepsUnverifiableProtocolsUnknown(t *testing.T) {
	for _, protocol := range []string{"openvpn", "ikev2"} {
		status, checked := probeTransport(context.Background(), &models.VPNServer{}, models.TransportCapability{Protocol: protocol})
		if checked || status != "unknown" {
			t.Fatalf("unverifiable protocol %s result = %q, %t", protocol, status, checked)
		}
	}
}

func TestProbeOpenVPNPrefersFreshPrivateHealthFile(t *testing.T) {
	privateFile := "/run/midorivpn-health/openvpn.json"
	transport := models.TransportCapability{Protocol: "openvpn", Metadata: map[string]interface{}{"health_file": privateFile}}
	healthy, checked := probeOpenVPNStatus(transport, time.Now(), func(path string, _ time.Time) error {
		if path != privateFile {
			t.Fatalf("status path = %q", path)
		}
		return nil
	})
	if !healthy || !checked {
		t.Fatalf("OpenVPN file probe result = %t, %t", healthy, checked)
	}
	transport.Metadata["health_file"] = "/tmp/attacker.json"
	if _, checked := probeOpenVPNStatus(transport, time.Now(), func(string, time.Time) error { return nil }); checked {
		t.Fatal("external OpenVPN health file was accepted")
	}
}

func TestProbeIKEv2RequiresFreshPrivateVICIHealth(t *testing.T) {
	privateFile := "/run/midorivpn-health/ikev2.json"
	transport := models.TransportCapability{Protocol: "ikev2", Metadata: map[string]interface{}{"health_file": privateFile}}
	healthy, checked := probeIKEv2Status(transport, time.Now(), func(path string, _ time.Time) error {
		if path != privateFile {
			t.Fatalf("status path = %q", path)
		}
		return nil
	})
	if !healthy || !checked {
		t.Fatalf("IKEv2 probe result = %t, %t", healthy, checked)
	}
	transport.Metadata["health_file"] = "/tmp/attacker.json"
	if _, checked := probeIKEv2Status(transport, time.Now(), func(string, time.Time) error { return nil }); checked {
		t.Fatal("external IKEv2 health file was accepted")
	}
}

func TestProbeWSSRequiresAuthenticationResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/tunnel/ws" {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	previousClient := coreHTTP
	coreHTTP = server.Client()
	t.Cleanup(func() { coreHTTP = previousClient })

	transport := models.TransportCapability{Protocol: "wss", Host: parsed.Hostname(), Port: port, Enabled: true}
	status, checked := probeTransport(context.Background(), &models.VPNServer{}, transport)
	if !checked || status != "healthy" {
		t.Fatalf("WSS probe result = %q, %t", status, checked)
	}
}
