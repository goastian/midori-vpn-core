package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/goastian/midori-vpn-core/internal/api"
)

func TestDisposableIdentityIsExclusiveAndPrivate(t *testing.T) {
	dir := t.TempDir()
	if err := run("init", dir); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node.key", "node.pub"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("%s not private: %v", name, err)
		}
	}
	if err := run("init", dir); err == nil {
		t.Fatal("reinitialization overwrote a laboratory identity")
	}
	after, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing signing key changed")
	}
	if err := run("unknown", dir); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if err := run("check", t.TempDir()); err == nil {
		t.Fatal("check accepted missing signing identity")
	}
	if err := run("serve", t.TempDir()); err == nil {
		t.Fatal("server accepted missing authorized identity")
	}
}

func TestManagementProbeRolesReachProductionManagementRouter(t *testing.T) {
	for _, role := range []string{"principal", "regional"} {
		t.Run(role, func(t *testing.T) {
			dispatched := false
			original := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatched = true
				w.WriteHeader(http.StatusNoContent)
			})
			handler := api.ManagementHandler(managementProbeProfile(role), original, nil)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil))
			if !dispatched || recorder.Code != http.StatusNoContent {
				t.Fatalf("TLS role %s did not reach the production router: HTTP %d", role, recorder.Code)
			}
		})
	}
}

func TestManagementProbeRequiresExplicitDisposableMarker(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []string{"serve-management", "check-management"} {
		if err := run(mode, dir); err == nil {
			t.Fatalf("%s accepted an unmarked directory", mode)
		}
	}
	marker := filepath.Join(dir, "LAB_ONLY")
	if err := os.WriteFile(marker, []byte("not-the-approved-marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := managementLab(dir); err == nil {
		t.Fatal("incorrect marker was accepted")
	}
	if err := os.WriteFile(marker, []byte("disposable-management-sidecar-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := managementLab(dir); err != nil {
		t.Fatal(err)
	}
}

func TestManagementProbeRestrictsDirectHostDestinations(t *testing.T) {
	for _, tc := range []struct{ role, target, port, want string }{
		{"principal", "principal", "8443", "https://10.254.240.1:8443=127.0.0.1:24445"},
		{"principal", "regional", "28443", "https://10.254.240.2:28443=127.0.0.1:24444"},
		{"regional", "principal", "28443", "https://10.254.240.1:28443=127.0.0.1:24444"},
		{"regional", "regional", "28443", ""},
		{"principal", "example.com", "28443", ""},
		{"principal", "regional", "443", ""},
		{"invalid", "principal", "8443", ""},
	} {
		t.Run(tc.role+"/"+tc.target+"/"+tc.port, func(t *testing.T) {
			t.Setenv("LAB_MANAGEMENT_ROLE", tc.role)
			t.Setenv("LAB_MANAGEMENT_TARGET_ROLE", tc.target)
			t.Setenv("LAB_MANAGEMENT_PORT", tc.port)
			_, _, route, err := managementProbeRoute()
			if tc.want == "" {
				if err == nil {
					t.Fatal("unsafe direct-host destination accepted")
				}
			} else if err != nil || route != tc.want {
				t.Fatalf("route %q, error %v; want %q", route, err, tc.want)
			}
		})
	}
}
