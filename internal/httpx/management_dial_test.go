package httpx_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/httpx"
)

func managementDialFixture(t *testing.T, serverIP string) (*http.Client, tls.Certificate, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test local trust"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	caPath := filepath.Join(dir, "root.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	issue := func(name string, serial int64, usage x509.ExtKeyUsage) (tls.Certificate, string, string) {
		t.Helper()
		leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		if usage == x509.ExtKeyUsageServerAuth {
			for _, address := range strings.Split(serverIP, ",") {
				leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(address))
			}
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafPub, key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair, certPath, keyPath
	}
	server, _, _ := issue("server", 2, x509.ExtKeyUsageServerAuth)
	_, certPath, keyPath := issue("client", 3, x509.ExtKeyUsageClientAuth)
	client, err := httpx.NewClientWithAdditionalCA(2*time.Second, caPath, certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client, server, pool
}

func TestManagementLocalDialPreservesPrivateURLAndTLSIdentity(t *testing.T) {
	client, identity, pool := managementDialFixture(t, "10.254.240.2")
	client.Transport.(*http.Transport).DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		t.Error("custom TLS dial hook bypassed standard verification")
		return nil, errors.New("unexpected custom TLS dial")
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "unchanged signed payload" || r.RequestURI != "/api/test?x=1" ||
			r.Host != "10.254.240.2:8443" || r.Header.Get("X-Test-Signature") != "unchanged" ||
			len(r.TLS.VerifiedChains) == 0 {
			t.Error("URL, headers, payload or verified mTLS was changed")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	if err := httpx.ConfigureManagementLocalRoutes(client, "https://10.254.240.2:8443="+server.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://10.254.240.2:8443/api/test?x=1", strings.NewReader("unchanged signed payload"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test-Signature", "unchanged")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal(response.Status)
	}
	for _, target := range []string{"http://10.254.240.2:8443", "https://10.254.240.1:8443", "https://10.254.240.2:443", "https://user:pass@10.254.240.2:8443"} {
		if response, err := client.Get(target); err == nil {
			response.Body.Close()
			t.Fatalf("outside origin accepted: %s", target)
		}
	}
	req, _ = http.NewRequest(http.MethodGet, "https://10.254.240.2:8443", nil)
	req.Host = "other.test"
	if response, err := client.Do(req); err == nil {
		response.Body.Close()
		t.Fatal("overridden Host accepted")
	}
}

func TestManagementLocalDialStillRejectsWrongServerSAN(t *testing.T) {
	client, identity, pool := managementDialFixture(t, "10.254.240.1")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("wrong-SAN server received application traffic")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	if err := httpx.ConfigureManagementLocalRoutes(client, "https://10.254.240.2:8443="+server.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if response, err := client.Get("https://10.254.240.2:8443"); err == nil {
		response.Body.Close()
		t.Fatal("local routing bypassed remote URL SAN verification")
	}
}

func TestManagementLocalDialRejectsUnsafeConfiguration(t *testing.T) {
	base, _, _ := managementDialFixture(t, "10.254.240.2")
	for _, pair := range [][2]string{
		{"", "127.0.0.1:24444"}, {"https://10.254.240.2:8443", ""},
		{"http://10.254.240.2:8443", "127.0.0.1:24444"},
		{"https://127.0.0.1:8443", "127.0.0.1:24444"},
		{"https://8.8.8.8:8443", "127.0.0.1:24444"},
		{"https://10.254.240.2", "127.0.0.1:24444"},
		{"https://10.254.240.2:8443/path", "127.0.0.1:24444"},
		{"https://10.254.240.2:8443?", "127.0.0.1:24444"},
		{"https://user@10.254.240.2:8443", "127.0.0.1:24444"},
		{"https://10.254.240.2:8443", "localhost:24444"},
		{"https://10.254.240.2:8443", "10.254.240.1:24444"},
	} {
		client := &http.Client{Timeout: time.Second, Transport: base.Transport.(*http.Transport).Clone()}
		original := client.Transport
		if err := httpx.ConfigureManagementLocalRoutes(client, pair[0]+"="+pair[1]); err == nil {
			t.Fatalf("unsafe mapping accepted: %v", pair)
		}
		if client.Transport != original {
			t.Fatal("rejected configuration changed the transport")
		}
	}
	if err := httpx.ConfigureManagementLocalRoutes(httpx.NewClient(time.Second), "https://10.254.240.2:8443=127.0.0.1:24444"); err == nil {
		t.Fatal("routing enabled without mTLS identity and explicit trust")
	}
	for _, override := range []string{"insecure", "server-name"} {
		transport := base.Transport.(*http.Transport).Clone()
		if override == "insecure" {
			transport.TLSClientConfig.InsecureSkipVerify = true
		} else {
			transport.TLSClientConfig.ServerName = "other.test"
		}
		if err := httpx.ConfigureManagementLocalRoutes(&http.Client{Transport: transport}, "https://10.254.240.2:8443=127.0.0.1:24444"); err == nil {
			t.Fatalf("unsafe TLS override accepted: %s", override)
		}
	}
}

func TestManagementLocalRoutesKeepPrincipalAndRegionalDestinationsSeparate(t *testing.T) {
	client, identity, pool := managementDialFixture(t, "10.254.240.1,10.254.240.2")
	addresses := make([]string, 0, 2)
	for _, name := range []string{"principal", "regional"} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, name)
		}))
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		server.StartTLS()
		t.Cleanup(server.Close)
		addresses = append(addresses, server.Listener.Addr().String())
	}
	routes := "https://10.254.240.1:8443=" + addresses[0] + ",https://10.254.240.2:8443=" + addresses[1]
	if err := httpx.ConfigureManagementLocalRoutes(client, routes); err != nil {
		t.Fatal(err)
	}
	for _, peer := range []struct{ origin, expected string }{
		{"https://10.254.240.1:8443", "principal"}, {"https://10.254.240.2:8443", "regional"},
	} {
		response, err := client.Get(peer.origin)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != peer.expected {
			t.Fatalf("misrouted response: %q, %v", body, err)
		}
	}
	if response, err := client.Get("https://10.254.240.3:8443"); err == nil {
		response.Body.Close()
		t.Fatal("unconfigured third origin accepted")
	}
}

func TestManagementLocalRoutesRejectDuplicateAndPartialEntries(t *testing.T) {
	client, _, _ := managementDialFixture(t, "10.254.240.2")
	for _, routes := range []string{
		"https://10.254.240.2:8443=127.0.0.1:24444,https://10.254.240.2:8443=127.0.0.1:24445",
		"https://10.254.240.1:8443=127.0.0.1:24444,https://10.254.240.2:8443=127.0.0.1:24444",
		"https://10.254.240.2:8443=127.0.0.1:24444,",
		"https://10.254.240.2:8443",
	} {
		original := client.Transport
		if err := httpx.ConfigureManagementLocalRoutes(client, routes); err == nil {
			t.Fatalf("invalid route set accepted: %s", routes)
		}
		if client.Transport != original {
			t.Fatal("rejected route set modified transport")
		}
	}
}
