package management

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/core"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
)

const backendURI = "spiffe://vpn.astian.org/local-management/principal/backend-client"

func testCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "disposable management test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func testIdentity(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, uri string, usage x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "management test leaf"},
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	if uri != "" {
		value, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{value}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestBackendTLSRejectsMissingWrongRoleCAEKUSANAndProtocol(t *testing.T) {
	ca, caKey, root := testCA(t)
	otherCA, otherKey, _ := testCA(t)
	serverCert, serverKey := testIdentity(t, ca, caKey, "", x509.ExtKeyUsageServerAuth)
	directory := t.TempDir()
	certPath, keyPath, caPath := filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key"), filepath.Join(directory, "root.crt")
	for path, data := range map[string][]byte{certPath: serverCert, keyPath: serverKey, caPath: root} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backendTLS, err := NewTLSConfig(certPath, keyPath, caPath, backendURI)
	if err != nil {
		t.Fatal(err)
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := nodeauth.NewSigner("control", base64.RawURLEncoding.EncodeToString(signingKey))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := nodeauth.NewVerifier("control="+signer.PublicKey(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	health := core.NewHandler(&config.Config{}, nil)
	server := httptest.NewUnstartedServer(core.AuthMiddleware(verifier)(http.HandlerFunc(health.Health)))
	server.TLS = backendTLS
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(root)
	for _, test := range []struct {
		name, uri                                     string
		ca                                            *x509.Certificate
		key                                           ed25519.PrivateKey
		usage                                         x509.ExtKeyUsage
		missing, wrongSAN, oldTLS, nonHybrid, allowed bool
	}{
		{name: "backend", uri: backendURI, ca: ca, key: caKey, usage: x509.ExtKeyUsageClientAuth, allowed: true},
		{name: "missing", missing: true},
		{name: "caller role", uri: "spiffe://vpn.astian.org/local-management/principal/caller-client", ca: ca, key: caKey, usage: x509.ExtKeyUsageClientAuth},
		{name: "other host role", uri: "spiffe://vpn.astian.org/local-management/regional/backend-client", ca: ca, key: caKey, usage: x509.ExtKeyUsageClientAuth},
		{name: "wrong CA", uri: backendURI, ca: otherCA, key: otherKey, usage: x509.ExtKeyUsageClientAuth},
		{name: "wrong EKU", uri: backendURI, ca: ca, key: caKey, usage: x509.ExtKeyUsageServerAuth},
		{name: "wrong server SAN", uri: backendURI, ca: ca, key: caKey, usage: x509.ExtKeyUsageClientAuth, wrongSAN: true},
		{name: "TLS 1.2", uri: backendURI, ca: ca, key: caKey, usage: x509.ExtKeyUsageClientAuth, oldTLS: true},
		{name: "non-hybrid exchange", uri: backendURI, ca: ca, key: caKey, usage: x509.ExtKeyUsageClientAuth, nonHybrid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientTLS := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
			if !test.missing {
				cert, key := testIdentity(t, test.ca, test.key, test.uri, test.usage)
				identity, err := tls.X509KeyPair(cert, key)
				if err != nil {
					t.Fatal(err)
				}
				clientTLS.Certificates = []tls.Certificate{identity}
			}
			if test.wrongSAN {
				clientTLS.ServerName = "10.254.240.1"
			}
			if test.oldTLS {
				clientTLS.MinVersion = tls.VersionTLS12
				clientTLS.MaxVersion = tls.VersionTLS12
			}
			if test.nonHybrid {
				clientTLS.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			transport := &http.Transport{TLSClientConfig: clientTLS}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			request, err := http.NewRequest(http.MethodGet, server.URL+"/health?probe=mtls", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.Sign(request, nil); err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if test.allowed {
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusOK || response.TLS.Version != tls.VersionTLS13 {
					t.Fatal("authorized signed backend request failed")
				}
				replay, err := http.NewRequest(http.MethodGet, request.URL.String(), nil)
				if err != nil {
					t.Fatal(err)
				}
				replay.Header = request.Header.Clone()
				replayed, err := client.Do(replay)
				if err != nil {
					t.Fatal(err)
				}
				replayed.Body.Close()
				if replayed.StatusCode != http.StatusUnauthorized {
					t.Fatal("signed replay accepted through mTLS")
				}
				unsigned, err := client.Get(server.URL + "/health")
				if err != nil {
					t.Fatal(err)
				}
				unsigned.Body.Close()
				if unsigned.StatusCode != http.StatusUnauthorized {
					t.Fatal("mTLS bypassed application signature")
				}
			} else {
				if response != nil {
					response.Body.Close()
				}
				if err == nil {
					t.Fatal("unauthorized TLS connection accepted")
				}
			}
		})
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTLSConfig(certPath, keyPath, caPath, backendURI); err == nil {
		t.Fatal("public private key accepted")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "symlink.key")
	if err := os.Symlink(keyPath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTLSConfig(certPath, link, caPath, backendURI); err == nil {
		t.Fatal("symlink private key accepted")
	}
}
