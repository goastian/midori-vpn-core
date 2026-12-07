package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifiedHybridProbe(t *testing.T) {
	for _, validBody := range []bool{true, false} {
		t.Run(map[bool]string{true: "verified response", false: "reject unrelated HTTP 200"}[validBody], func(t *testing.T) {
			dir := t.TempDir()
			pub, rootKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rootTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}
			rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, pub, rootKey)
			if err != nil {
				t.Fatal(err)
			}
			root, err := x509.ParseCertificate(rootDER)
			if err != nil {
				t.Fatal(err)
			}
			rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
			caPath := filepath.Join(dir, "root.crt")
			if err := os.WriteFile(caPath, rootPEM, 0600); err != nil {
				t.Fatal(err)
			}
			issue := func(name string, serial int64, usage x509.ExtKeyUsage) (tls.Certificate, string, string) {
				t.Helper()
				publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				template := &x509.Certificate{
					SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
					NotBefore: root.NotBefore, NotAfter: root.NotAfter,
					DNSNames: []string{"localhost"}, BasicConstraintsValid: true,
					KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
				}
				der, err := x509.CreateCertificate(rand.Reader, template, root, publicKey, rootKey)
				if err != nil {
					t.Fatal(err)
				}
				keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
				if err != nil {
					t.Fatal(err)
				}
				certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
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
			serverIdentity, _, _ := issue("server", 2, x509.ExtKeyUsageServerAuth)
			_, clientCert, clientKey := issue("client", 3, x509.ExtKeyUsageClientAuth)
			pool := x509.NewCertPool()
			pool.AddCert(root)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.VerifiedChains) == 0 {
					t.Error("unverified client reached server")
				}
				if validBody {
					_, _ = w.Write([]byte("Astian disposable PQ mTLS lab\n"))
				} else {
					_, _ = w.Write([]byte("unrelated application"))
				}
			}))
			server.TLS = &tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverIdentity},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}
			server.StartTLS()
			defer server.Close()
			err = probe(caPath, clientCert, clientKey, server.URL, "localhost")
			if (err == nil) != validBody {
				t.Fatalf("probe error=%v, valid body=%v", err, validBody)
			}
			if err := probe(caPath, clientCert, clientKey, server.URL, "wrong.invalid"); err == nil {
				t.Fatal("wrong server name accepted")
			}
		})
	}
}
