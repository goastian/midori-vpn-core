package httpx_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/core"
	"github.com/goastian/midori-vpn-core/internal/httpx"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
)

func TestManagementIdentityPreservesNodeSignaturesAndReplayProtection(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "local sidecar test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	// The self-signed test CA signs a separate endpoint-only client identity.
	leafPublic, leafPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Control endpoint"},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafPublic, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafPrivate)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := nodeauth.NewSigner("control-mtls-test", base64.RawURLEncoding.EncodeToString(signingKey))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := nodeauth.NewVerifier("control-mtls-test="+signer.PublicKey(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	handler := core.NewHandler(&config.Config{}, nil)
	server := httptest.NewUnstartedServer(core.AuthMiddleware(verifier)(http.HandlerFunc(handler.Health)))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	// Trust the TLS test server's own certificate, in addition to the client CA.
	f, err := os.OpenFile(caPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	client, err := httpx.NewClientWithAdditionalCA(5*time.Second, caPath, certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	request := func() *http.Request {
		r, err := http.NewRequest(http.MethodPost, server.URL+"/health?probe=1", bytes.NewReader([]byte("signed-body")))
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.Sign(r, []byte("signed-body")); err != nil {
			t.Fatal(err)
		}
		return r
	}
	send := func(r *http.Request, status int) {
		t.Helper()
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != status {
			t.Fatalf("status=%d, want %d", response.StatusCode, status)
		}
	}
	valid := request()
	replay := valid.Clone(valid.Context())
	// Preserve the original signed bytes when testing a nonce replay.
	replay.Body = io.NopCloser(bytes.NewBufferString("signed-body"))
	send(valid, http.StatusOK)
	send(replay, http.StatusUnauthorized)
	tampered := request()
	// Equal-length bytes and no GetBody prevent a transport retry from
	// replacing the tampered payload with NewRequest's original body.
	tampered.Body = io.NopCloser(bytes.NewBufferString("evil---body"))
	tampered.GetBody = nil
	send(tampered, http.StatusUnauthorized)
	changedURI := request()
	changedURI.URL.RawQuery = "probe=2"
	send(changedURI, http.StatusUnauthorized)
	unsigned := request()
	unsigned.Header.Del(nodeauth.HeaderSignature)
	send(unsigned, http.StatusUnauthorized)
	noIdentity, err := httpx.NewClientWithAdditionalCA(5*time.Second, caPath)
	if err != nil {
		t.Fatal(err)
	}
	defer noIdentity.CloseIdleConnections()
	if response, err := noIdentity.Do(request()); err == nil {
		response.Body.Close()
		t.Fatal("TLS accepted a client without its identity")
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := httpx.NewClientWithAdditionalCA(time.Second, caPath, certPath, keyPath); err == nil {
		t.Fatal("world-readable client private key accepted")
	}
	if _, err := httpx.NewClientWithAdditionalCA(time.Second, "", certPath, keyPath); err == nil {
		t.Fatal("mTLS identity without explicit trust accepted")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "linked.key")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	for _, paths := range [][]string{{certPath}, {"", keyPath}, {certPath, linkPath}, {certPath, certPath}} {
		if _, err := httpx.NewClientWithAdditionalCA(time.Second, caPath, paths...); err == nil {
			t.Fatalf("invalid client identity accepted: %v", paths)
		}
	}
}
