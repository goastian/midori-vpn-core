// pq-tls-probe checks real Go X.509 and TLS interoperability without bypassing
// verification. Lab keys and certificates must remain outside the repository.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

func main() {
	ca := flag.String("ca", "", "PEM CA certificate")
	cert := flag.String("cert", "", "PEM client certificate")
	key := flag.String("key", "", "unencrypted disposable PEM client key")
	address := flag.String("url", "https://127.0.0.1:24443/", "laboratory HTTPS endpoint")
	name := flag.String("server-name", "localhost", "verified TLS server name")
	flag.Parse()
	fmt.Println("Runtime:", runtime.Version())
	if err := probe(*ca, *cert, *key, *address, *name); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func probe(caPath, certPath, keyPath, address, serverName string) error {
	data, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("CA is not a PEM certificate")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA: %w", err)
	}
	fmt.Println("CA public key:", ca.PublicKeyAlgorithm, "signature:", ca.SignatureAlgorithm)
	if err := ca.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("verify root self-signature: %w", err)
	}
	identity, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load mTLS identity: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: serverName,
		Certificates:     []tls.Certificate{identity},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get(address)
	if err != nil {
		return fmt.Errorf("verified mTLS request: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return err
	}
	if len(body) > 4096 || !strings.Contains(string(body), "Astian disposable PQ mTLS lab") {
		return fmt.Errorf("missing or oversized remote laboratory response")
	}
	state := response.TLS
	if response.StatusCode != http.StatusOK || state == nil ||
		len(state.VerifiedChains) == 0 || state.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("unexpected HTTP status or unverified/non-hybrid connection")
	}
	fmt.Printf("PASS: HTTP %d, TLS %x, group %s, cipher %s, verified chains %d\n",
		response.StatusCode, state.Version, state.CurveID,
		tls.CipherSuiteName(state.CipherSuite), len(state.VerifiedChains))
	fmt.Printf("Remote response: %s", body)
	return nil
}
