package httpx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
)

// NewMutualTLSConfig verifies the normal client chain/EKU and then authorizes
// one exact SPIFFE URI. Trusting an issuer alone does not authorize its clients.
func NewMutualTLSConfig(certificatePath, keyPath, clientCAPath, allowedClientURI string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server identity: %w", err)
	}
	clientCAPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(clientCAPEM) {
		return nil, errors.New("client CA contains no certificates")
	}
	wantURI, err := url.Parse(allowedClientURI)
	if err != nil || wantURI.Scheme != "spiffe" || wantURI.Host == "" || wantURI.Path == "" ||
		wantURI.User != nil || wantURI.RawQuery != "" || wantURI.Fragment != "" {
		return nil, errors.New("client URI is invalid")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS13,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return errors.New("client certificate was not verified")
			}
			for _, uri := range state.PeerCertificates[0].URIs {
				if uri.String() == wantURI.String() {
					return nil
				}
			}
			return errors.New("client identity is not authorized")
		},
	}, nil
}
