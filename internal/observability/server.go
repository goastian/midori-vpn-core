// Package observability provides the dedicated mutual-TLS server used for
// private Prometheus scraping and regional target discovery.
package observability

import (
	"crypto/tls"
	"errors"
	"net/http"

	"github.com/goastian/midori-vpn-core/internal/httpx"
)

func NewServer(addr, certificatePath, keyPath, clientCAPath, allowedClientURI string, handler http.Handler) (*http.Server, error) {
	if handler == nil {
		return nil, errors.New("observability handler is required")
	}
	tlsConfig, err := NewTLSConfig(certificatePath, keyPath, clientCAPath, allowedClientURI)
	if err != nil {
		return nil, err
	}
	server := httpx.NewAPIServer(addr, handler)
	server.TLSConfig = tlsConfig
	return server, nil
}

func NewTLSConfig(certificatePath, keyPath, clientCAPath, allowedClientURI string) (*tls.Config, error) {
	return httpx.NewMutualTLSConfig(certificatePath, keyPath, clientCAPath, allowedClientURI)
}
