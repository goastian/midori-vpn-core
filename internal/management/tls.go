// Package management protects the local backend hop behind the PQ sidecar.
package management

import (
	"crypto/tls"
	"errors"
	"os"

	"github.com/goastian/midori-vpn-core/internal/httpx"
)

func NewTLSConfig(cert, key, clientCA, clientURI string) (*tls.Config, error) {
	info, err := os.Lstat(key)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, errors.New("management backend private key must be a regular 0600 file")
	}
	config, err := httpx.NewMutualTLSConfig(cert, key, clientCA, clientURI)
	if err != nil {
		return nil, err
	}
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	config.NextProtos = []string{"http/1.1"}
	return config, nil
}
