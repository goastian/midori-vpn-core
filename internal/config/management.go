package config

import (
	"errors"
	"net"
	"path/filepath"
	"strconv"
)

func (c *Config) ValidateManagementBackend() error {
	values := []string{
		c.ManagementBackendAddr, c.ManagementBackendTLSCert, c.ManagementBackendTLSKey,
		c.ManagementBackendClientCA, c.ManagementBackendAllowedClientURI,
	}
	configured := 0
	for _, value := range values {
		if value != "" {
			configured++
		}
	}
	if configured == 0 {
		return nil
	}
	if configured != len(values) {
		return errors.New("all five management backend settings must be configured together")
	}
	host, port, err := net.SplitHostPort(c.ManagementBackendAddr)
	number, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || host != "127.0.0.1" || number < 1024 || number > 65535 || strconv.Itoa(number) != port {
		return errors.New("address must be literal 127.0.0.1 and a non-privileged port")
	}
	mainPort, _ := strconv.Atoi(c.Port)
	if number == mainPort || number == c.ObservabilityMTLSPort || (c.ProxyEnabled && number == c.ProxyPort) {
		return errors.New("management backend port collides with another TCP listener")
	}
	for _, path := range []string{c.ManagementBackendTLSCert, c.ManagementBackendTLSKey, c.ManagementBackendClientCA} {
		if !filepath.IsAbs(path) {
			return errors.New("TLS identity and client CA paths must be absolute")
		}
	}
	role := "principal"
	if c.DeploymentProfile == "core-node" {
		role = "regional"
	} else if c.DeploymentProfile != "principal" {
		return errors.New("an explicit principal or core-node profile is required")
	}
	if c.ManagementBackendAllowedClientURI != "spiffe://vpn.astian.org/local-management/"+role+"/backend-client" {
		return errors.New("client URI must be the profile's exact backend-client identity")
	}
	return nil
}
