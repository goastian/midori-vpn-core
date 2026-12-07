package config

import "testing"

func TestManagementBackendConfigurationIsAllOrNothingAndLoopbackOnly(t *testing.T) {
	valid := Config{
		DeploymentProfile: "principal", Port: "8080",
		ManagementBackendAddr:             "127.0.0.1:24446",
		ManagementBackendTLSCert:          "/private/backend-server.crt",
		ManagementBackendTLSKey:           "/private/backend-server.key",
		ManagementBackendClientCA:         "/private/root.crt",
		ManagementBackendAllowedClientURI: "spiffe://vpn.astian.org/local-management/principal/backend-client",
	}
	if err := valid.ValidateManagementBackend(); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{}).ValidateManagementBackend(); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*Config){
		"noncanonical port":     func(c *Config) { c.ManagementBackendAddr = "127.0.0.1:024446" },
		"CONNECT collision":     func(c *Config) { c.ProxyEnabled = true; c.ProxyPort = 24446 },
		"partial":               func(c *Config) { c.ManagementBackendTLSKey = "" },
		"wildcard":              func(c *Config) { c.ManagementBackendAddr = "0.0.0.0:24446" },
		"hostname":              func(c *Config) { c.ManagementBackendAddr = "localhost:24446" },
		"ipv6":                  func(c *Config) { c.ManagementBackendAddr = "[::1]:24446" },
		"privileged":            func(c *Config) { c.ManagementBackendAddr = "127.0.0.1:443" },
		"invalid port":          func(c *Config) { c.ManagementBackendAddr = "127.0.0.1:70000" },
		"relative identity":     func(c *Config) { c.ManagementBackendTLSCert = "server.crt" },
		"public port collision": func(c *Config) { c.ManagementBackendAddr = "127.0.0.1:8080" },
		"metrics collision":     func(c *Config) { c.ObservabilityMTLSPort = 24446 },
		"wrong host role":       func(c *Config) { c.DeploymentProfile = "core-node" },
		"caller instead of backend": func(c *Config) {
			c.ManagementBackendAllowedClientURI = "spiffe://vpn.astian.org/local-management/principal/caller-client"
		},
		"unknown profile": func(c *Config) { c.DeploymentProfile = "" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := valid
			change(&cfg)
			if cfg.ValidateManagementBackend() == nil {
				t.Fatal("unsafe management configuration accepted")
			}
		})
	}
	regional := valid
	regional.DeploymentProfile = "core-node"
	regional.ManagementBackendAllowedClientURI = "spiffe://vpn.astian.org/local-management/regional/backend-client"
	if err := regional.ValidateManagementBackend(); err != nil {
		t.Fatal(err)
	}
}
