package control

import "testing"

func TestManagementIdentityForbidsInsecureTransports(t *testing.T) {
	for _, insecure := range []struct {
		skipVerify bool
		allowHTTP  bool
	}{{true, false}, {false, true}, {true, true}} {
		if err := InitCoreClient(insecure.skipVerify, insecure.allowHTTP, "localhost", "/unused/ca", "/unused/cert", "/unused/key"); err == nil {
			t.Fatalf("accepted insecure mTLS configuration: %+v", insecure)
		}
	}
}
