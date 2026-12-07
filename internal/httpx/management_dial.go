package httpx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// ConfigureManagementLocalRoutes accepts a finite origin=loopback mapping.
// Separate sidecars may represent the principal's own Core and the regional,
// without turning the transport into a generic proxy or allowing a fallback.
// Remote HTTPS URLs/TLS identity remain unchanged. Configure before first use.
func ConfigureManagementLocalRoutes(client *http.Client, routes string) error {
	if routes == "" {
		return nil
	}
	destinations := make(map[string]string)
	localDestinations := make(map[string]bool)
	for _, route := range strings.Split(routes, ",") {
		origin, address, found := strings.Cut(route, "=")
		if !found {
			return errors.New("management local route must contain origin=loopback-address")
		}
		authority, local, err := managementDestination(origin, address)
		if err != nil {
			return err
		}
		if _, exists := destinations[authority]; exists {
			return errors.New("duplicate management peer origin")
		}
		if localDestinations[local] {
			return errors.New("management origins require separate fixed-destination sidecars")
		}
		destinations[authority] = local
		localDestinations[local] = true
	}
	return configureManagementDestinations(client, destinations)
}

func managementDestination(origin, localAddress string) (string, string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", errors.New("management peer origin must be an exact HTTPS origin without path or credentials")
	}
	peer, err := netip.ParseAddrPort(u.Host)
	if err != nil || !peer.Addr().Is4() || !peer.Addr().IsPrivate() || peer.Port() == 0 {
		return "", "", errors.New("management peer origin must contain a private IPv4 address and explicit port")
	}
	local, err := netip.ParseAddrPort(localAddress)
	if err != nil || !local.Addr().IsLoopback() || local.Addr().Zone() != "" || local.Port() == 0 {
		return "", "", errors.New("management local address must be a literal loopback address and port")
	}
	return u.Host, netip.AddrPortFrom(local.Addr().Unmap(), local.Port()).String(), nil
}

func configureManagementDestinations(client *http.Client, destinations map[string]string) error {
	if client == nil {
		return errors.New("management HTTP client is missing")
	}
	base, ok := client.Transport.(*http.Transport)
	if !ok || base.TLSClientConfig == nil || base.TLSClientConfig.InsecureSkipVerify ||
		base.TLSClientConfig.RootCAs == nil || len(base.TLSClientConfig.Certificates) == 0 ||
		base.TLSClientConfig.ServerName != "" {
		return errors.New("management local routing requires verified mTLS with URL-derived server identity")
	}
	// A fresh bounded transport deliberately discards custom TLS dialing
	// hooks. TLS must use net/http's URL-derived verification, not an injected
	// connection or a separate handshake with a different server identity.
	transport := NewClient(client.Timeout).Transport.(*http.Transport)
	transport.TLSClientConfig = base.TLSClientConfig.Clone()
	// Keep each connection bound to one mapped origin/sidecar, with no HTTP/2
	// cross-origin connection reuse or alternate TLS dialing.
	transport.ForceAttemptHTTP2 = false
	transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	transport.MaxIdleConns = base.MaxIdleConns
	transport.MaxIdleConnsPerHost = base.MaxIdleConnsPerHost
	transport.MaxConnsPerHost = base.MaxConnsPerHost
	transport.Proxy = nil // Never use environment proxies for this private hop.
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		local, allowed := destinations[address]
		if network != "tcp" || !allowed {
			return nil, errors.New("management dial destination is not a configured peer")
		}
		return dial(ctx, network, local)
	}
	client.Transport = &managementOriginTransport{transport: transport, destinations: destinations}
	return nil
}

type managementOriginTransport struct {
	transport    *http.Transport
	destinations map[string]string
}

func (t *managementOriginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	_, allowed := t.destinations[req.URL.Host]
	if req.URL.Scheme != "https" || !allowed || req.URL.User != nil ||
		(req.Host != "" && req.Host != req.URL.Host) {
		return nil, errors.New("management request is outside the configured HTTPS peer origin")
	}
	return t.transport.RoundTrip(req)
}

func (t *managementOriginTransport) CloseIdleConnections() {
	t.transport.CloseIdleConnections()
}
