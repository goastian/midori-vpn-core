package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"
)

type forwardDialer func(context.Context, string) (net.Conn, error)

var errForbiddenForwardTarget = errors.New("forbidden forward target")

type forwardResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

func resolveForwardAddresses(ctx context.Context, target string, resolver forwardResolver, allowMesh func(net.IP) bool) ([]string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid forward target")
	}
	lower := strings.TrimSuffix(strings.ToLower(host), ".")
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") {
		return nil, errForbiddenForwardTarget
	}
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("forward target resolution failed")
	}
	pinned := make([]string, 0, len(addresses))
	for _, address := range addresses {
		ip := address.IP
		mesh := allowMesh != nil && allowMesh(ip)
		if address.Zone != "" || (!mesh && (!ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast())) {
			return nil, errForbiddenForwardTarget
		}
		pinned = append(pinned, net.JoinHostPort(ip.String(), port))
	}
	return pinned, nil
}

func forwardTarget(r *http.Request) (string, error) {
	u := r.URL
	if u == nil || u.Scheme != "http" || u.Host == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("an absolute http URL is required")
	}
	if strings.ContainsAny(u.Host, "\\\r\n\t ") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid target host")
	}
	if strings.HasPrefix(u.Host, "[") {
		if net.ParseIP(u.Hostname()) == nil {
			return "", fmt.Errorf("invalid target IP")
		}
	} else if strings.Count(u.Host, ":") > 1 || (strings.Contains(u.Host, ":") && u.Port() == "") {
		return "", fmt.Errorf("invalid target authority")
	}
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", fmt.Errorf("invalid target port")
		}
		port = "80"
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", fmt.Errorf("invalid target port")
	}
	return net.JoinHostPort(u.Hostname(), strconv.Itoa(number)), nil
}

func serveForwardHTTP(w http.ResponseWriter, r *http.Request, dial forwardDialer) {
	target, err := forwardTarget(r)
	if err != nil {
		http.Error(w, "invalid proxy request target", http.StatusBadRequest)
		return
	}
	if upgrade := r.Header.Get("Upgrade"); upgrade != "" && !strings.EqualFold(upgrade, "websocket") {
		http.Error(w, "unsupported protocol upgrade", http.StatusBadRequest)
		return
	}
	// Each request owns its transport, so connections cannot cross user sessions.
	transport := &http.Transport{
		Proxy:                  nil,
		DisableCompression:     true,
		ResponseHeaderTimeout:  30 * time.Second,
		MaxResponseHeaderBytes: 1 << 20,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != target {
				return nil, fmt.Errorf("unexpected proxy target")
			}
			conn, err := dial(ctx, target)
			if err == nil {
				conn.SetDeadline(time.Now().Add(2 * time.Hour))
			}
			return conn, err
		},
	}
	defer transport.CloseIdleConnections()
	handler := &httputil.ReverseProxy{
		ErrorLog:  log.New(io.Discard, "", 0),
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.Host = request.In.URL.Host
			request.Out.URL.Host = target
			request.Out.URL.RawQuery = request.In.URL.RawQuery
			request.Out.Header.Del("Proxy-Authorization")
			request.Out.Header.Del("Proxy-Connection")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, errForbiddenForwardTarget) {
				http.Error(w, "forbidden proxy target", http.StatusForbidden)
				return
			}
			http.Error(w, "proxy upstream request failed", http.StatusBadGateway)
		},
	}
	handler.ServeHTTP(w, r)
}
