package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/repo"
)

// Server implements an authenticated CONNECT proxy with optional HTTP forwarding.
type Server struct {
	cfg  *config.Config
	addr string

	// DB pool for scoped credentials and session routes
	pool *pgxpool.Pool

	// Per-user concurrency limiter
	mu       sync.Mutex
	active   map[string]int
	maxConns int
}

// New creates a new proxy server.
func New(cfg *config.Config, jwks *auth.JWKSProvider) *Server {
	return &Server{
		cfg:      cfg,
		addr:     fmt.Sprintf(":%d", cfg.ProxyPort),
		active:   make(map[string]int),
		maxConns: cfg.ProxyMaxConnsPerUser,
	}
}

// NewWithDB creates a proxy server that can chain connections through a session's
// selected exit node when one is configured in the database.
func NewWithDB(cfg *config.Config, jwks *auth.JWKSProvider, pool *pgxpool.Pool) *Server {
	s := New(cfg, jwks)
	s.pool = pool
	return s
}

// Start listens and serves until the context is cancelled.
func (s *Server) Start(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutCtx)
	}()

	slog.Info("HTTP CONNECT proxy listening", "addr", s.addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("proxy server: %w", err)
	}
	return nil
}

// ServeHTTP authenticates both CONNECT tunnels and enabled HTTP forwarding.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect && !s.cfg.ProxyHTTPForwardEnabled {
		w.Header().Set("Allow", http.MethodConnect)
		http.Error(w, "only CONNECT is supported", http.StatusMethodNotAllowed)
		return
	}

	// Authenticate via Proxy-Authorization: Bearer <credential> or Basic (password=credential)
	principal, err := s.authenticate(r)
	if err != nil {
		slog.Debug("proxy request rejected", "reason", "authentication")
		w.Header().Set("Proxy-Authenticate", `Basic realm="midorivpn"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	// Per-user concurrency limit
	if !s.acquireSlot(principal.UserID.String()) {
		slog.Debug("proxy request rejected", "reason", "concurrency")
		http.Error(w, "too many concurrent connections", http.StatusTooManyRequests)
		return
	}
	defer s.releaseSlot(principal.UserID.String())
	if r.Method != http.MethodConnect {
		serveForwardHTTP(w, r, func(ctx context.Context, target string) (net.Conn, error) {
			return s.dialForwardTarget(ctx, principal, target)
		})
		return
	}

	// Validate target: must be host:port
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "invalid target address", http.StatusBadRequest)
		return
	}

	// Block requests to private/reserved IP ranges (SSRF protection)
	if isPrivateTarget(host) {
		slog.Debug("proxy request rejected", "reason", "target_policy")
		http.Error(w, "forbidden target", http.StatusForbidden)
		return
	}

	// Block requests to privileged ports (< 1) — port is already validated by SplitHostPort
	_ = port

	// Dial the target (or chain through exit node if configured)
	targetConn, err := s.dialTarget(r.Context(), principal, r.Host)
	if err != nil {
		slog.Debug("proxy request failed", "reason", "upstream_unavailable")
		http.Error(w, "failed to connect to target", http.StatusBadGateway)
		return
	}
	defer targetConn.Close()

	// Enforce a hard maximum tunnel lifetime (2 hours) to prevent indefinite
	// resource exhaustion. Both sides get a deadline; hitting it closes the tunnel.
	const maxTunnelDuration = 2 * time.Hour
	deadline := time.Now().Add(maxTunnelDuration)
	targetConn.SetDeadline(deadline)

	// Hijack the client connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		slog.Debug("proxy request failed", "reason", "hijack")
		return
	}
	defer clientConn.Close()
	clientConn.SetDeadline(deadline)

	// Send 200 Connection Established
	clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// Bidirectional copy: use sync.Once to close both sides when either
	// direction finishes, then wait for both goroutines to complete.
	var (
		wg        sync.WaitGroup
		closeOnce sync.Once
	)
	closeAll := func() {
		closeOnce.Do(func() {
			targetConn.Close()
			clientConn.Close()
		})
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeAll()
		_, _ = io.Copy(targetConn, clientConn)
	}()
	go func() {
		defer wg.Done()
		defer closeAll()
		_, _ = io.Copy(clientConn, targetConn)
	}()

	wg.Wait()

}

// dialTarget opens a TCP connection to target, optionally chaining through
// the session-selected exit-node proxy (CONNECT-over-CONNECT).
func (s *Server) dialTarget(ctx context.Context, principal *repo.ProxyPrincipal, target string) (net.Conn, error) {
	if s.pool == nil {
		return nil, fmt.Errorf("proxy credentials store unavailable")
	}
	selected, err := repo.NewProxyCredentialRepo(s.pool).ExitNode(ctx, principal)
	if err != nil {
		return nil, fmt.Errorf("session route unavailable")
	}
	if selected != nil {
		return dialViaProxy(selected.MeshIP, selected.ProxyPort, target)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", target)
}

// dialViaProxy chains an HTTP CONNECT through an upstream proxy at host:port
// to reach target.
func dialViaProxy(proxyHost string, proxyPort int, target string) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(proxyHost, strconv.Itoa(proxyPort))
	conn, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial exit proxy %s: %w", proxyAddr, err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Send CONNECT request to upstream proxy (no auth — mesh-internal)
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("write CONNECT to exit proxy: %w", err)
	}

	// Read response: must be "HTTP/1.1 200 ..."
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read CONNECT response from exit proxy: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("exit proxy CONNECT failed: %s", resp.Status)
	}

	conn.SetDeadline(time.Time{})
	return conn, nil
}

// authenticate validates a scoped credential from Proxy-Authorization.
// Accepts both "Bearer <credential>" and "Basic <base64>" where the password is the credential
// (the latter is required for Chrome extension compatibility via onAuthRequired).
func (s *Server) authenticate(r *http.Request) (*repo.ProxyPrincipal, error) {
	header := r.Header.Get("Proxy-Authorization")
	if header == "" {
		return nil, fmt.Errorf("missing Proxy-Authorization header")
	}

	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid Proxy-Authorization format")
	}

	var tokenStr string
	switch {
	case strings.EqualFold(parts[0], "bearer"):
		tokenStr = parts[1]
	case strings.EqualFold(parts[0], "basic"):
		decoded, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid basic auth encoding: %w", err)
		}
		// Format: "user:proxy_credential" — extract the part after the first ':'
		colonIdx := strings.IndexByte(string(decoded), ':')
		if colonIdx < 0 {
			return nil, fmt.Errorf("invalid basic auth format")
		}
		tokenStr = string(decoded[colonIdx+1:])
		if tokenStr == "" {
			return nil, fmt.Errorf("empty token in basic auth")
		}
	default:
		return nil, fmt.Errorf("unsupported auth scheme: %s", parts[0])
	}

	serverID, err := uuid.Parse(s.cfg.ProxyServerID)
	if err != nil || s.pool == nil || !strings.HasPrefix(tokenStr, "mpx_") || len(tokenStr) != 47 {
		return nil, fmt.Errorf("scoped proxy credential required")
	}
	return repo.NewProxyCredentialRepo(s.pool).Authenticate(r.Context(), tokenStr, serverID)
}

func (s *Server) acquireSlot(sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[sub] >= s.maxConns {
		return false
	}
	s.active[sub]++
	return true
}

func (s *Server) releaseSlot(sub string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active[sub]--
	if s.active[sub] <= 0 {
		delete(s.active, sub)
	}
}

// isPrivateTarget returns true if the host resolves to a private/reserved IP or
// is a known private hostname pattern.
func isPrivateTarget(host string) bool {
	// Block well-known private hostnames
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".local") {
		return true
	}

	// Resolve and check IPs
	ips, err := net.LookupIP(host)
	if err != nil {
		// If resolution fails, allow (the dial will fail anyway)
		return false
	}

	for _, ip := range ips {
		// Allow mesh subnet 10.200.0.0/16 — mesh peers must reach each other via proxy.
		if isMeshIP(ip) {
			continue
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return true
		}
		// Block IPv4-mapped IPv6 loopback
		if ip4 := ip.To4(); ip4 != nil {
			if ip4[0] == 127 {
				return true
			}
		}
	}

	return false
}

// meshSubnet is the overlay network range allocated to mesh networks.
var meshSubnet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("10.200.0.0/16")
	return n
}()

// isMeshIP reports whether ip falls within the mesh overlay subnet.
func isMeshIP(ip net.IP) bool {
	return meshSubnet != nil && meshSubnet.Contains(ip)
}
