package proxy

import (
	"bufio"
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

// Set the absolute deadline after hijacking, when net/http no longer owns the
// client socket. This is used for both CONNECT and WebSocket upgrades.
type deadlineWriter struct {
	http.ResponseWriter
	deadline  time.Time
	ctx       context.Context
	stopClose func() bool
}

func (w *deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *deadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffer, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	if err := conn.SetDeadline(w.deadline); err != nil {
		conn.Close()
		return nil, nil, err
	}
	w.stopClose = context.AfterFunc(w.ctx, func() { _ = conn.Close() })
	return conn, buffer, nil
}

func (w *deadlineWriter) stop() {
	if w.stopClose != nil {
		w.stopClose()
	}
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
			if err != nil {
				return nil, err
			}
			if deadline, ok := r.Context().Deadline(); ok {
				if err := conn.SetDeadline(deadline); err != nil {
					conn.Close()
					return nil, err
				}
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	handler := &httputil.ReverseProxy{
		// ReverseProxy's raw copy/upgrade errors can contain browsing endpoints.
		// Failures still reach the client via ErrorHandler or connection closure;
		// never emit those sensitive raw errors into container/journald logs.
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
			if errors.Is(err, errForbiddenTarget) {
				http.Error(w, "forbidden proxy target", http.StatusForbidden)
				return
			}
			http.Error(w, "proxy upstream request failed", http.StatusBadGateway)
		},
	}
	handler.ServeHTTP(w, r)
}
