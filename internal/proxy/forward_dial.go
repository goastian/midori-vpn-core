package proxy

import (
	"context"
	"net"
	"time"
)

func (s *Server) dialForwardTarget(ctx context.Context, sub, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Reuse CONNECT's stricter public-address policy and pinned-IP dial path.
	// In particular, public forwarding does not gain a mesh/private-IP exception.
	return s.dialTarget(ctx, sub, target)
}
