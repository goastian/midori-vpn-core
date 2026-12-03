package proxy

import (
	"context"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"net"
	"time"
)

func (s *Server) dialForwardTarget(ctx context.Context, principal *repo.ProxyPrincipal, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addresses, err := resolveForwardAddresses(ctx, target, net.DefaultResolver, isMeshIP)
	if err != nil {
		return nil, err
	}
	for _, address := range addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, dialErr := s.dialTarget(ctx, principal, address)
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}
