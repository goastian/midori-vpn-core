package proxy

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/goastian/midori-vpn-core/internal/nodeplane"
)

var errDataLimit = errors.New("proxy data limit reached")

type dataCharge func(context.Context, string, int64) (int64, error)

func (s *Server) SetDataMeter(charge dataCharge) {
	s.charge = charge
}

type meteredConn struct {
	net.Conn
	ctx    context.Context
	token  string
	charge dataCharge
}

func (c *meteredConn) grant(size int) (int, error) {
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	allowed, err := c.charge(ctx, c.token, int64(size))
	if err != nil {
		return 0, err
	}
	if allowed < 0 || allowed > int64(size) {
		return 0, errors.New("invalid data grant")
	}
	if allowed < int64(size) {
		return int(allowed), errDataLimit
	}
	return int(allowed), nil
}

func (c *meteredConn) Read(buffer []byte) (int, error) {
	if len(buffer) > nodeplane.MaxProxyDataChunk {
		buffer = buffer[:nodeplane.MaxProxyDataChunk]
	}
	n, readErr := c.Conn.Read(buffer)
	if n == 0 {
		return 0, readErr
	}
	allowed, err := c.grant(n)
	if err != nil {
		return allowed, err
	}
	return allowed, readErr
}

func (c *meteredConn) Write(buffer []byte) (int, error) {
	written := 0
	for len(buffer) > 0 {
		size := min(len(buffer), nodeplane.MaxProxyDataChunk)
		allowed, meterErr := c.grant(size)
		if allowed > 0 {
			n, err := c.Conn.Write(buffer[:allowed])
			written += n
			if err != nil {
				return written, err
			}
		}
		if meterErr != nil {
			return written, meterErr
		}
		buffer = buffer[size:]
	}
	return written, nil
}
