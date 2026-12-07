package proxy

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

var errAccessRevoked = errors.New("proxy access revoked")

const (
	accessCheckInterval = 3 * time.Second
	accessCheckTimeout  = time.Second
)

// A gateway shares one active check loop per signed credential, not per HTTP
// request or tunnel. Neither a denial nor an outage extends an existing grant.
type accessLeases struct {
	lifetime context.Context
	check    func(context.Context, string) (bool, error)
	mu       sync.Mutex
	active   map[uuid.UUID]*accessLease
}

type accessLease struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	ready    chan struct{}
	requests int
}

// RequireDeviceAccess installs the control-plane check before the proxy starts.
func (s *Server) RequireDeviceAccess(lifetime context.Context, check func(context.Context, string) (bool, error)) {
	s.leases = &accessLeases{lifetime: lifetime, check: check, active: make(map[uuid.UUID]*accessLease)}
}

func (m *accessLeases) acquire(ctx context.Context, id uuid.UUID, token string, expiry time.Time) (context.Context, func(), error) {
	if id == uuid.Nil {
		return nil, nil, errAccessRevoked
	}
	m.mu.Lock()
	lease := m.active[id]
	if lease == nil {
		untilExpiry, stopExpiry := context.WithDeadline(m.lifetime, expiry)
		leaseCtx, cancel := context.WithCancelCause(untilExpiry)
		lease = &accessLease{
			ctx: leaseCtx, cancel: cancel, ready: make(chan struct{}),
		}
		m.active[id] = lease
		go func() {
			defer stopExpiry()
			defer func() {
				m.mu.Lock()
				defer m.mu.Unlock()
				if m.active[id] == lease {
					delete(m.active, id)
				}
			}()
			m.run(id, lease, token)
		}()
	}
	lease.requests++
	m.mu.Unlock()

	requestCtx, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(lease.ctx, func() { cancel(context.Cause(lease.ctx)) })
	release := func() {
		stop()
		cancel(nil)
		m.mu.Lock()
		lease.requests--
		m.mu.Unlock()
	}
	select {
	case <-lease.ready:
	case <-requestCtx.Done():
		release()
		return nil, nil, context.Cause(requestCtx)
	}
	if cause := context.Cause(lease.ctx); cause != nil {
		release()
		return nil, nil, cause
	}
	return requestCtx, release, nil
}

func (m *accessLeases) run(id uuid.UUID, lease *accessLease, token string) {
	timer := time.NewTicker(accessCheckInterval)
	defer timer.Stop()
	ready := false
	for {
		ctx, cancel := context.WithTimeout(lease.ctx, accessCheckTimeout)
		allowed, err := m.check(ctx, token)
		cancel()
		if err != nil {
			lease.cancel(err)
			return
		}
		if !allowed {
			lease.cancel(errAccessRevoked)
			return
		}
		if !ready {
			close(lease.ready)
			ready = true
		}
		select {
		case <-lease.ctx.Done():
			return
		case <-timer.C:
			// Briefly retain an idle grant so sequential browser requests
			// share the same check. Remove it before skipping renewal.
			m.mu.Lock()
			idle := lease.requests == 0
			if idle {
				delete(m.active, id)
				lease.cancel(nil)
			}
			m.mu.Unlock()
			if idle {
				return
			}
		}
	}
}
