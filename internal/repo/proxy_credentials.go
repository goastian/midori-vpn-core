package repo

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ProxyCredentialTTL = 5 * time.Minute

type ProxyPrincipal struct {
	UserID    uuid.UUID
	SessionID uuid.UUID
}

type ProxyCredentialRepo struct{ pool *pgxpool.Pool }

func NewProxyCredentialRepo(pool *pgxpool.Pool) *ProxyCredentialRepo {
	return &ProxyCredentialRepo{pool: pool}
}

func (r *ProxyCredentialRepo) Issue(ctx context.Context, userID, sessionID, serverID uuid.UUID) (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	token := "mpx_" + base64.RawURLEncoding.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `DELETE FROM proxy_credentials WHERE expires_at <= NOW()`); err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM proxy_sessions WHERE expires_at <= NOW()`); err != nil {
		return "", err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO proxy_sessions(id, user_id, expires_at)
        VALUES ($1, $2, NOW() + INTERVAL '24 hours')
        ON CONFLICT (id) DO UPDATE SET expires_at = EXCLUDED.expires_at
        WHERE proxy_sessions.user_id = EXCLUDED.user_id AND NOT proxy_sessions.revoked`, sessionID, userID)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", fmt.Errorf("session unavailable")
	}
	_, err = tx.Exec(ctx, `INSERT INTO proxy_credentials(token_hash, session_id, server_id, audience, scope, expires_at)
        VALUES ($1, $2, $3, 'midori-proxy', 'proxy:connect', NOW() + INTERVAL '5 minutes')`, hash[:], sessionID, serverID)
	if err != nil {
		return "", err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return token, nil
}

func (r *ProxyCredentialRepo) Authenticate(ctx context.Context, token string, serverID uuid.UUID) (*ProxyPrincipal, error) {
	hash := sha256.Sum256([]byte(token))
	p := &ProxyPrincipal{}
	err := r.pool.QueryRow(ctx, `SELECT s.user_id, s.id FROM proxy_credentials c
        JOIN proxy_sessions s ON s.id = c.session_id
        JOIN users u ON u.id = s.user_id
        JOIN vpn_servers v ON v.id = c.server_id
        WHERE c.token_hash = $1 AND c.server_id = $2 AND c.audience = 'midori-proxy'
          AND c.scope = 'proxy:connect' AND c.expires_at > NOW() AND s.expires_at > NOW()
          AND NOT s.revoked AND NOT u.is_banned AND v.is_active AND v.proxy_port > 0`, hash[:], serverID).Scan(&p.UserID, &p.SessionID)
	return p, err
}

func (r *ProxyCredentialRepo) Revoke(ctx context.Context, userID, sessionID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `UPDATE proxy_sessions SET revoked = TRUE WHERE id = $1 AND user_id = $2`, sessionID, userID)
	if err == nil && tag.RowsAffected() != 1 {
		return fmt.Errorf("session unavailable")
	}
	return err
}

func (r *ProxyCredentialRepo) ExitNode(ctx context.Context, p *ProxyPrincipal) (*UserExitNodeSelection, error) {
	var ip *string
	var port *int
	err := r.pool.QueryRow(ctx, `SELECT exit_mesh_ip, exit_proxy_port FROM proxy_sessions
        WHERE id = $1 AND user_id = $2 AND NOT revoked AND expires_at > NOW()`, p.SessionID, p.UserID).Scan(&ip, &port)
	if err != nil || ip == nil {
		return nil, err
	}
	node := &UserExitNodeSelection{MeshIP: *ip, ProxyPort: *port, ProxyScheme: "http-connect", SupportsTCP: true}
	var visible bool
	err = r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mesh_members n JOIN mesh_members m ON m.mesh_id = n.mesh_id
        WHERE m.user_id = $1 AND n.mesh_ip = $2 AND n.proxy_port = $3 AND n.is_exit_node
          AND n.proxy_scheme = 'http-connect' AND n.supports_tcp)`, p.UserID, node.MeshIP, node.ProxyPort).Scan(&visible)
	if err != nil {
		return nil, err
	}
	if !visible {
		return nil, fmt.Errorf("exit node unavailable")
	}
	return node, nil
}

func (r *ProxyCredentialRepo) SetExitNode(ctx context.Context, userID, sessionID uuid.UUID, ip string, port int) error {
	tag, err := r.pool.Exec(ctx, `UPDATE proxy_sessions SET exit_mesh_ip = NULLIF($3, ''), exit_proxy_port = NULLIF($4, 0)
        WHERE id = $1 AND user_id = $2 AND NOT revoked AND expires_at > NOW()
          AND ($3 = '' OR EXISTS(SELECT 1 FROM mesh_members n JOIN mesh_members m ON m.mesh_id = n.mesh_id
            WHERE m.user_id = $2 AND n.mesh_ip = $3 AND n.proxy_port = $4 AND n.is_exit_node
              AND n.proxy_scheme = 'http-connect' AND n.supports_tcp))`, sessionID, userID, ip, port)
	if err == nil && tag.RowsAffected() != 1 {
		return fmt.Errorf("session or HTTP CONNECT exit node unavailable")
	}
	return err
}
