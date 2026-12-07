package repo

import (
	"context"

	"github.com/google/uuid"
)

// ProxyDeviceAllowed binds a previously verified credential to the calling
// node and checks the current device/account state in the principal database.
func (r *MulticlusterRepo) ProxyDeviceAllowed(ctx context.Context, nodeID, serverID, clusterID, userID, deviceID uuid.UUID) (bool, error) {
	var allowed bool
	err := r.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM vpn_servers s
			JOIN core_nodes n ON n.id = s.node_id
			JOIN clusters c ON c.id = n.cluster_id
			JOIN vpn_server_transports t ON t.server_id = s.id AND t.protocol = 'proxy'
			JOIN devices d ON d.id = $5 AND d.user_id = $4
			JOIN users u ON u.id = d.user_id
			WHERE n.id = $1 AND s.id = $2 AND c.id = $3
			  AND n.state = 'active' AND c.state = 'active'
			  AND s.is_active AND NOT s.legacy_node_unbound AND s.draining_at IS NULL
			  AND t.enabled AND d.revoked_at IS NULL AND NOT u.is_banned
			  AND 'vpn-users' = ANY(u.groups)
		)`, nodeID, serverID, clusterID, userID, deviceID).Scan(&allowed)
	return allowed, err
}
