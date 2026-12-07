package control

import (
	"bytes"
	"log/slog"
	"net/http"

	"github.com/goastian/midori-vpn-core/internal/nodeplane"
	"github.com/goastian/midori-vpn-core/internal/proxytoken"
	"github.com/goastian/midori-vpn-core/internal/respond"
)

func (h *NodePlaneHandler) ProxyAccess(tokens *proxytoken.Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		body, err := readNodePlaneBody(r)
		if err != nil {
			respond.JsonError(w, "invalid proxy access request", http.StatusBadRequest)
			return
		}
		nodeID, ok := h.authenticateNodeRequest(w, r, body)
		if !ok {
			return
		}
		var request nodeplane.ProxyAccessRequest
		if err := decodeStrictJSON(bytes.NewReader(body), &request); err != nil {
			respond.JsonError(w, "invalid proxy access request", http.StatusBadRequest)
			return
		}
		claims, err := tokens.Verify(request.Credential, proxytoken.AudienceVPNProxy, request.ServerID, request.ClusterID)
		if err != nil || claims.LegacyHMAC {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		allowed, err := h.repo.ProxyDeviceAllowed(r.Context(), nodeID, claims.ServerID, claims.ClusterID, claims.UserID, claims.DeviceID)
		if err != nil {
			slog.Warn("proxy access store unavailable", "operation", "proxy_access")
			respond.JsonError(w, "proxy access verification unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
