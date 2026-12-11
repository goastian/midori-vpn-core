package control

import (
	"bytes"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/goastian/midori-vpn-core/internal/nodeplane"
	"github.com/goastian/midori-vpn-core/internal/proxytoken"
	"github.com/goastian/midori-vpn-core/internal/respond"
	"github.com/google/uuid"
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
		if h.proxyDeviceAllowed(w, r, nodeID, claims) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (h *NodePlaneHandler) proxyDeviceAllowed(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID, claims proxytoken.Claims) bool {
	allowed, err := h.repo.ProxyDeviceAllowed(r.Context(), nodeID, claims.ServerID, claims.ClusterID, claims.UserID, claims.DeviceID)
	if err != nil {
		slog.Warn("proxy access store unavailable", "operation", "proxy_access")
		respond.JsonError(w, "proxy access verification unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !allowed {
		w.WriteHeader(http.StatusForbidden)
	}
	return allowed
}

func (h *NodePlaneHandler) ProxyData(tokens *proxytoken.Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		body, err := readNodePlaneBody(r)
		if err != nil {
			respond.JsonError(w, "invalid proxy data request", http.StatusBadRequest)
			return
		}
		nodeID, ok := h.authenticateNodeRequest(w, r, body)
		if !ok {
			return
		}
		var request nodeplane.ProxyDataRequest
		if err := decodeStrictJSON(bytes.NewReader(body), &request); err != nil ||
			request.Bytes <= 0 || request.Bytes > nodeplane.MaxProxyDataChunk {
			respond.JsonError(w, "invalid proxy data request", http.StatusBadRequest)
			return
		}
		claims, err := tokens.Verify(request.Credential, proxytoken.AudienceVPNProxy, request.ServerID, request.ClusterID)
		if err != nil || claims.LegacyHMAC || !claims.ProxyMetered {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !h.proxyDeviceAllowed(w, r, nodeID, claims) {
			return
		}
		charged, err := h.proxyDataRepo.Charge(r.Context(), claims.UserID, time.Now(), request.Bytes)
		if err != nil {
			respond.SafeError(w, "proxy data verification unavailable", err, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(nodeplane.ProxyDataHeader, strconv.FormatInt(charged, 10))
		w.WriteHeader(http.StatusNoContent)
	}
}
