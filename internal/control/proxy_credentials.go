package control

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/goastian/midori-vpn-core/internal/respond"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type ProxyCredentialsHandler struct {
	credentials *repo.ProxyCredentialRepo
	servers     *repo.ServerRepo
}

func NewProxyCredentialsHandler(pool *pgxpool.Pool) *ProxyCredentialsHandler {
	return &ProxyCredentialsHandler{repo.NewProxyCredentialRepo(pool), repo.NewServerRepo(pool)}
}

func (h *ProxyCredentialsHandler) Issue(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user := auth.GetUser(r)
	if user == nil || user.IsBanned {
		respond.JsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		SessionID uuid.UUID `json:"session_id"`
		ServerID  uuid.UUID `json:"server_id"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.SessionID == uuid.Nil || req.ServerID == uuid.Nil {
		respond.JsonError(w, "session_id and server_id required", http.StatusBadRequest)
		return
	}
	server, err := h.servers.GetByID(r.Context(), req.ServerID)
	if err != nil || !server.IsActive || server.ProxyPort < 1 {
		respond.JsonError(w, "proxy server unavailable", http.StatusBadRequest)
		return
	}
	token, err := h.credentials.Issue(r.Context(), user.ID, req.SessionID, req.ServerID)
	if err != nil {
		respond.JsonError(w, "proxy credentials unavailable", http.StatusServiceUnavailable)
		return
	}
	host := server.Endpoint
	if host == "" {
		host = server.Host
	}
	respond.JsonOK(w, map[string]any{
		"proxy_token": token, "expires_in": int(repo.ProxyCredentialTTL.Seconds()),
		"session_id": req.SessionID, "audience": "midori-proxy", "scope": "proxy:connect",
		"proxy_endpoints": []map[string]any{{"server_id": server.ID, "host": host, "port": server.ProxyPort}},
	}, http.StatusOK)
}

func (h *ProxyCredentialsHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUser(r)
	sessionID, err := uuid.Parse(chi.URLParam(r, "sessionID"))
	if user == nil {
		respond.JsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err != nil {
		respond.JsonError(w, "invalid session", http.StatusBadRequest)
		return
	}
	if h.credentials.Revoke(r.Context(), user.ID, sessionID) != nil {
		respond.JsonError(w, "session unavailable", http.StatusNotFound)
		return
	}
	respond.JsonOK(w, map[string]bool{"revoked": true}, http.StatusOK)
}

func (h *ProxyCredentialsHandler) SetExitNode(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUser(r)
	sessionID, err := uuid.Parse(chi.URLParam(r, "sessionID"))
	if user == nil {
		respond.JsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err != nil {
		respond.JsonError(w, "invalid session", http.StatusBadRequest)
		return
	}
	var req struct {
		MeshIP      string `json:"mesh_ip"`
		ProxyPort   int    `json:"proxy_port"`
		ProxyScheme string `json:"proxy_scheme"`
	}
	if r.Method != http.MethodDelete {
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.MeshIP == "" || req.ProxyPort < 1 || req.ProxyPort > 65535 || req.ProxyScheme != "http-connect" {
			respond.JsonError(w, "an HTTP CONNECT node with TCP support is required", http.StatusBadRequest)
			return
		}
	}
	if h.credentials.SetExitNode(r.Context(), user.ID, sessionID, req.MeshIP, req.ProxyPort) != nil {
		respond.JsonError(w, "session or HTTP CONNECT exit node unavailable", http.StatusBadRequest)
		return
	}
	respond.JsonOK(w, map[string]string{"status": "ok"}, http.StatusOK)
}
