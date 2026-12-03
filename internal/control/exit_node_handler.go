package control

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/goastian/midori-vpn-core/internal/respond"
)

// ExitNodeHandler handles the exit-node sub-routes under /api/v1/control/mesh.
type ExitNodeHandler struct {
	repo *repo.ExitNodeRepo
}

func NewExitNodeHandler(pool *pgxpool.Pool) *ExitNodeHandler {
	return &ExitNodeHandler{
		repo: repo.NewExitNodeRepo(pool),
	}
}

// RegisterExitNode marks the calling user as an exit node in one of their mesh memberships.
// POST /api/v1/control/mesh/exit-node/register
// Body: { "mesh_id": "...", "proxy_scheme": "socks5", "proxy_port": 1080, "supports_tcp": true, "supports_udp": true }
func (h *ExitNodeHandler) RegisterExitNode(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUser(r)
	if user == nil {
		respond.JsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	userID := user.ID

	var req struct {
		MeshID      uuid.UUID `json:"mesh_id"`
		ProxyScheme string    `json:"proxy_scheme"`
		ProxyPort   int       `json:"proxy_port"`
		SupportsTCP bool      `json:"supports_tcp"`
		SupportsUDP bool      `json:"supports_udp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respond.JsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.ProxyPort <= 0 || req.ProxyPort > 65535 {
		respond.JsonError(w, "proxy_port must be 1-65535", http.StatusBadRequest)
		return
	}
	if req.MeshID == uuid.Nil {
		respond.JsonError(w, "mesh_id required", http.StatusBadRequest)
		return
	}
	req.ProxyScheme = normalizeProxyScheme(req.ProxyScheme)
	if req.ProxyScheme == "" {
		respond.JsonError(w, "proxy_scheme must be socks5 or http-connect", http.StatusBadRequest)
		return
	}
	if !req.SupportsTCP {
		respond.JsonError(w, "supports_tcp is required for exit nodes", http.StatusBadRequest)
		return
	}

	if err := h.repo.RegisterExitNode(r.Context(), userID, req.MeshID, req.ProxyScheme, req.ProxyPort, req.SupportsTCP, req.SupportsUDP); err != nil {
		slog.Error("RegisterExitNode", "err", err)
		respond.JsonError(w, "failed to register exit node", http.StatusInternalServerError)
		return
	}
	respond.JsonOK(w, map[string]string{"status": "registered"}, http.StatusOK)
}

// DeregisterExitNode removes the calling user's exit-node status.
// DELETE /api/v1/control/mesh/exit-node/register
// Body: { "mesh_id": "..." }
func (h *ExitNodeHandler) DeregisterExitNode(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUser(r)
	if user == nil {
		respond.JsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	userID := user.ID

	var req struct {
		MeshID uuid.UUID `json:"mesh_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respond.JsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.MeshID == uuid.Nil {
		respond.JsonError(w, "mesh_id required", http.StatusBadRequest)
		return
	}

	if err := h.repo.DeregisterExitNode(r.Context(), userID, req.MeshID); err != nil {
		slog.Error("DeregisterExitNode", "err", err)
		respond.JsonError(w, "failed to deregister exit node", http.StatusInternalServerError)
		return
	}
	respond.JsonOK(w, map[string]string{"status": "deregistered"}, http.StatusOK)
}

// ListExitNodes returns all exit nodes visible to the calling user.
// GET /api/v1/control/mesh/exit-nodes
func (h *ExitNodeHandler) ListExitNodes(w http.ResponseWriter, r *http.Request) {
	user := auth.GetUser(r)
	if user == nil {
		respond.JsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	userID := user.ID

	var nodes []repo.ExitNode
	var err error
	if r.URL.Query().Get("transport") == "http-connect" {
		nodes, err = h.repo.ListHTTPExitNodes(r.Context(), userID)
	} else if r.URL.Query().Get("transport") == "" || r.URL.Query().Get("transport") == "socks5" {
		nodes, err = h.repo.ListExitNodes(r.Context(), userID)
	} else {
		respond.JsonError(w, "unsupported transport", http.StatusBadRequest)
		return
	}
	if err != nil {
		slog.Error("ListExitNodes", "err", err)
		respond.JsonError(w, "failed to list exit nodes", http.StatusInternalServerError)
		return
	}
	if nodes == nil {
		nodes = []repo.ExitNode{}
	}
	respond.JsonOK(w, nodes, http.StatusOK)
}

// SetExitNode retires the shared per-user route in favor of proxy sessions.
func (h *ExitNodeHandler) SetExitNode(w http.ResponseWriter, r *http.Request) {
	respond.JsonError(w, "use /proxy-sessions/{sessionID}/exit-node for session-scoped HTTP CONNECT routing", http.StatusGone)
}

func (h *ExitNodeHandler) ClearExitNode(w http.ResponseWriter, r *http.Request) {
	respond.JsonError(w, "use /proxy-sessions/{sessionID}/exit-node for session-scoped HTTP CONNECT routing", http.StatusGone)
}

func normalizeProxyScheme(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "http-connect"
	}
	switch s {
	case "http-connect", "socks5":
		return s
	default:
		return ""
	}
}
