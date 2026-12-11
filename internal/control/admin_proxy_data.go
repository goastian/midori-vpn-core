package control

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/goastian/midori-vpn-core/internal/respond"
)

func (h *Handler) AdminProxyData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var userID *uuid.UUID
	if raw := r.URL.Query().Get("user_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil || id == uuid.Nil {
			respond.JsonError(w, "invalid user id", http.StatusBadRequest)
			return
		}
		userID = &id
	}
	limit, err := h.proxyDataRepo.BaseLimit(r.Context())
	if err != nil {
		respond.SafeError(w, "could not load the free plan", err, http.StatusServiceUnavailable)
		return
	}
	promotions, err := h.proxyDataRepo.ListPromotions(r.Context(), userID)
	if err != nil {
		respond.SafeError(w, "could not load promotions", err, http.StatusServiceUnavailable)
		return
	}
	respond.JsonOK(w, map[string]any{"free_limit_bytes": limit, "promotions": promotions}, http.StatusOK)
}

func (h *Handler) AdminUpdateProxyDataLimit(w http.ResponseWriter, r *http.Request) {
	var request struct {
		FreeLimitBytes int64 `json:"free_limit_bytes"`
	}
	if err := decodeStrictJSON(r.Body, &request); err != nil ||
		request.FreeLimitBytes < 1 || request.FreeLimitBytes > repo.MaxProxyAllowance {
		respond.JsonError(w, "invalid free plan limit", http.StatusBadRequest)
		return
	}
	if err := h.proxyDataRepo.SetBaseLimit(r.Context(), request.FreeLimitBytes); err != nil {
		respond.SafeError(w, "could not update the free plan", err, http.StatusServiceUnavailable)
		return
	}
	admin := auth.GetUser(r)
	h.auditRepo.LogBestEffort(r.Context(), &admin.ID, "admin.proxy-data.limit.update",
		map[string]any{"free_limit_bytes": request.FreeLimitBytes}, r.RemoteAddr)
	respond.JsonOK(w, map[string]int64{"free_limit_bytes": request.FreeLimitBytes}, http.StatusOK)
}

func (h *Handler) AdminCreateProxyPromotion(w http.ResponseWriter, r *http.Request) {
	var request struct {
		RequestID     uuid.UUID  `json:"request_id"`
		UserID        *uuid.UUID `json:"user_id"`
		StartsAt      *time.Time `json:"starts_at"`
		DurationHours int        `json:"duration_hours"`
		ExtraBytes    *int64     `json:"extra_bytes"`
		Note          string     `json:"note"`
	}
	if err := decodeStrictJSON(r.Body, &request); err != nil ||
		request.DurationHours < 1 || request.DurationHours > 24*366 ||
		request.ExtraBytes == nil || *request.ExtraBytes < 0 || *request.ExtraBytes > repo.MaxProxyAllowance ||
		utf8.RuneCountInString(request.Note) > 240 {
		respond.JsonError(w, "invalid promotion", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	start := now
	if request.StartsAt != nil {
		start = request.StartsAt.UTC()
		if start.Before(now) {
			respond.JsonError(w, "promotion start is in the past", http.StatusBadRequest)
			return
		}
	}
	if request.UserID != nil {
		if *request.UserID == uuid.Nil {
			respond.JsonError(w, "invalid user id", http.StatusBadRequest)
			return
		}
		if _, err := h.userRepo.GetByID(r.Context(), *request.UserID); err != nil {
			respond.JsonError(w, "user not found", http.StatusNotFound)
			return
		}
	}
	promotion := repo.ProxyDataPromotion{
		ID: request.RequestID, UserID: request.UserID, StartsAt: start, EndsAt: start.Add(time.Duration(request.DurationHours) * time.Hour),
		ExtraBytes: *request.ExtraBytes, Note: strings.TrimSpace(request.Note),
	}
	created, err := h.proxyDataRepo.CreatePromotion(r.Context(), &promotion)
	if errors.Is(err, pgx.ErrNoRows) {
		respond.JsonError(w, "promotion request already used", http.StatusConflict)
		return
	}
	if err != nil {
		respond.SafeError(w, "could not save the promotion", err, http.StatusServiceUnavailable)
		return
	}
	if created {
		admin := auth.GetUser(r)
		h.auditRepo.LogBestEffort(r.Context(), &admin.ID, "admin.proxy-data.promotion.create",
			map[string]any{"promotion_id": promotion.ID, "user_id": promotion.UserID, "ends_at": promotion.EndsAt, "extra_bytes": promotion.ExtraBytes}, r.RemoteAddr)
	}
	respond.JsonOK(w, promotion, http.StatusCreated)
}

func (h *Handler) AdminRevokeProxyPromotion(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil || id == uuid.Nil {
		respond.JsonError(w, "invalid promotion id", http.StatusBadRequest)
		return
	}
	revoked, err := h.proxyDataRepo.RevokePromotion(r.Context(), id)
	if err != nil {
		respond.SafeError(w, "could not revoke the promotion", err, http.StatusServiceUnavailable)
		return
	}
	if revoked {
		admin := auth.GetUser(r)
		h.auditRepo.LogBestEffort(r.Context(), &admin.ID, "admin.proxy-data.promotion.revoke",
			map[string]any{"promotion_id": id}, r.RemoteAddr)
	}
	respond.JsonOK(w, map[string]bool{"revoked": revoked}, http.StatusOK)
}
