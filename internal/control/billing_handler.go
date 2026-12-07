package control

import (
	"errors"
	"net/http"
	"time"

	"github.com/goastian/midori-vpn-core/internal/billing"
	"github.com/goastian/midori-vpn-core/internal/respond"
	"github.com/jackc/pgx/v5"
)

func respondQuotaError(w http.ResponseWriter, message string, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, billing.ErrUnavailable) {
		status = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "30")
	}
	respond.SafeError(w, message, err, status)
}

func (h *Handler) BillingNotification(w http.ResponseWriter, r *http.Request) {
	if h.billingClient == nil || len(h.billingWebhookSecret) < 32 {
		respond.JsonError(w, "billing integration unavailable", http.StatusServiceUnavailable)
		return
	}
	notification, err := billing.VerifyNotification(r, h.billingWebhookSecret, time.Now())
	if err != nil {
		respond.JsonError(w, "invalid payment notification", http.StatusUnauthorized)
		return
	}
	user, err := h.userRepo.GetByAuthentikUID(r.Context(), notification.User.AuthentikID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Paid before first VPN login: JIT creation will read the current plan.
		respond.JsonOK(w, map[string]string{"status": "accepted"}, http.StatusOK)
		return
	}
	if err != nil {
		respond.SafeError(w, "billing refresh failed", err, http.StatusServiceUnavailable)
		return
	}
	if err := h.billingClient.InvalidateCache(r.Context(), user.ID); err != nil {
		respond.SafeError(w, "billing cache invalidation failed", err, http.StatusServiceUnavailable)
		return
	}
	sub, err := h.billingClient.GetUserSubscription(r.Context(), user.ID, user.AuthentikUID)
	if err != nil {
		respond.SafeError(w, "billing refresh failed", err, http.StatusServiceUnavailable)
		return
	}
	if err := h.enforceBillingQuota(r.Context(), user, sub.MaxDevices); err != nil {
		respond.SafeError(w, "billing quota reconciliation failed", err, http.StatusServiceUnavailable)
		return
	}
	respond.JsonOK(w, map[string]string{"status": "refreshed"}, http.StatusOK)
}
