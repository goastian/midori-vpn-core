package control

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/goastian/midori-vpn-core/internal/respond"
)

type proxyPlan struct {
	PlanSlug           string     `json:"plan_slug"`
	UsageAvailable     bool       `json:"usage_available"`
	UnlimitedUntil     *time.Time `json:"unlimited_until,omitempty"`
	OnboardingRequired bool       `json:"onboarding_required"`
	UsedBytes          *int64     `json:"used_bytes,omitempty"`
	TransferredBytes   *int64     `json:"transferred_bytes,omitempty"`
	LimitBytes         int64      `json:"limit_bytes"`
	ResetsAt           time.Time  `json:"resets_at"`
	UpgradeURL         string     `json:"upgrade_url,omitempty"`
}

func paymentCheckoutURL(origin string) string {
	parsed, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/checkout"
	return parsed.String()
}

func (h *Handler) proxyEntitlement(ctx context.Context, user *models.User) (string, bool, error) {
	if h.billingClient != nil {
		plan, err := h.billingClient.GetUserSubscription(ctx, user.ID, user.AuthentikUID)
		if err != nil {
			return "", false, err
		}
		if plan.PlanID != nil && plan.PlanSlug != "" && plan.PlanSlug != "free" {
			return plan.PlanSlug, false, nil
		}
	}
	return "free", true, nil
}

func (h *Handler) ProxyPlan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user := auth.GetUser(r)
	if user == nil {
		respond.JsonError(w, "not authenticated", http.StatusUnauthorized)
		return
	}
	slug, metered, err := h.proxyEntitlement(r.Context(), user)
	if err != nil {
		respondQuotaError(w, "proxy plan unavailable", err)
		return
	}
	now := time.Now()
	_, reset := repo.ProxyDataPeriod(now)
	var status repo.ProxyDataStatus
	if metered {
		if r.Method == http.MethodPost {
			if err := h.proxyDataRepo.ChooseFree(r.Context(), user.ID); err != nil {
				respond.SafeError(w, "could not save proxy plan", err, http.StatusServiceUnavailable)
				return
			}
		}
		status, err = h.proxyDataRepo.Status(r.Context(), user.ID, now)
		if err != nil {
			respond.SafeError(w, "could not load proxy usage", err, http.StatusServiceUnavailable)
			return
		}
	}
	plan := proxyPlan{
		PlanSlug: slug, ResetsAt: reset,
		OnboardingRequired: metered && !status.Chosen, UpgradeURL: h.proxyCheckoutURL,
	}
	if metered && h.proxyDataEnabled {
		plan.UsageAvailable = true
		plan.LimitBytes, plan.UsedBytes, plan.TransferredBytes = status.Limit, &status.Used, &status.Transferred
		plan.UnlimitedUntil = status.UnlimitedUntil
	}
	respond.JsonOK(w, plan, http.StatusOK)
}
