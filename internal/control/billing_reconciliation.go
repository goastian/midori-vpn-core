package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/google/uuid"
)

// Keep the oldest connected devices on downgrade, with UUID as a stable tie
// breaker. Device/account identities are never revoked by a paid-plan expiry.
func excessBillingPeers(peers []models.Peer, limit int) []uuid.UUID {
	ordered := append([]models.Peer(nil), peers...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].CreatedAt.Equal(ordered[j].CreatedAt) {
			return ordered[i].ID.String() < ordered[j].ID.String()
		}
		return ordered[i].CreatedAt.Before(ordered[j].CreatedAt)
	})
	retained := make(map[uuid.UUID]bool)
	var excess []uuid.UUID
	for _, peer := range ordered {
		if !peer.IsActive {
			continue
		}
		deviceID := peer.ID
		if peer.DeviceID != nil {
			deviceID = *peer.DeviceID
		}
		if retained[deviceID] {
			continue
		}
		if len(retained) < limit {
			retained[deviceID] = true
		} else {
			excess = append(excess, peer.ID)
		}
	}
	return excess
}

func (h *Handler) enforceBillingQuota(ctx context.Context, user *models.User, limit int) error {
	if limit < 1 {
		return fmt.Errorf("invalid billing device limit")
	}
	peers, err := h.peerRepo.ListActiveByUser(ctx, user.ID)
	if err != nil {
		return err
	}
	for _, id := range excessBillingPeers(peers, limit) {
		if _, err := h.disconnectPeer(ctx, id); err != nil {
			return fmt.Errorf("record billing downgrade disconnect: %w", err)
		}
	}
	return nil
}

// Cache expiry and this pass repair missed notifications and enforce paid-through
// expirations. Billing outages do not manufacture downgrades or cut live tunnels.
func (h *Handler) RunBillingReconciliation(ctx context.Context) {
	if h.billingClient == nil {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := h.reconcileBilling(ctx); err != nil && ctx.Err() == nil {
			slog.Error("billing reconciliation failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (h *Handler) reconcileBilling(ctx context.Context) error {
	after := uuid.Nil
	var failures error
	for {
		users, err := h.userRepo.ListWithActivePeers(ctx, after, 100)
		if err != nil {
			return err
		}
		for i := range users {
			user := &users[i]
			sub, err := h.billingClient.GetUserSubscription(ctx, user.ID, user.AuthentikUID)
			after = user.ID
			if err != nil {
				failures = errors.Join(failures, err)
				continue
			}
			if err := h.enforceBillingQuota(ctx, user, sub.MaxDevices); err != nil {
				failures = errors.Join(failures, err)
			}
		}
		if len(users) < 100 {
			return failures
		}
	}
}
