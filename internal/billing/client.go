package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/httpx"
	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	entitlementsCacheTTL = 15 * time.Minute
	// Do not reuse entries produced by the old numeric-ID lookup/fallback.
	redisKeyPrefix       = "billing:v2:entitlements:"
)

var ErrUnavailable = errors.New("payment entitlements unavailable")

type Client struct {
	cfg        *config.Config
	httpClient *http.Client
	redis      *redis.Client
}

func NewClient(cfg *config.Config, rdb *redis.Client) *Client {
	return &Client{
		cfg:        cfg,
		httpClient: httpx.NewClient(1200 * time.Millisecond),
		redis:      rdb,
	}
}

// GetUserSubscription retrieves active plan, quota and entitlements for a user.
// Checks Redis first, then Payments. Only a successful authoritative response
// without an eligible paid subscription selects the free plan.
func (c *Client) GetUserSubscription(ctx context.Context, userID uuid.UUID, authentikUID string) (*models.UserSubscription, error) {
	cacheKey := fmt.Sprintf("%s%s", redisKeyPrefix, userID.String())

	// 1. Try Redis cache
	if c.redis != nil {
		val, err := c.redis.Get(ctx, cacheKey).Result()
		if err == nil && val != "" {
			var sub models.UserSubscription
			if err := json.Unmarshal([]byte(val), &sub); err == nil && sub.CurrentPeriodEnd.After(time.Now()) {
				return &sub, nil
			}
		}
	}

	// 2. Fetch from astian-payment API if configured
	sub, err := c.fetchFromAstianPayment(ctx, userID, authentikUID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	// 3. Populate Redis cache
	if c.redis != nil && sub != nil {
		if data, err := json.Marshal(sub); err == nil {
			bgCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ttl := min(entitlementsCacheTTL, time.Until(sub.CurrentPeriodEnd))
			if ttl > 0 {
				if err := c.redis.Set(bgCtx, cacheKey, data, ttl).Err(); err != nil {
					slog.Warn("billing cache write failed", "error", err)
				}
			}
		}
	}

	return sub, nil
}

// InvalidateCache clears the Redis cache for a user upon webhook notification.
func (c *Client) InvalidateCache(ctx context.Context, userID uuid.UUID) error {
	if c.redis == nil {
		return nil
	}
	cacheKey := fmt.Sprintf("%s%s", redisKeyPrefix, userID.String())
	return c.redis.Del(ctx, cacheKey).Err()
}

func (c *Client) fetchFromAstianPayment(ctx context.Context, userID uuid.UUID, authentikUID string) (*models.UserSubscription, error) {
	if c.cfg.AstianPaymentURL == "" {
		return nil, fmt.Errorf("astian-payment URL not configured")
	}

	// Astian Payment Internal API endpoint
	if authentikUID == "" {
		return nil, errors.New("missing Authentik subject")
	}
	query := url.Values{"subject": {authentikUID}, "service_slug": {"midori-vpn"}}
	apiURL := c.cfg.AstianPaymentURL + "/api/internal/v1/identities/authentik/entitlements?" + query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	if c.cfg.AstianPaymentToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.AstianPaymentToken)
		req.Header.Set("X-Service-Token", c.cfg.AstianPaymentToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("astian-payment returned status %d", resp.StatusCode)
	}

	body, err := httpx.ReadBody(resp.Body, httpx.MaxResponseBytes)
	if err != nil {
		code := "response_read_failed"
		responseBytes := 0
		if errors.Is(err, httpx.ErrResponseTooLarge) {
			code = "response_too_large"
			responseBytes = httpx.MaxResponseBytes + 1
		}
		return nil, httpx.NewRemoteError("astian_payment_entitlements", code, resp.StatusCode, responseBytes, err)
	}
	var payload models.AstianEntitlementResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, httpx.NewRemoteError("astian_payment_entitlements", "response_invalid", resp.StatusCode, len(body), err)
	}
	if payload.AuthentikID != authentikUID || payload.Entitlements == nil {
		return nil, errors.New("payment response has missing or mismatched identity/entitlements")
	}

	return c.mapPayloadToSubscription(userID, &payload), nil
}

func (c *Client) mapPayloadToSubscription(userID uuid.UUID, payload *models.AstianEntitlementResponse) *models.UserSubscription {
	sub := c.defaultFreePlan(userID)

	if len(payload.Entitlements) == 0 {
		return sub
	}

	// Payments orders subscriptions newest first. Never grant another service's
	// plan or keep a cancelled subscription beyond its paid-through timestamp.
	var activeSub models.AstianSubscriptionPayload
	found := false
	for _, candidate := range payload.Entitlements {
		if candidate.ServiceSlug != "midori-vpn" || !candidate.IsActive ||
			(candidate.EndsAt != nil && !candidate.EndsAt.After(time.Now())) {
			continue
		}
		activeSub, found = candidate, true
		break
	}
	if !found {
		return sub
	}
	sub.IsActive = activeSub.IsActive
	sub.IsOnTrial = activeSub.IsOnTrial
	sub.IsOnGracePeriod = activeSub.IsOnGracePeriod
	sub.StripeStatus = activeSub.StripeStatus
	sub.TrialEndsAt = activeSub.TrialEndsAt
	if activeSub.EndsAt != nil {
		sub.CurrentPeriodEnd = *activeSub.EndsAt
	}

	if activeSub.Plan != nil {
		sub.PlanID = &activeSub.Plan.ID
		sub.PlanSlug = activeSub.Plan.Slug
		sub.PlanName = activeSub.Plan.Name
	}

	// Parse Typed Entitlements
	if devices, ok := activeSub.Entitlements["midori-vpn.devices_max"]; ok {
		sub.MaxDevices = toInt(devices, sub.MaxDevices)
	}
	if bw, ok := activeSub.Entitlements["midori-vpn.bandwidth_gb"]; ok {
		sub.BandwidthLimitGB = int64(toInt(bw, int(sub.BandwidthLimitGB)))
	}
	if speed, ok := activeSub.Entitlements["midori-vpn.speed_limit_mbps"]; ok {
		sub.SpeedLimitMbps = toInt(speed, sub.SpeedLimitMbps)
	}
	if adblock, ok := activeSub.Entitlements["midori-vpn.adblock"]; ok {
		if b, ok := adblock.(bool); ok {
			sub.AdblockEnabled = b
		}
	}

	sub.UpdatedAt = time.Now()
	return sub
}

func (c *Client) defaultFreePlan(userID uuid.UUID) *models.UserSubscription {
	now := time.Now()
	return &models.UserSubscription{
		UserID:             userID,
		PlanSlug:           "free",
		PlanName:           "Free Plan",
		StripeStatus:       "active",
		IsActive:           true,
		IsOnTrial:          false,
		IsOnGracePeriod:    false,
		MaxDevices:         1,
		BandwidthLimitGB:   10, // 10 GB Free Monthly
		SpeedLimitMbps:     0,  // Unlimited Nominal
		AllowedLocations:   []string{"DO", "US"},
		AdblockEnabled:     false,
		CurrentPeriodStart: now,
		CurrentPeriodEnd:   now.AddDate(0, 1, 0),
		CreatedAt:          now,
		UpdatedAt:          now,
	}
}

func toInt(v interface{}, fallback int) int {
	switch val := v.(type) {
	case int:
		return val
	case float64:
		return int(val)
	case string:
		if n, err := strconv.Atoi(val); err == nil {
			return n
		}
	}
	return fallback
}
