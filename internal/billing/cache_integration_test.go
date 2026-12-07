package billing

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestCacheNeverExtendsPaidThroughTime(t *testing.T) {
	rawURL := os.Getenv("TEST_REDIS_URL")
	if rawURL == "" {
		t.Skip("requires isolated TEST_REDIS_URL")
	}
	options, err := redis.ParseURL(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(options)
	ctx := context.Background()
	userID := uuid.New()
	key := redisKeyPrefix + userID.String()
	t.Cleanup(func() {
		if err := rdb.Del(context.Background(), key).Err(); err != nil {
			t.Errorf("cleanup cache: %v", err)
		}
		if err := rdb.Close(); err != nil {
			t.Errorf("close cache client: %v", err)
		}
	})
	paid := true
	ends := time.Now().Add(time.Minute)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entries := []models.AstianSubscriptionPayload{}
		if paid {
			entries = append(entries, models.AstianSubscriptionPayload{
				ServiceSlug: "midori-vpn", IsActive: true, EndsAt: &ends,
				Plan: &models.AstianPlanPayload{ID: 1, Slug: "pro"},
			})
		}
		_ = json.NewEncoder(w).Encode(models.AstianEntitlementResponse{AuthentikID: "subject", Entitlements: entries})
	}))
	defer server.Close()
	client := NewClient(&config.Config{AstianPaymentURL: server.URL}, rdb)
	if _, err := client.GetUserSubscription(ctx, userID, "subject"); err != nil {
		t.Fatal(err)
	}
	ttl, err := rdb.PTTL(ctx, key).Result()
	if err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatalf("paid cache extends paid-through time: ttl=%s err=%v", ttl, err)
	}
	// A stale historical cache entry must not preserve paid eligibility even if
	// its Redis TTL is incorrectly longer than the paid-through timestamp.
	expired := client.defaultFreePlan(userID)
	expired.PlanSlug = "pro"
	expired.CurrentPeriodEnd = time.Now().Add(-time.Minute)
	body, err := json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, key, body, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	paid = false
	sub, err := client.GetUserSubscription(ctx, userID, "subject")
	if err != nil || sub.PlanSlug != "free" {
		t.Fatalf("expired paid cache still granted access: sub=%+v err=%v", sub, err)
	}
}
