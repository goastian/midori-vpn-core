package billing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/httpx"
	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/google/uuid"
)

func TestLookupUsesExternalIdentityWithoutPathInterpolation(t *testing.T) {
	subject := "opaque/subject?with=delimiters"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/internal/v1/identities/authentik/entitlements" ||
			r.URL.Query().Get("subject") != subject || r.URL.Query().Get("service_slug") != "midori-vpn" {
			t.Errorf("unexpected identity lookup: %s", r.URL)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"authentik_id": subject, "entitlements": []any{}})
	}))
	defer server.Close()
	client := NewClient(&config.Config{AstianPaymentURL: server.URL}, nil)
	sub, err := client.GetUserSubscription(context.Background(), uuid.New(), subject)
	if err != nil || sub.PlanSlug != "free" {
		t.Fatalf("subscription=%+v err=%v", sub, err)
	}
}

func TestPaymentFailuresNeverBecomeFreeEntitlements(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			defer server.Close()
			client := NewClient(&config.Config{AstianPaymentURL: server.URL}, nil)
			sub, err := client.GetUserSubscription(context.Background(), uuid.New(), "subject")
			if err == nil || sub != nil {
				t.Fatalf("HTTP %d became entitlement: sub=%+v err=%v", status, sub, err)
			}
		})
	}
}

func TestSubscriptionSelectionIgnoresInactiveForeignAndExpiredPlans(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	plan := &models.AstianPlanPayload{ID: 1, Slug: "paid", Name: "Paid"}
	for _, entry := range []models.AstianSubscriptionPayload{
		{ServiceSlug: "midori-vpn", IsActive: false, Plan: plan},
		{ServiceSlug: "other-service", IsActive: true, Plan: plan},
		{ServiceSlug: "midori-vpn", IsActive: true, EndsAt: &past, Plan: plan},
	} {
		client := NewClient(&config.Config{}, nil)
		sub := client.mapPayloadToSubscription(uuid.New(), &models.AstianEntitlementResponse{
			Entitlements: []models.AstianSubscriptionPayload{entry},
		})
		if sub.PlanSlug != "free" {
			t.Fatalf("ineligible subscription became paid: %+v", sub)
		}
	}
}

func TestEntitlementsResponseIsStrictlyBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", httpx.MaxResponseBytes+1)))
	}))
	defer server.Close()

	client := NewClient(&config.Config{AstianPaymentURL: server.URL}, nil)
	_, err := client.fetchFromAstianPayment(context.Background(), uuid.New(), "authentik-user")
	var remoteErr *httpx.RemoteError
	if !errors.As(err, &remoteErr) || remoteErr.Code != "response_too_large" {
		t.Fatalf("fetchFromAstianPayment() error = %#v", err)
	}
}
