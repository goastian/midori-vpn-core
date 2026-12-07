package control_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/control"
	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/google/uuid"
)

func TestBillingOutageReturnsUnavailableNotFreeQuota(t *testing.T) {
	pool := handlerTestPool(t)
	user := insertUser(t, pool)
	user.AuthentikUID = "outage-subject"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	handler := control.NewHandler(pool, &config.Config{AstianPaymentURL: server.URL})
	response := httptest.NewRecorder()
	handler.GetQuota(response, withUser(httptest.NewRequest(http.MethodGet, "/", nil), user))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("billing outage quota: %d %s", response.Code, response.Body)
	}
}

func TestSignedBillingHintsAlwaysReadCurrentState(t *testing.T) {
	pool := handlerTestPool(t)
	user := insertUser(t, pool)
	if err := pool.QueryRow(context.Background(), "SELECT authentik_uid FROM users WHERE id=$1", user.ID).Scan(&user.AuthentikUID); err != nil {
		t.Fatal(err)
	}
	paid, lookups := true, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lookups++
		if r.URL.Query().Get("subject") != user.AuthentikUID {
			t.Error("looked up wrong identity")
		}
		entries := []any{}
		if paid {
			entries = append(entries, map[string]any{
				"is_active": true, "service_slug": "midori-vpn",
				"plan":         map[string]any{"id": 1, "slug": "pro"},
				"entitlements": map[string]any{"midori-vpn.devices_max": 7},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"authentik_id": user.AuthentikUID, "entitlements": entries})
	}))
	defer server.Close()
	secret := strings.Repeat("s", 40)
	handler := control.NewHandler(pool, &config.Config{
		AstianPaymentURL: server.URL, AstianPaymentWebhookSecret: secret,
		RedisURL: os.Getenv("TEST_REDIS_URL"),
	})
	ctx := context.Background()
	var serverID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO vpn_servers(name,host,current_peers,legacy_node_unbound)
		VALUES ('billing-test','unreachable.test.invalid',2,TRUE) RETURNING id`).Scan(&serverID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			"DELETE FROM peer_operations WHERE server_id=$1",
			"DELETE FROM peers WHERE server_id=$1",
			"DELETE FROM vpn_servers WHERE id=$1",
		} {
			if _, err := pool.Exec(context.Background(), statement, serverID); err != nil {
				t.Errorf("cleanup billing fixture: %v", err)
			}
		}
	})
	var newestPeer uuid.UUID
	for i := 0; i < 2; i++ {
		var deviceID, peerID uuid.UUID
		if err := pool.QueryRow(ctx, `INSERT INTO devices(user_id,client_instance_id,reported_name,device_type)
			VALUES ($1,$2,'billing-device','desktop') RETURNING id`, user.ID, uuid.New()).Scan(&deviceID); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `INSERT INTO peers(user_id,server_id,device_id,public_key,assigned_ip,is_active,created_at)
			VALUES ($1,$2,$3,$4,$5,TRUE,$6) RETURNING id`,
			user.ID, serverID, deviceID, connectOperationKey(byte(91+i)),
			[]string{"10.80.0.2", "10.80.0.3"}[i], time.Now().Add(time.Duration(i-2)*time.Hour)).Scan(&peerID); err != nil {
			t.Fatal(err)
		}
		newestPeer = peerID
	}
	event := "e77aa63b-d152-4bf2-91d3-ae6cc05468c9"
	// Deliberately stale/malicious plan fields never become an authority.
	body, _ := json.Marshal(map[string]any{
		"event_id": event, "user": map[string]any{"authentik_id": user.AuthentikUID},
		"plan": map[string]any{"slug": "admin", "devices_max": 999},
	})
	send := func(valid bool) {
		t.Helper()
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte("v1\n" + stamp + "\n" + event + "\n"))
		_, _ = mac.Write(body)
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
		r.Header.Set("X-Webhook-Timestamp", stamp)
		r.Header.Set("X-Payment-Event-ID", event)
		if valid {
			r.Header.Set("X-Webhook-Signature", hex.EncodeToString(mac.Sum(nil)))
		}
		response := httptest.NewRecorder()
		handler.BillingNotification(response, r)
		want := http.StatusUnauthorized
		if valid {
			want = http.StatusOK
		}
		if response.Code != want {
			t.Fatalf("notification: %d %s", response.Code, response.Body)
		}
	}
	send(false)
	if lookups != 0 {
		t.Fatal("unverified event reached Payments")
	}
	send(true)
	paid = false
	send(true) // Replay of the upgrade hint cannot restore the old paid plan.
	send(true) // Repeated downgrade must reuse the durable disconnect intent.
	var pending, active int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM peer_operations
		WHERE user_id=$1 AND action='disconnect' AND previous_peer_id=$2 AND state='pending'`,
		user.ID, newestPeer).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM peers WHERE user_id=$1 AND is_active", user.ID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if pending != 1 || active != 2 {
		t.Fatalf("unreachable node cleanup must remain durable, not pretend removal: pending=%d active=%d", pending, active)
	}
	response := httptest.NewRecorder()
	handler.GetQuota(response, withUser(httptest.NewRequest(http.MethodGet, "/", nil), user))
	quota := decodeResponseData[models.UserQuota](t, response)
	if response.Code != http.StatusOK || quota.PlanSlug != "free" || quota.MaxDevices != 1 {
		t.Fatalf("expiry/replay quota: %d %+v", response.Code, quota)
	}
}

func TestQuotaUsesConfiguredLimitWithoutBilling(t *testing.T) {
	pool := handlerTestPool(t)
	user := insertUser(t, pool)
	for _, test := range []struct {
		name  string
		limit int
		want  int
	}{
		{"configured beta limit", 3, 3},
		{"default for zero", 0, 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := control.NewHandler(pool, &config.Config{MaxDevicesPerUser: test.limit})
			recorder := httptest.NewRecorder()
			handler.GetQuota(recorder, withUser(httptest.NewRequest(http.MethodGet, "/api/v1/control/quota", nil), user))
			if recorder.Code != http.StatusOK {
				t.Fatalf("quota: status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			quota := decodeResponseData[models.UserQuota](t, recorder)
			if quota.MaxDevices != test.want || quota.AvailableDevices != test.want {
				t.Fatalf("quota = %#v, want maximum and available = %d", quota, test.want)
			}
		})
	}
}

func TestQuotaUsesPlanLimitWhenBillingIsConfigured(t *testing.T) {
	pool := handlerTestPool(t)
	user := insertUser(t, pool)
	user.AuthentikUID = "quota-paid-subject"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authentik_id": user.AuthentikUID,
			"entitlements": []map[string]any{{
				"service_slug": "midori-vpn",
				"is_active":    true,
				"plan":         map[string]any{"id": 1, "slug": "pro", "name": "Pro"},
				"entitlements": map[string]any{"midori-vpn.devices_max": 7},
			}},
		})
	}))
	defer server.Close()
	handler := control.NewHandler(pool, &config.Config{MaxDevicesPerUser: 3, AstianPaymentURL: server.URL})
	recorder := httptest.NewRecorder()
	handler.GetQuota(recorder, withUser(httptest.NewRequest(http.MethodGet, "/api/v1/control/quota", nil), user))
	if recorder.Code != http.StatusOK {
		t.Fatalf("quota: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	quota := decodeResponseData[models.UserQuota](t, recorder)
	if quota.MaxDevices != 7 || quota.PlanSlug != "pro" {
		t.Fatalf("quota = %#v, want pro with seven devices", quota)
	}
}
