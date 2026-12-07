package billing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNotificationAuthenticatesBodyTimestampAndEvent(t *testing.T) {
	now := time.Now()
	event := "e77aa63b-d152-4bf2-91d3-ae6cc05468c9"
	body := `{"event_id":"` + event + `","user":{"authentik_id":"subject"}}`
	secret := strings.Repeat("s", 40)
	request := func() *http.Request {
		stamp := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte("v1\n" + stamp + "\n" + event + "\n" + body))
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("X-Webhook-Timestamp", stamp)
		r.Header.Set("X-Payment-Event-ID", event)
		r.Header.Set("X-Webhook-Signature", hex.EncodeToString(mac.Sum(nil)))
		return r
	}
	if n, err := VerifyNotification(request(), secret, now); err != nil || n.User.AuthentikID != "subject" {
		t.Fatalf("valid notification rejected: %+v %v", n, err)
	}
	for name, mutate := range map[string]func(*http.Request){
		"body":      func(r *http.Request) { r.Body = http.NoBody },
		"event":     func(r *http.Request) { r.Header.Set("X-Payment-Event-ID", "bb25cba2-fd49-48c0-b41d-64c89a23f39f") },
		"timestamp": func(r *http.Request) { r.Header.Set("X-Webhook-Timestamp", "1") },
		"signature": func(r *http.Request) { r.Header.Del("X-Webhook-Signature") },
	} {
		t.Run(name, func(t *testing.T) {
			r := request()
			mutate(r)
			if _, err := VerifyNotification(r, secret, now); err == nil {
				t.Fatal("tampered notification accepted")
			}
		})
	}
	if _, err := VerifyNotification(request(), secret, now.Add(6*time.Minute)); err == nil {
		t.Fatal("stale notification accepted")
	}
	if _, err := VerifyNotification(request(), "", now); err == nil {
		t.Fatal("unconfigured webhook accepted")
	}
}
