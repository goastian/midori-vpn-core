package billing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// A notification is an invalidation hint, not a grant of paid access.
type Notification struct {
	EventID string `json:"event_id"`
	User    struct {
		AuthentikID string `json:"authentik_id"`
	} `json:"user"`
}

// VerifyNotification authenticates exactly the received bytes. Repeated signed
// hints are safe: the receiver always reads the current state from Payments.
func VerifyNotification(r *http.Request, secret string, now time.Time) (*Notification, error) {
	if len(secret) < 32 {
		return nil, errors.New("billing webhook is not configured")
	}
	timestamp := r.Header.Get("X-Webhook-Timestamp")
	unix, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || unix < now.Add(-5*time.Minute).Unix() || unix > now.Add(5*time.Minute).Unix() {
		return nil, errors.New("invalid webhook timestamp")
	}
	eventID := r.Header.Get("X-Payment-Event-ID")
	id, err := uuid.Parse(eventID)
	if err != nil || id == uuid.Nil {
		return nil, errors.New("invalid webhook event ID")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 {
		return nil, errors.New("invalid webhook body")
	}
	signature, err := hex.DecodeString(r.Header.Get("X-Webhook-Signature"))
	if err != nil {
		return nil, errors.New("invalid webhook signature")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("v1\n" + timestamp + "\n" + eventID + "\n"))
	_, _ = mac.Write(body)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return nil, errors.New("invalid webhook signature")
	}
	var notification Notification
	if err := json.Unmarshal(body, &notification); err != nil ||
		notification.EventID != eventID || notification.User.AuthentikID == "" ||
		len(notification.User.AuthentikID) > 255 {
		return nil, errors.New("invalid webhook identity")
	}
	return &notification, nil
}
