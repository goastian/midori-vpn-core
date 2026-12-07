package control

import (
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/models"
	"github.com/google/uuid"
)

func TestBillingDowngradeKeepsOldestDeviceWithoutRevokingIdentities(t *testing.T) {
	first, second := uuid.New(), uuid.New()
	old, newer := uuid.New(), uuid.New()
	now := time.Now()
	peers := []models.Peer{
		{ID: newer, DeviceID: &second, IsActive: true, CreatedAt: now},
		{ID: old, DeviceID: &first, IsActive: true, CreatedAt: now.Add(-time.Hour)},
		{ID: uuid.New(), IsActive: false},
	}
	got := excessBillingPeers(peers, 1)
	if len(got) != 1 || got[0] != newer {
		t.Fatalf("excess=%v; want only newest session %s", got, newer)
	}
	if peers[0].ID != newer || peers[1].ID != old {
		t.Fatal("selection mutated caller's inventory")
	}
	if got := excessBillingPeers(peers, 2); len(got) != 0 {
		t.Fatalf("paid limit disconnected peers: %v", got)
	}
}
