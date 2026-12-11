package repo_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goastian/midori-vpn-core/internal/repo"
	"github.com/google/uuid"
)

func TestProxyDataBudgetSerializesConcurrentCharges(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	userID := uuid.New()
	_, err := pool.Exec(ctx, "INSERT INTO users (id, authentik_uid, email) VALUES ($1, $2, $3)",
		userID, userID.String(), userID.String()+"@test.invalid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM users WHERE id = $1", userID) })
	ledger := repo.NewProxyDataPlanRepo(pool)
	start, reset := repo.ProxyDataPeriod(time.Date(2026, time.December, 1, 0, 10, 0, 0, time.UTC))
	const capBytes = 125
	previousLimit, err := ledger.BaseLimit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.SetBaseLimit(ctx, capBytes); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.SetBaseLimit(ctx, previousLimit) })
	var sum atomic.Int64
	var nodes sync.WaitGroup
	for range 12 {
		nodes.Go(func() {
			granted, err := ledger.Charge(ctx, userID, start, 17)
			if err != nil {
				t.Error(err)
				return
			}
			sum.Add(granted)
		})
	}
	nodes.Wait()
	if granted := sum.Load(); granted != capBytes {
		t.Fatalf("total grants = %d, want %d", granted, capBytes)
	}
	status, err := ledger.Status(ctx, userID, start)
	if err != nil || status.Used != capBytes {
		t.Fatalf("usage = %d, %v", status.Used, err)
	}

	reward := repo.ProxyDataPromotion{
		UserID: &userID, StartsAt: start.Add(time.Hour), EndsAt: start.Add(25 * time.Hour),
		Note: "Referral reward",
	}
	if _, err := ledger.CreatePromotion(ctx, &reward); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		now     time.Time
		granted int64
	}{
		{start, 0},
		{reward.StartsAt, 17},
		{reward.EndsAt, 0},
	} {
		granted, err := ledger.Charge(ctx, userID, step.now, 17)
		if err != nil || granted != step.granted {
			t.Fatalf("at %s: granted %d, want %d: %v", step.now, granted, step.granted, err)
		}
	}
	status, err = ledger.Status(ctx, userID, reward.StartsAt)
	if err != nil || status.Used != capBytes || status.Transferred != capBytes+17 || status.UnlimitedUntil == nil ||
		!status.UnlimitedUntil.Equal(reward.EndsAt) {
		t.Fatalf("reward status = %+v, %v", status, err)
	}
	if revoked, err := ledger.RevokePromotion(ctx, reward.ID); err != nil || !revoked {
		t.Fatalf("revoke reward = %v, %v", revoked, err)
	}
	if granted, err := ledger.Charge(ctx, userID, reward.StartsAt, 17); err != nil || granted != 0 {
		t.Fatalf("after revoke: granted %d, %v", granted, err)
	}
	bonus := repo.ProxyDataPromotion{StartsAt: start, EndsAt: start.Add(time.Hour), ExtraBytes: 50}
	if _, err := ledger.CreatePromotion(ctx, &bonus); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ledger.RevokePromotion(ctx, bonus.ID) })
	if created, err := ledger.CreatePromotion(ctx, &bonus); err != nil || created {
		t.Fatalf("retried bonus was inserted again: %v, %v", created, err)
	}
	if granted, err := ledger.Charge(ctx, userID, start, 70); err != nil || granted != 50 {
		t.Fatalf("during global bonus: granted %d, %v", granted, err)
	}
	status, err = ledger.Status(ctx, userID, reset)
	if err != nil || status.Used != 0 {
		t.Fatalf("next month's usage = %d, %v", status.Used, err)
	}
}
