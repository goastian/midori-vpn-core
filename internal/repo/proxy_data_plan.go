package repo

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const MaxProxyAllowance int64 = 1_000_000_000_000_000

type ProxyDataPlanRepo struct {
	pool *pgxpool.Pool
}

func NewProxyDataPlanRepo(pool *pgxpool.Pool) *ProxyDataPlanRepo {
	return &ProxyDataPlanRepo{pool: pool}
}

func ProxyDataPeriod(now time.Time) (time.Time, time.Time) {
	utc := now.UTC()
	start := time.Date(utc.Year(), utc.Month(), 1, 0, 0, 0, 0, time.UTC)
	return start, start.AddDate(0, 1, 0)
}

type ProxyDataStatus struct {
	Used           int64
	Transferred    int64
	Limit          int64
	UnlimitedUntil *time.Time
	Chosen         bool
}

type ProxyDataPromotion struct {
	ID         uuid.UUID  `json:"id"`
	UserID     *uuid.UUID `json:"user_id,omitempty"`
	StartsAt   time.Time  `json:"starts_at"`
	EndsAt     time.Time  `json:"ends_at"`
	ExtraBytes int64      `json:"extra_bytes"`
	Note       string     `json:"note"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

const proxyAllowance = `
    SELECT LEAST(1000000000000000, policy.free_limit_bytes +
        COALESCE(SUM(promotions.extra_bytes), 0))::bigint AS byte_limit,
        MAX(promotions.ends_at) FILTER (WHERE promotions.extra_bytes = 0) AS unlimited_until
    FROM proxy_data_policy AS policy
    LEFT JOIN proxy_data_promotions AS promotions
        ON (promotions.user_id = $1 OR promotions.user_id IS NULL)
        AND promotions.revoked_at IS NULL
        AND promotions.starts_at <= $3 AND promotions.ends_at > $3
    WHERE policy.singleton
    GROUP BY policy.free_limit_bytes
`

func (r *ProxyDataPlanRepo) Status(ctx context.Context, userID uuid.UUID, now time.Time) (ProxyDataStatus, error) {
	start, _ := ProxyDataPeriod(now)
	var status ProxyDataStatus
	err := r.pool.QueryRow(ctx, `
        SELECT COALESCE(usage.used_bytes, 0), COALESCE(usage.used_bytes + usage.unlimited_bytes, 0),
            allowance.byte_limit, allowance.unlimited_until,
            EXISTS (SELECT 1 FROM proxy_plan_onboarding WHERE user_id = $1)
        FROM (`+proxyAllowance+`) AS allowance
        LEFT JOIN proxy_data_usage AS usage ON usage.user_id = $1 AND usage.period_start = $2
    `, userID, start, now).Scan(&status.Used, &status.Transferred, &status.Limit, &status.UnlimitedUntil, &status.Chosen)
	return status, err
}

func (r *ProxyDataPlanRepo) ChooseFree(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `INSERT INTO proxy_plan_onboarding (user_id) VALUES ($1) ON CONFLICT DO NOTHING`, userID)
	return err
}

func (r *ProxyDataPlanRepo) Charge(ctx context.Context, userID uuid.UUID, now time.Time, requested int64) (int64, error) {
	start, _ := ProxyDataPeriod(now)
	var charged int64
	err := r.pool.QueryRow(ctx, `
        WITH allowance AS (`+proxyAllowance+`), debit AS (
            INSERT INTO proxy_data_usage (user_id, period_start, used_bytes, unlimited_bytes)
            SELECT $1, $2,
                CASE WHEN unlimited_until IS NULL THEN LEAST(byte_limit, $4::bigint) ELSE 0 END,
                CASE WHEN unlimited_until IS NULL THEN 0 ELSE $4::bigint END
            FROM allowance
            ON CONFLICT (user_id, period_start) DO UPDATE
            SET used_bytes = proxy_data_usage.used_bytes + CASE WHEN (SELECT unlimited_until FROM allowance) IS NULL
                    THEN LEAST($4::bigint, GREATEST(0::bigint, (SELECT byte_limit FROM allowance) - proxy_data_usage.used_bytes))
                    ELSE 0 END,
                unlimited_bytes = proxy_data_usage.unlimited_bytes + EXCLUDED.unlimited_bytes
            RETURNING (new.used_bytes - COALESCE(old.used_bytes, 0)) +
                (new.unlimited_bytes - COALESCE(old.unlimited_bytes, 0)) AS charged
        )
        SELECT charged FROM debit
    `, userID, start, now, requested).Scan(&charged)
	return charged, err
}

func (r *ProxyDataPlanRepo) BaseLimit(ctx context.Context) (int64, error) {
	var limit int64
	err := r.pool.QueryRow(ctx, `SELECT free_limit_bytes FROM proxy_data_policy WHERE singleton`).Scan(&limit)
	return limit, err
}

func (r *ProxyDataPlanRepo) SetBaseLimit(ctx context.Context, limit int64) error {
	_, err := r.pool.Exec(ctx, `UPDATE proxy_data_policy SET free_limit_bytes = $1 WHERE singleton`, limit)
	return err
}

func (r *ProxyDataPlanRepo) ListPromotions(ctx context.Context, userID *uuid.UUID) ([]ProxyDataPromotion, error) {
	rows, err := r.pool.Query(ctx, `
        SELECT id, user_id, starts_at, ends_at, extra_bytes, note, revoked_at
        FROM proxy_data_promotions
        WHERE user_id IS NOT DISTINCT FROM $1::uuid
        ORDER BY (revoked_at IS NULL AND ends_at > now()) DESC, created_at DESC, id
        LIMIT 100
    `, userID)
	if err != nil {
		return nil, err
	}
	return pgx.AppendRows([]ProxyDataPromotion{}, rows, pgx.RowToStructByPos[ProxyDataPromotion])
}

func (r *ProxyDataPlanRepo) CreatePromotion(ctx context.Context, promotion *ProxyDataPromotion) (bool, error) {
	if promotion.ID == uuid.Nil {
		promotion.ID = uuid.New()
	}
	var created uuid.UUID
	err := r.pool.QueryRow(ctx, `
        INSERT INTO proxy_data_promotions (id, user_id, starts_at, ends_at, extra_bytes, note)
        VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING RETURNING id
    `, promotion.ID, promotion.UserID, promotion.StartsAt, promotion.EndsAt, promotion.ExtraBytes, promotion.Note).Scan(&created)
	if !errors.Is(err, pgx.ErrNoRows) {
		return err == nil, err
	}
	err = r.pool.QueryRow(ctx, `
        SELECT starts_at, ends_at, revoked_at
        FROM proxy_data_promotions
        WHERE id = $1 AND user_id IS NOT DISTINCT FROM $2::uuid
            AND extra_bytes = $3 AND note = $4
    `, promotion.ID, promotion.UserID, promotion.ExtraBytes, promotion.Note).
		Scan(&promotion.StartsAt, &promotion.EndsAt, &promotion.RevokedAt)
	return false, err
}

func (r *ProxyDataPlanRepo) RevokePromotion(ctx context.Context, id uuid.UUID) (bool, error) {
	result, err := r.pool.Exec(ctx, `
        UPDATE proxy_data_promotions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL
    `, id)
	return result.RowsAffected() > 0, err
}
