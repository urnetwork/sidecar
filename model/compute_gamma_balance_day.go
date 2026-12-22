// The balance deltas reconciliation estimates a bill from, for a provider that exports none (DESIGN-COMPUTE §10.7,
// QD-1257): the hourly balance check's reads at a UTC day's two midnights (compute_provider_ledger) and the payments
// the provider credited between them (compute_payout).
//
// The fall of a balance is a bill only when every credit in it is known. So a read more than maxAge older than its
// midnight gives no day, and neither does a payment whose credit is unsettled at either read: one made before the read
// and not yet credited, or credited after it, may stand in that balance or not.

package model

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// provider's balance movement over the UTC day of day, nil where the reads or the credits do not cover it. Both reads
// are the newest at or before their midnight and at most maxAge older than it.
func ComputeProviderBalanceDayOf(env operator.Env, ctx context.Context, provider int16, day time.Time, maxAge time.Duration) (*ComputeProviderBalanceDay, error) {
	if provider <= 0 || day.IsZero() || maxAge <= 0 {
		return nil, fmt.Errorf("%w: a balance day names its provider, day and the oldest read it takes", ErrComputeTreasuryArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	dayStart := ComputeUtcDay(day)
	var balances *ComputeProviderBalanceDay
	err = db.Db(ctx, func(conn operator.DbConn) error {
		balances = nil
		var readTimes [2]time.Time
		var readNanoUsds [2]int64
		for i, midnight := range []time.Time{dayStart, dayStart.AddDate(0, 0, 1)} {
			found, err := computeProviderBalanceAt(ctx, conn, provider, midnight, maxAge, &readTimes[i], &readNanoUsds[i])
			if err != nil || !found {
				return err
			}
		}
		rows, err := conn.Query(ctx, `
			SELECT
				count(*) FILTER (WHERE
					(paid_time <= $2 AND (credited_time IS NULL OR $2 < credited_time)) OR
					(paid_time <= $3 AND (credited_time IS NULL OR $3 < credited_time))),
				coalesce(sum(credited_nano_usd) FILTER (WHERE $2 < credited_time AND credited_time <= $3), 0)::bigint
			FROM compute_payout WHERE provider = $1
		`, provider, readTimes[0].UTC(), readTimes[1].UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		var unsettledCount, creditedNanoUsd int64
		if rows.Next() {
			if err := rows.Scan(&unsettledCount, &creditedNanoUsd); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if unsettledCount == 0 {
			balances = &ComputeProviderBalanceDay{
				OpeningNanoUsd: readNanoUsds[0], ClosingNanoUsd: readNanoUsds[1], CreditedNanoUsd: creditedNanoUsd,
			}
		}
		return nil
	}, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	return balances, nil
}

// provider's newest balance read in (midnight - maxAge, midnight], false where there is none.
func computeProviderBalanceAt(ctx context.Context, conn operator.DbConn, provider int16, midnight time.Time, maxAge time.Duration,
	readTime *time.Time, readNanoUsd *int64) (bool, error) {
	rows, err := conn.Query(ctx, `
		SELECT entry_time, amount_nano_usd FROM compute_provider_ledger
		WHERE provider = $1 AND kind = $2 AND $3 < entry_time AND entry_time <= $4
		ORDER BY entry_time DESC, entry_id DESC
		LIMIT 1
	`, provider, int16(ComputeProviderLedgerBalance), midnight.Add(-maxAge).UTC(), midnight.UTC())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := rows.Next()
	if found {
		if err := rows.Scan(readTime, readNanoUsd); err != nil {
			return false, err
		}
	}
	return found, rows.Err()
}
