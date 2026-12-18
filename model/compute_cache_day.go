// Fleet cache usage is read only as sums per model and closed UTC day.
// This query neither selects nor filters on a network (§50.5).
package model

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One catalog entry's cache totals over the fleet on a UTC day.
type ComputeCacheDay struct {
	CatalogId    string
	Day          time.Time
	InputTokens  int64
	CachedTokens int64
}

// Totals for the closed days in [start,end). The caller folds effort
// suffixes into the same provider and model before comparing rates.
func ComputeCacheDays(env operator.Env, ctx context.Context, start, end time.Time) ([]ComputeCacheDay, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var days []ComputeCacheDay
	err = db.Db(ctx, func(conn operator.DbConn) error {
		days = nil
		rows, err := conn.Query(ctx, `
			SELECT catalog_id, day::text, sum(input_tokens)::bigint, sum(cached_tokens)::bigint
			FROM compute_charge_day
			WHERE day >= $1::date AND day < $2::date AND kind = $3 AND catalog_id IS NOT NULL
			GROUP BY catalog_id, day
			HAVING sum(input_tokens) > 0
			ORDER BY catalog_id, day
		`, start.UTC().Format(time.DateOnly), end.UTC().Format(time.DateOnly), int16(ComputeChargeKindInference))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry ComputeCacheDay
			var date string
			if err := rows.Scan(&entry.CatalogId, &date, &entry.InputTokens, &entry.CachedTokens); err != nil {
				return err
			}
			entry.Day, err = time.Parse(time.DateOnly, date)
			if err != nil {
				return err
			}
			days = append(days, entry)
		}
		return rows.Err()
	})
	return days, err
}
