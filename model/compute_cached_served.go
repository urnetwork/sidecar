// What D-CACHE-25's monthly check reads of the ledger (DESIGN-SECOND-PASS.md entry 25 §50.11, built ahead of its fold
// as DESIGN-COMPUTE §50): the cached input tokens each provider's models served in a window, summed per model across
// every network from the kind 1 charges, which already carry them (§9.6). The sums name no network, sidecar, agent or
// request, so the check compares them with the seller's bill without reading a network's rows (§50.14: "the price
// check compares sums per model with the seller's bill").
//
// A charge's catalog_id is its model's provider and model part, provider-model (§6.3), the form the broker books every
// kind 1 charge under; a refund, a negative charge of the kind it returns, carries no units the rollups count
// (compute_rollup.go), so it is left out here too, and the call it returns still counts, since the seller billed it.

package model

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One provider's model and the cached input tokens its kind 1 charges served in a window.
type ComputeServedCachedTokens struct {
	// The provider's fixed code.
	Provider int16
	// The charges' catalog id, provider-model (§6.3).
	CatalogId string
	// The cached input tokens the charges carry, summed.
	CachedTokens int64
	// How many charges the sum is of.
	Count int64
}

// The cached input tokens served in [start, end), by provider and catalog id, from compute_charge's kind 1 charges
// that started then, refunds left out, ordered by provider and catalog id; a model no charge names is absent. Both
// bounds are UTC midnights, so the read scans only the window's daily partitions; the monthly check reads one closed
// month.
func ComputeServedCachedTokenSums(env operator.Env, ctx context.Context, start time.Time, end time.Time) ([]*ComputeServedCachedTokens, error) {
	if start.IsZero() || !start.Equal(ComputeUtcDay(start)) || !end.Equal(ComputeUtcDay(end)) || !start.Before(end) {
		return nil, fmt.Errorf("%w: a nonempty window of whole UTC days is required", ErrComputeOpArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	sums := []*ComputeServedCachedTokens{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		sums = sums[:0]
		rows, err := conn.Query(ctx, `
			SELECT provider, catalog_id,
				sum(coalesce((units->>'cached_tokens')::bigint, 0))::bigint,
				count(*)::bigint
			FROM compute_charge
			WHERE start_time >= $1 AND start_time < $2 AND kind = $3 AND amount_nano_usd >= 0 AND provider <> 0
				AND catalog_id IS NOT NULL
			GROUP BY provider, catalog_id
			ORDER BY provider, catalog_id
		`, start.UTC(), end.UTC(), int16(ComputeChargeKindInference))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			sum := &ComputeServedCachedTokens{}
			if err := rows.Scan(&sum.Provider, &sum.CatalogId, &sum.CachedTokens, &sum.Count); err != nil {
				return err
			}
			sums = append(sums, sum)
		}
		return rows.Err()
	}, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	return sums, nil
}
