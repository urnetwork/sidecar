// compute_tier's reads and writes (DESIGN-COMPUTE §48.5, §48.17, compute-6; entry 23 of DESIGN-SECOND-PASS.md until
// its fold; tier-plans-pro-grant), which the controller's compute_tier.go runs in its transactions:
//
//	ComputeTierGetInTx  one network's tier, locked where asked
//	ComputeTierGet      one network's tier, read alone: what GET api/compute/tiers answers of the network
//	ComputeTierPutInTx  a tier written whole, made where the network has none
//	ComputeTierReport   the sidecar whose app reported the store purchase a tier stands on, the first report's
//
// A row holds the tier a network's current period paid for, where it was bought (Stripe, the App Store or Play), the
// market's reference that keeps across renewals (Stripe's subscription id, the App Store's original transaction id,
// Play's purchase token), that period, ending at its next renewal, and its state (ComputeTierState): never a card, a
// payer or an amount. One row a network, so its period and state are those of the subscription the network's plan
// names; which one that is, the controller decides.

package model

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// compute_tier's columns, in the order computeTierQuery scans them.
const computeTierColumns = `network_id, tier, market, market_ref, period_start, period_end, state, update_time, store_sidecar_id`

// Read tier rows through the supplied connection or transaction.
func computeTierQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeTier, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tiers := []*ComputeTier{}
	for rows.Next() {
		row := &ComputeTier{}
		var tier, market, state int16
		err := rows.Scan(&row.NetworkId, &tier, &market, &row.MarketRef, &row.PeriodStart, &row.PeriodEnd, &state, &row.UpdateTime, &row.StoreSidecarId)
		if err != nil {
			return nil, err
		}
		row.Tier = ComputeTierLevel(tier)
		row.Market = ComputeMarket(market)
		row.State = ComputeTierState(state)
		row.PeriodStart = row.PeriodStart.UTC()
		row.PeriodEnd = row.PeriodEnd.UTC()
		row.UpdateTime = row.UpdateTime.UTC()
		tiers = append(tiers, row)
	}
	return tiers, rows.Err()
}

// networkId's tier in tx, locked where lock is set; nil where the network has none.
func ComputeTierGetInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, lock bool) (*ComputeTier, error) {
	sql := `SELECT ` + computeTierColumns + ` FROM compute_tier WHERE network_id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	rows, err := computeTierQuery(ctx, tx, sql, networkId)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// networkId's tier, read in a read-only transaction of its own; nil where the network has none.
func ComputeTierGet(env operator.Env, ctx context.Context, networkId operator.Id) (*ComputeTier, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var tier *ComputeTier
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		tier, err = ComputeTierGetInTx(env, ctx, tx, networkId, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return tier, err
}

// Writes row whole in tx, its update_time now, making it where the network has none. A row §48.17 does not allow
// (ComputeTier.Check) is refused.
func ComputeTierPutInTx(env operator.Env, ctx context.Context, tx operator.DbTx, row *ComputeTier, now time.Time) error {
	var zero operator.Id
	if row == nil || row.NetworkId == zero {
		return fmt.Errorf("%w: a tier names its network", ErrComputeLotArgs)
	}
	if err := row.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrComputeLotArgs, err)
	}
	row.PeriodStart = row.PeriodStart.UTC()
	row.PeriodEnd = row.PeriodEnd.UTC()
	row.UpdateTime = now.UTC()
	_, err := tx.Exec(ctx, `
		INSERT INTO compute_tier (network_id, tier, market, market_ref, period_start, period_end, state, update_time, store_sidecar_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (network_id) DO UPDATE SET
			tier = EXCLUDED.tier,
			market = EXCLUDED.market,
			market_ref = EXCLUDED.market_ref,
			period_start = EXCLUDED.period_start,
			period_end = EXCLUDED.period_end,
			state = EXCLUDED.state,
			update_time = EXCLUDED.update_time,
			store_sidecar_id = EXCLUDED.store_sidecar_id
	`, row.NetworkId, int16(row.Tier), int16(row.Market), row.MarketRef, row.PeriodStart, row.PeriodEnd, int16(row.State), row.UpdateTime, row.StoreSidecarId)
	return err
}

// Names sidecarId as the device whose app reported the store purchase networkId's tier stands on (§48.6), where the row
// holds that subscription and no report has named one yet, and reports whether it did. It changes nothing a person
// pays or is granted.
func ComputeTierReport(env operator.Env, ctx context.Context, networkId operator.Id, market ComputeMarket, marketRef string, sidecarId operator.Id) (bool, error) {
	var zero operator.Id
	if networkId == zero || sidecarId == zero || marketRef == "" || !market.Store() {
		return false, fmt.Errorf("%w: a store report names its network, a store, its subscription and a sidecar", ErrComputeLotArgs)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	named := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			UPDATE compute_tier SET store_sidecar_id = $4
			WHERE network_id = $1 AND market = $2 AND market_ref = $3 AND store_sidecar_id IS NULL
		`, networkId, int16(market), marketRef, sidecarId)
		if err != nil {
			return err
		}
		named = result.RowsAffected == 1
		return nil
	}, operator.DbIsolationReadCommitted)
	return named, err
}
