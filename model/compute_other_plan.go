// compute_other_plan (DESIGN-COMPUTE §48.6, compute-6): a network's compute subscriptions that still hold paid days, or
// may bill again, beside the one its plan names. A person who has a plan in one store may buy the next in another
// ("Paying is always easy", 2026-12-22): the newest one is the network's plan, and the one it took over from is a row
// here until its days are over, so
//
//	no paid day is lost      passed_end is how far into the other plan's days the network's plan was already moved past;
//	                         days beyond it are owed, and move_from and move_to are the move under way: the network's
//	                         plan next bills at move_to rather than move_from
//	no month is billed twice stop is what became of the other plan's renewal: turned off by us, or its holder's to turn
//	                         off where its store lets nobody else
//	a notice counts once     a late or repeated notice of a subscription here moves this row alone, never the plan
//
// The controller's compute_other_plan.go decides; this file reads and writes. A row names no card, payer or amount, and
// goes with the network (ComputeDeleteNetworkTables).

package model

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// What became of another plan's renewal: identifiers.
type ComputeOtherPlanStop int16

const (
	// Its renewal is ours to turn off, not done yet.
	ComputeOtherPlanStopOwed ComputeOtherPlanStop = 1
	// We turned it off. One that renews again was turned back on by its holder, and is left alone.
	ComputeOtherPlanStopDone ComputeOtherPlanStop = 2
	// Its store lets only its holder turn it off.
	ComputeOtherPlanStopHolder ComputeOtherPlanStop = 3
)

// Whether stop is one of the three.
func (self ComputeOtherPlanStop) Valid() bool {
	return ComputeOtherPlanStopOwed <= self && self <= ComputeOtherPlanStopHolder
}

// One subscription beside the network's plan.
type ComputeOtherPlan struct {
	NetworkId operator.Id
	// Where it was bought, and its reference, as compute_tier's.
	Market    ComputeMarket
	MarketRef string
	Tier      ComputeTierLevel
	// Its last paid period; equal where none is known.
	PeriodStart time.Time
	PeriodEnd   time.Time
	// That period was refunded: no day of it counts, and a late notice of it brings none back.
	Refunded bool
	// How far into its paid days the network's plan was moved past; nil for not yet.
	PassedEnd *time.Time
	// Whether its store bills it again.
	Renews bool
	Stop   ComputeOtherPlanStop
	// The move of the network's plan's next bill under way: from and to. Both nil for none.
	MoveFrom *time.Time
	MoveTo   *time.Time
	// The tries of its open work that failed in a row, and when it is tried next; nil for no open work.
	TryCount    int32
	NextTryTime *time.Time
	// When it became another plan.
	CreateTime time.Time
	UpdateTime time.Time
}

// Whether the row can be written: a tier, a market that sells them, a reference, a period that does not end before it
// starts, a stop, and a move that goes forward.
func (self *ComputeOtherPlan) Check() error {
	switch {
	case !self.Tier.Valid():
		return fmt.Errorf("compute other plan: %s is no tier", self.Tier)
	case self.Market != ComputeMarketStripe && !self.Market.Store():
		return fmt.Errorf("compute other plan: %s sells no tier", self.Market)
	case self.MarketRef == "":
		return fmt.Errorf("compute other plan: no market reference")
	case self.PeriodStart.IsZero() || self.PeriodEnd.Before(self.PeriodStart):
		return fmt.Errorf("compute other plan: a period that ends before it starts")
	case !self.Stop.Valid():
		return fmt.Errorf("compute other plan: %d is no stop", self.Stop)
	case (self.MoveFrom == nil) != (self.MoveTo == nil) || (self.MoveTo != nil && !self.MoveFrom.Before(*self.MoveTo)):
		return fmt.Errorf("compute other plan: a move that does not go forward")
	case self.TryCount < 0:
		return fmt.Errorf("compute other plan: a negative count of tries")
	}
	return nil
}

// The table's columns, in the order computeOtherPlanQuery scans them.
const computeOtherPlanColumns = `network_id, market, market_ref, tier, period_start, period_end, refunded, passed_end, renews,
	stop, move_from, move_to, try_count, next_try_time, create_time, update_time`

// A nullable time in UTC.
func computeUtcTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	utc := value.UTC()
	return &utc
}

func computeOtherPlanQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeOtherPlan, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	plans := []*ComputeOtherPlan{}
	for rows.Next() {
		row := &ComputeOtherPlan{}
		var market, tier, stop int16
		err := rows.Scan(&row.NetworkId, &market, &row.MarketRef, &tier, &row.PeriodStart, &row.PeriodEnd, &row.Refunded, &row.PassedEnd,
			&row.Renews, &stop, &row.MoveFrom, &row.MoveTo, &row.TryCount, &row.NextTryTime, &row.CreateTime, &row.UpdateTime)
		if err != nil {
			return nil, err
		}
		row.Market = ComputeMarket(market)
		row.Tier = ComputeTierLevel(tier)
		row.Stop = ComputeOtherPlanStop(stop)
		row.PeriodStart, row.PeriodEnd = row.PeriodStart.UTC(), row.PeriodEnd.UTC()
		row.CreateTime, row.UpdateTime = row.CreateTime.UTC(), row.UpdateTime.UTC()
		row.PassedEnd, row.MoveFrom = computeUtcTime(row.PassedEnd), computeUtcTime(row.MoveFrom)
		row.MoveTo, row.NextTryTime = computeUtcTime(row.MoveTo), computeUtcTime(row.NextTryTime)
		plans = append(plans, row)
	}
	return plans, rows.Err()
}

// networkId's other plans in tx, the oldest first; locked FOR UPDATE where lock is set.
func ComputeOtherPlansInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, lock bool) ([]*ComputeOtherPlan, error) {
	sql := `SELECT ` + computeOtherPlanColumns + ` FROM compute_other_plan WHERE network_id = $1 ORDER BY create_time, market, market_ref`
	if lock {
		sql += ` FOR UPDATE`
	}
	return computeOtherPlanQuery(ctx, tx, sql, networkId)
}

// The other plan a market's subscription is, whichever its network, in tx, locked; nil where it is none.
func ComputeOtherPlanByRefInTx(env operator.Env, ctx context.Context, tx operator.DbTx, market ComputeMarket, marketRef string) (*ComputeOtherPlan, error) {
	rows, err := computeOtherPlanQuery(ctx, tx, `
		SELECT `+computeOtherPlanColumns+` FROM compute_other_plan WHERE market = $1 AND market_ref = $2 ORDER BY network_id FOR UPDATE
	`, int16(market), marketRef)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// The other plans with work due at now, the longest due first, at most limit: compute_auto_renew's sweep, on
// compute_other_plan_due.
func ComputeOtherPlansDueInTx(env operator.Env, ctx context.Context, tx operator.DbTx, now time.Time, limit int) ([]*ComputeOtherPlan, error) {
	return computeOtherPlanQuery(ctx, tx, `
		SELECT `+computeOtherPlanColumns+` FROM compute_other_plan
		WHERE next_try_time IS NOT NULL AND next_try_time <= $1
		ORDER BY next_try_time, network_id, market, market_ref
		LIMIT $2
	`, now.UTC(), limit)
}

// Writes row whole in tx, its update_time now, making it, and its create_time, where there is none.
func ComputeOtherPlanPutInTx(env operator.Env, ctx context.Context, tx operator.DbTx, row *ComputeOtherPlan, now time.Time) error {
	var zero operator.Id
	if row == nil || row.NetworkId == zero {
		return fmt.Errorf("%w: another plan names its network", ErrComputeLotArgs)
	}
	if err := row.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrComputeLotArgs, err)
	}
	if row.CreateTime.IsZero() {
		row.CreateTime = now.UTC()
	}
	row.UpdateTime = now.UTC()
	_, err := tx.Exec(ctx, `
		INSERT INTO compute_other_plan (network_id, market, market_ref, tier, period_start, period_end, refunded, passed_end, renews,
			stop, move_from, move_to, try_count, next_try_time, create_time, update_time)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT (network_id, market, market_ref) DO UPDATE SET
			tier = EXCLUDED.tier,
			period_start = EXCLUDED.period_start,
			period_end = EXCLUDED.period_end,
			refunded = EXCLUDED.refunded,
			passed_end = EXCLUDED.passed_end,
			renews = EXCLUDED.renews,
			stop = EXCLUDED.stop,
			move_from = EXCLUDED.move_from,
			move_to = EXCLUDED.move_to,
			try_count = EXCLUDED.try_count,
			next_try_time = EXCLUDED.next_try_time,
			update_time = EXCLUDED.update_time
	`, row.NetworkId, int16(row.Market), row.MarketRef, int16(row.Tier), row.PeriodStart.UTC(), row.PeriodEnd.UTC(),
		row.Refunded, computeUtcTime(row.PassedEnd), row.Renews, int16(row.Stop), computeUtcTime(row.MoveFrom), computeUtcTime(row.MoveTo),
		row.TryCount, computeUtcTime(row.NextTryTime), row.CreateTime, row.UpdateTime)
	return err
}

// Deletes one other plan in tx: it is the network's plan again, or another reference replaced it.
func ComputeOtherPlanDeleteInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, market ComputeMarket, marketRef string) error {
	_, err := tx.Exec(ctx, `DELETE FROM compute_other_plan WHERE network_id = $1 AND market = $2 AND market_ref = $3`, networkId, int16(market), marketRef)
	return err
}

// Ends the open work of networkId's other plans in tx, at its closure (§9.12), which stops their renewals itself, and
// answers them all.
func ComputeOtherPlansOffInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, now time.Time) ([]*ComputeOtherPlan, error) {
	plans, err := ComputeOtherPlansInTx(env, ctx, tx, networkId, true)
	if err != nil || len(plans) == 0 {
		return plans, err
	}
	_, err = tx.Exec(ctx, `UPDATE compute_other_plan SET next_try_time = NULL, update_time = $2 WHERE network_id = $1`, networkId, now.UTC())
	return plans, err
}

// §48.6's other plans, after the receipt for storage deletion: the table, the sweep's index and the subscription's.
func computeOtherPlanMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_other_plan",
			Sql: `
				CREATE TABLE compute_other_plan (
					network_id uuid NOT NULL,
					market smallint NOT NULL,
					market_ref text NOT NULL,
					tier smallint NOT NULL,
					period_start timestamptz NOT NULL,
					period_end timestamptz NOT NULL,
					refunded boolean NOT NULL,
					passed_end timestamptz,
					renews boolean NOT NULL,
					stop smallint NOT NULL,
					move_from timestamptz,
					move_to timestamptz,
					try_count integer NOT NULL,
					next_try_time timestamptz,
					create_time timestamptz NOT NULL,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (network_id, market, market_ref)
				)
			`,
		},
		{
			Id:  "compute_other_plan_due",
			Sql: `CREATE INDEX compute_other_plan_due ON compute_other_plan (next_try_time) WHERE next_try_time IS NOT NULL`,
		},
		{
			Id:  "compute_other_plan_ref",
			Sql: `CREATE INDEX compute_other_plan_ref ON compute_other_plan (market, market_ref)`,
		},
	}
}
