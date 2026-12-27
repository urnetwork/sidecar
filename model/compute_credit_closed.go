// The times in which nothing could spend a network's credit (DESIGN-COMPUTE.md §48.7, owner decision 1507): from when a
// check found remote models, web search and enclaves all closed to the network until one found any of them open. One of
// more than a day moves the end of the network's credit on by as long, once, and its row stays as the line that the
// credit's history shows; a shorter one leaves no row. controller/compute_credit_closed.go keeps them, in transactions
// under the network's fence, so a network has at most one that goes on.

package model

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One time in which nothing could spend a network's credit.
type ComputeCreditClosed struct {
	NetworkId operator.Id
	StartTime time.Time
	// The last check that found everything closed.
	SeenTime time.Time
	// nil while it goes on.
	EndTime *time.Time
	// The days by which it moved the end of the network's credit, 0 while it goes on.
	ExtendedDayCount int
}

const computeCreditClosedColumns = `network_id, start_time, seen_time, end_time, extended_days`

func computeCreditClosedQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeCreditClosed, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	times := []*ComputeCreditClosed{}
	for rows.Next() {
		closed := &ComputeCreditClosed{}
		if err := rows.Scan(&closed.NetworkId, &closed.StartTime, &closed.SeenTime, &closed.EndTime, &closed.ExtendedDayCount); err != nil {
			return nil, err
		}
		closed.StartTime, closed.SeenTime = closed.StartTime.UTC(), closed.SeenTime.UTC()
		times = append(times, closed)
	}
	return times, rows.Err()
}

// networkId's last time, whether it goes on or has ended, nil for none.
func ComputeCreditClosedLastInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputeCreditClosed, error) {
	times, err := computeCreditClosedQuery(ctx, tx, `
		SELECT `+computeCreditClosedColumns+` FROM compute_credit_closed WHERE network_id = $1 ORDER BY start_time DESC LIMIT 1
	`, networkId)
	if err != nil || len(times) == 0 {
		return nil, err
	}
	return times[0], nil
}

// Writes closed as it is now, new or not.
func ComputeCreditClosedSetInTx(env operator.Env, ctx context.Context, tx operator.DbTx, closed *ComputeCreditClosed) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO compute_credit_closed (`+computeCreditClosedColumns+`) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (network_id, start_time) DO UPDATE SET
			seen_time = EXCLUDED.seen_time, end_time = EXCLUDED.end_time, extended_days = EXCLUDED.extended_days
	`, closed.NetworkId, closed.StartTime.UTC(), closed.SeenTime.UTC(), closed.EndTime, closed.ExtendedDayCount)
	return err
}

// Forgets one that moved nothing.
func ComputeCreditClosedDeleteInTx(env operator.Env, ctx context.Context, tx operator.DbTx, closed *ComputeCreditClosed) error {
	_, err := tx.Exec(ctx, `DELETE FROM compute_credit_closed WHERE network_id = $1 AND start_time = $2`, closed.NetworkId, closed.StartTime.UTC())
	return err
}

// Up to limit networks after after, in network order, whose accounts aren't closed: those with a time that goes on, and,
// unless goingOnAlone, those with credit left, which such a time counts for.
func ComputeCreditClosedNetworks(env operator.Env, ctx context.Context, goingOnAlone bool, after *operator.Id, limit int) ([]operator.Id, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	networkIds := []operator.Id{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		networkIds = networkIds[:0]
		sql := `
			SELECT a.network_id FROM compute_account a
			WHERE a.state <> $1 AND (
				EXISTS (SELECT 1 FROM compute_credit_closed c WHERE c.network_id = a.network_id AND c.end_time IS NULL)`
		if !goingOnAlone {
			sql += `
				OR EXISTS (SELECT 1 FROM compute_lot l WHERE l.network_id = a.network_id AND l.remaining_nano_usd > 0 AND l.reversed_time IS NULL)`
		}
		sql += `)`
		args := []any{int16(ComputeAccountStateClosed)}
		if after != nil {
			sql += ` AND a.network_id > $2`
			args = append(args, *after)
		}
		rows, err := conn.Query(ctx, sql+fmt.Sprintf(` ORDER BY a.network_id LIMIT %d`, limit), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var networkId operator.Id
			if err := rows.Scan(&networkId); err != nil {
				return err
			}
			networkIds = append(networkIds, networkId)
		}
		return rows.Err()
	})
	return networkIds, err
}

// networkId's times that moved the end of its credit and ended from start until end, newest first.
func ComputeCreditExtensionsInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, start time.Time, end time.Time) ([]*ComputeCreditClosed, error) {
	return computeCreditClosedQuery(ctx, tx, `
		SELECT `+computeCreditClosedColumns+` FROM compute_credit_closed
		WHERE network_id = $1 AND 0 < extended_days AND $2 <= end_time AND end_time < $3
		ORDER BY end_time DESC
	`, networkId, start.UTC(), end.UTC())
}

// The table, after every step before it in MG-C1's ledger (compute-3).
func computeCreditClosedMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_credit_closed",
			Sql: `
				CREATE TABLE compute_credit_closed (
					network_id uuid NOT NULL,
					start_time timestamptz NOT NULL,
					seen_time timestamptz NOT NULL,
					end_time timestamptz,
					extended_days integer NOT NULL,
					PRIMARY KEY (network_id, start_time)
				)
			`,
		},
	}
}
