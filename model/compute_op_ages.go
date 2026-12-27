// How long compute_op's rows have stood (DESIGN-COMPUTE §14.7's settlement lag and operation rows by state and age):
// read as one count and one time a state over every network, never a row or whose it is.
package model

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The rows of one state.
type ComputeOpAge struct {
	State ComputeOpState
	Count int64
	// When the longest standing of them entered its state: an open row's start, another's settlement.
	OldestTime time.Time
}

// The open, settled and applied rows' ages, a state with no rows left out. A void row owes nothing and waits only for
// its deletion.
func ComputeOpAges(env operator.Env, ctx context.Context) ([]ComputeOpAge, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var ages []ComputeOpAge
	err = db.Db(ctx, func(conn operator.DbConn) error {
		ages = nil
		rows, err := conn.Query(ctx, `
			SELECT state, count(*), min(CASE WHEN state = $1 THEN start_time ELSE (outcome->>'settle_time')::timestamptz END)
			FROM compute_op
			WHERE state IN ($1, $2, $3)
			GROUP BY state
			ORDER BY state
		`, int16(ComputeOpStateOpen), int16(ComputeOpStateSettled), int16(ComputeOpStateApplied))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var state int16
			age := ComputeOpAge{}
			if err := rows.Scan(&state, &age.Count, &age.OldestTime); err != nil {
				return err
			}
			age.State = ComputeOpState(state)
			ages = append(ages, age)
		}
		return rows.Err()
	}, operator.DbReadOnly)
	return ages, err
}
