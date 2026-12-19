// A meter restarting partway through a pass can omit intervals that
// already have a durable debit. Missing keys still go through the
// ordinary hold and booking fences, including on a concurrent booking.
package model

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// ComputeBookedEnclaveIntervals looks up exact (operation, UTC grid start)
// pairs using the same evidence check as projection recovery.
func ComputeBookedEnclaveIntervals(env operator.Env, ctx context.Context, networkId operator.Id, slots map[operator.Id]time.Time) (map[operator.Id]bool, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	intervals := make([]computeRebuildIntervalEvidence, 0, len(slots))
	for key, start := range slots {
		intervals = append(intervals, computeRebuildIntervalEvidence{opKey: key, start: start.UTC()})
	}
	var booked map[operator.Id]bool
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		booked, err = computeRebuildBookedIntervals(ctx, tx, networkId, intervals)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return booked, nil
}
