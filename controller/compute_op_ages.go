// The ledger's own gauges (DESIGN-COMPUTE §14.7): the settlement lag, and compute_op's rows by state and age.
// compute_op_recover publishes them every minute, apart from compute_settle's loops, so booking that stops still
// shows. Monitor reads the lag as the sign that the whole ledger family is current (server/monitor's SIGNALS.md §33.1):
// while nothing published it, none of that family's pages could reach anyone, the daily cache share's among them.
package controller

import (
	"context"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// The gauges' names.
const (
	// The oldest settled row not yet booked, in seconds; 0 with none.
	computeSettlementLagMetric = "urnetwork_compute_settlement_lag_seconds"
	computeOpsMetric           = "urnetwork_compute_ops"
	computeOpOldestMetric      = "urnetwork_compute_op_oldest_seconds"
)

// Sets each gauge from the rows as they stand, a state with no rows to 0.
func ComputeOpAgesPublish(env operator.Env, ctx context.Context) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	metrics, err := env.Metrics()
	if err != nil {
		return err
	}
	ages, err := model.ComputeOpAges(env, ctx)
	if err != nil {
		return err
	}
	now := clock.Now()
	stateAges := map[model.ComputeOpState]model.ComputeOpAge{}
	for _, age := range ages {
		stateAges[age.State] = age
	}
	lag := metrics.Gauge(computeSettlementLagMetric, "age of the oldest settled operation row not yet booked")
	counts := metrics.Gauge(computeOpsMetric, "operation rows, by state", "state")
	oldest := metrics.Gauge(computeOpOldestMetric, "age of the oldest operation row, by state", "state")
	for _, state := range []model.ComputeOpState{model.ComputeOpStateOpen, model.ComputeOpStateSettled, model.ComputeOpStateApplied} {
		seconds := 0.0
		age, stands := stateAges[state]
		if stands {
			// a row stamped by a clock ahead of this one has stood no time
			seconds = max(0, now.Sub(age.OldestTime).Seconds())
		}
		counts.Set(float64(age.Count), state.String())
		oldest.Set(seconds, state.String())
		if state == model.ComputeOpStateSettled {
			lag.Set(seconds)
		}
	}
	return nil
}
