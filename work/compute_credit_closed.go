// compute_credit_closed's work (owner decision 1507): taskworker's job, hourly at the settings' CreditClosedInterval. A
// run asks whether credit can be spent at all and keeps the times in which it can't (controller's
// compute_credit_closed.go), which move the end of a network's credit on. The answers are the brokers', so the
// program that runs it links computeservice, as one that sells credit does.

package work

import (
	"context"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// One run of compute_credit_closed, on the process's Env.
func ComputeCreditClosedTask(ctx context.Context, settings *model.ComputeLedgerSettings) error {
	_, err := controller.ComputeTrackCreditClosed(operator.GlobalEnv(), ctx, settings)
	return err
}
