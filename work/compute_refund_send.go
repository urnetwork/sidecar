// compute_refund_send's work (DESIGN-COMPUTE §9.12): a self-serve refund queues one run in its own transaction, which asks
// Stripe for the refund again some minutes later. It finds the refund the request made and makes none, or makes it where
// the request's own try failed or never came; a run that fails is run again on server/task's backoff.

package work

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
)

func init() {
	RegisterJob(&Job{Name: ComputeJobRefundSend, Run: func(ctx context.Context, args []byte) ([]byte, error) {
		lotId, err := sidecar.ParseId(string(args))
		if err != nil {
			return nil, errors.Join(ErrComputeJobArgs, err)
		}
		return nil, controller.ComputeRefundSend(operator.GlobalEnv(), ctx, lotId)
	}})
}

// The run that asks for lotId's refund at runAt, one a lot while it is pending.
func ComputeRefundSendRequest(lotId operator.Id, runAt time.Time) *operator.TaskRequest {
	name := ComputeJobTaskName(ComputeJobRefundSend)
	return &operator.TaskRequest{Name: name, OnceKey: fmt.Sprintf("%s.%s", name, lotId), Args: []byte(lotId.String()), RunAt: runAt}
}
