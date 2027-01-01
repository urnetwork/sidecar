// Inline credit for an authenticated request. Only a real balance refusal
// may ask for a sale. Tasks running in the background have no payment path.

package controller

import (
	"context"
	"errors"

	operator "github.com/urnetwork/operator-core"
)

// A request may be retried with payment. No provider work has started.
var ErrComputeCreditRequired = errors.New("compute credit required")

// A reserve knows exactly how much was available. For a balance refusal
// the host reads the ledger again in case a concurrent payment arrived.
type ComputeCreditNeed struct {
	NetworkId        operator.Id
	NeedNanoUsd      int64
	AvailableNanoUsd *int64
	Paused           bool
}

// The authenticated host returns true only to rerun admission. It may
// return a payment response instead, or decline to offer credit at all.
type ComputeInlineCredit func(context.Context, *ComputeCreditNeed) (bool, error)

// Keeps the payment handler local to the request that offered credit.
type computeInlineCreditKey struct{}

// Install the caller's payment handler for this request alone.
func WithComputeInlineCredit(ctx context.Context, credit ComputeInlineCredit) context.Context {
	return context.WithValue(ctx, computeInlineCreditKey{}, credit)
}

// Called outside transactions. A disabled handler leaves the normal
// refusal unchanged.
func ComputeCreditForWork(ctx context.Context, need *ComputeCreditNeed) (bool, error) {
	credit, _ := ctx.Value(computeInlineCreditKey{}).(ComputeInlineCredit)
	if credit == nil {
		return false, nil
	}
	return credit(ctx, need)
}
