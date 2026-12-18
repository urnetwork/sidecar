// Enforce the agent's daily budget when applying an x402 top-up.
package model

import (
	"errors"
	"testing"

	operator "github.com/urnetwork/operator-core"
)

// A payment can neither skip the agent's daily limit nor name a different agent's.
func TestComputeX402TopupNeedsTheAgentsDailyLine(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	request := &ComputeX402TopupRequest{NetworkId: operator.Id{1}, ClientId: operator.Id{2}, SidecarId: operator.Id{3}, AgentId: operator.Id{4}, TopupId: operator.Id{5}, Quantity: 1}
	request.Lines = []*ComputeBudgetLine{
		{SubjectId: request.SidecarId, Budget: ComputeBudgetAgent, Period: ComputeBudgetPeriodDay},
		{SubjectId: request.AgentId, Budget: ComputeBudgetAgent, Period: ComputeBudgetPeriodMonth},
	}
	if _, err := ComputeX402Topup(nil, t.Context(), settings, request); !errors.Is(err, ErrComputeBudgetsUnread) {
		t.Fatalf("missing daily limit gave %v", err)
	}
	for _, quantity := range []int64{0, -1, settings.CryptoStepMaxCount + 1} {
		request.Quantity = quantity
		if _, err := ComputeX402Topup(nil, t.Context(), settings, request); !errors.Is(err, ErrComputeOpArgs) {
			t.Fatalf("quantity %d gave %v", quantity, err)
		}
	}
	if !ComputeChargeKindX402Topup.Valid() || ComputeChargeKindX402Topup.Written() {
		t.Fatal("a top-up must never be booked against the balance")
	}
}
