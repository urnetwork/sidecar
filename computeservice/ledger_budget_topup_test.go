// Bind budget top-ups to the caller and reject payments outside the permitted scope.
package computeservice

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// A caller cannot select a different network, remove its daily line or borrow
// a sidecar's default when the network's policy cannot be read.
func TestComputeBudgetTopupUsesTheCallersNetworkAndBudget(t *testing.T) {
	ledger := model.DefaultComputeLedgerSettings()
	caller := &ComputeCaller{NetworkId: sidecar.Id{1}, SidecarId: sidecar.Id{2}, MemberId: sidecar.Id{3}, ClientId: sidecar.Id{4}}
	key := sidecar.Id{5}.String()
	agentId := sidecar.Id{6}
	body, err := structpb.NewStruct(map[string]any{"agent_id": agentId.String(), "quantity": 1})
	if err != nil {
		t.Fatal(err)
	}
	ask, refusal := computeBudgetTopupParse(caller, key, body, ledger)
	if refusal != nil || ask.NetworkId != caller.NetworkId || ask.ClientId != caller.ClientId || ask.SidecarId != caller.SidecarId || ask.AgentId != agentId || ask.MemberId == nil || *ask.MemberId != caller.MemberId {
		t.Fatalf("wrong payer %+v or refusal %+v", ask, refusal)
	}
	subjects := &controller.ComputeBudgetSubjects{SidecarId: ask.SidecarId, AgentId: &ask.AgentId, MemberId: ask.MemberId}
	if _, err := computeCountedBudgets(ledger, true)(t.Context(), subjects); !errors.Is(err, model.ErrComputeBudgetsUnread) {
		t.Fatalf("unread policy gave %v", err)
	}
	lines, err := computeCountedBudgets(ledger, false)(t.Context(), subjects)
	if err != nil || len(lines) == 0 || lines[0].SubjectId != agentId || lines[0].Period != model.ComputeBudgetPeriodDay {
		t.Fatalf("agent's day missing from %v, %v", lines, err)
	}
	body.Fields["network_id"] = structpb.NewStringValue(sidecar.Id{7}.String())
	if _, refusal := computeBudgetTopupParse(caller, key, body, ledger); refusal == nil {
		t.Fatal("a caller supplied its own network")
	}
	delete(body.Fields, "network_id")
	for _, quantity := range []float64{0, 1.5, float64(ledger.CryptoStepMaxCount + 1)} {
		body.Fields["quantity"] = structpb.NewNumberValue(quantity)
		if _, refusal := computeBudgetTopupParse(caller, key, body, ledger); refusal == nil {
			t.Fatalf("accepted %v steps", quantity)
		}
	}
	body.Fields["quantity"] = structpb.NewNumberValue(1)
	caller.ReadOnly = true
	if _, refusal := computeBudgetTopupParse(caller, key, body, ledger); refusal == nil || refusal.Code != ComputeRefusalScope {
		t.Fatal("a read-only device could pay")
	}
}
