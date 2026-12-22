// The device requests a budget count before presenting an agent's signed
// payment (QD-1904). Only an id derived from the payment reaches the broker.
// The payee can void the count on a definite pre-settlement refusal.
package computeservice

import (
	"context"
	"errors"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// Register the authenticated budget top-up handler.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{ComputeRouteBudgetTopup: computeBudgetTopupHandler})
}

// The token supplies the network, client, device and member. Only the agent
// and number of steps come from the authenticated device's grant.
func computeBudgetTopupParse(caller *ComputeCaller, key string, body *structpb.Struct, ledger *model.ComputeLedgerSettings) (*model.ComputeX402TopupRequest, *ComputeRefusal) {
	if caller == nil || caller.ReadOnly {
		return nil, NewComputeRefusal(ComputeRefusalScope)
	}
	topupId, err := sidecar.ParseId(key)
	if err != nil || topupId == (sidecar.Id{}) || key != topupId.String() || len(body.GetFields()) != 2 {
		return nil, NewComputeRefusal(ComputeRefusalInvalid)
	}
	agentId, err := sidecar.ParseId(body.Fields["agent_id"].GetStringValue())
	count := body.Fields["quantity"].GetNumberValue()
	if err != nil || agentId == (sidecar.Id{}) || count != float64(int64(count)) || int64(count) < ledger.CryptoStepMinCount || int64(count) > ledger.CryptoStepMaxCount {
		return nil, NewComputeRefusal(ComputeRefusalInvalid)
	}
	request := &model.ComputeX402TopupRequest{
		TopupId: topupId, NetworkId: caller.NetworkId, SidecarId: caller.SidecarId, ClientId: caller.ClientId, AgentId: agentId, Quantity: int64(count),
	}
	if !caller.Tagged() {
		request.MemberId = &caller.MemberId
	}
	return request, nil
}

// As on a search, refuse an unread policy and count calls on the same lines.
// A tagged sidecar's operations have no member. A rebuild can mix both kinds.
func computeTopupBudgets(ledger *model.ComputeLedgerSettings, policyNamesBudgets bool) controller.ComputeBudgetLines {
	return func(ctx context.Context, subjects *controller.ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
		return model.ComputeDefaultBudgetLines(ledger, &model.ComputeBudgetCaller{
			SidecarId: subjects.SidecarId, AgentId: subjects.AgentId, Tagged: subjects.MemberId == nil, PolicyNamesBudgets: policyNamesBudgets,
		})
	}
}

// Reads one top-up and replies with its id, or a refusal naming the budget line.
func computeBudgetTopupHandler(request *ComputeRequest) {
	engine := request.Engine()
	ledger := engine.Settings().Broker.ledger()
	body := &structpb.Struct{}
	if !request.ReadMessage(body) {
		return
	}
	caller := request.Caller
	ask, refusal := computeBudgetTopupParse(caller, request.IdempotencyKey(), body, ledger)
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	policyNamesBudgets := false
	if !caller.Community {
		if caller.Snapshot == nil || caller.Snapshot.Acl == nil {
			request.Unavailable()
			return
		}
		policyNamesBudgets = len(caller.Snapshot.Acl.ComputeRows().GetBudgets()) > 0
	}
	budgets := computeTopupBudgets(ledger, policyNamesBudgets)
	ctx := request.Ctx
	lines, err := budgets(ctx, &controller.ComputeBudgetSubjects{NetworkId: ask.NetworkId, Kind: model.ComputeChargeKindX402Topup, SidecarId: ask.SidecarId, AgentId: &ask.AgentId, MemberId: ask.MemberId})
	if errors.Is(err, model.ErrComputeBudgetsUnread) {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInsufficientQuota, Reason: "budget"})
		return
	}
	if err != nil {
		request.Unavailable()
		return
	}
	ask.Lines = lines
	env := engine.Env()
	if _, err := controller.ComputeRebuild(env, ctx, ledger, ask.NetworkId, budgets); err != nil {
		request.Unavailable()
		return
	}
	answer, err := model.ComputeX402Topup(env, ctx, ledger, ask)
	if errors.Is(err, model.ErrComputeOpArgs) {
		request.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if err != nil {
		request.Unavailable()
		return
	}
	switch answer.Outcome {
	case model.ComputeHoldTaken:
		request.Reply(wrapperspb.String(ask.TopupId.String()))
	case model.ComputeHoldBudget:
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInsufficientQuota, Reason: "budget_" + answer.Line.Budget + "_" + answer.Line.Period.String()})
	case model.ComputeHoldHeld:
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalHeld, RetryAfter: answer.RetryAfter})
	case model.ComputeHoldVoid:
		request.RefuseCode(ComputeRefusalInvalid)
	default:
		request.Unavailable()
	}
}
