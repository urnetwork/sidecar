//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A gateway grant's own budget for a day and a month (DESIGN-COMPUTE §8.6, §16.4): what a person sets for one program
// below what its agent may spend.
//
//	default  a grant's budget never passes its agent's default: BudgetSettings', or what the network's compute block says
//	         per agent, as this device last verified it. A device that has read no policy names no budget, and an amount
//	         above the default waits on the person's approval (kind 21, gateway_grant.go)
//	held     nothing of a grant reaches a server, so this device alone counts its budget: before a call that spends
//	         compute credits is recorded or sent, its worst case is held in the device's budget ledger under the grant's
//	         id, and refused as insufficient_quota, reason budget, where the day's or the month's is short of it. The
//	         call's end settles the hold as a run budget's does (harness_run_budget.go)
//	counts   the calls of the gateway's API fronts on a TEE or a direct model. A local model, a personal plan and the
//	         person's own provider key spend no compute credits (gateway_key.go), and what the program does through
//	         sidecar's tools is its agent's budget's
//	none     a grant that names no budget holds nothing here: its agent's default binds it at the broker, which no
//	         grant on this device can lift. A budget of zero is a budget, and pays for nothing
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"math"
)

// What a grant's own budget reads of its network. *Sidecar is one; a grant on a network that isn't names no budget.
type GatewayBudgetNetwork interface {
	// The most a grant of agentId may name for a day and a month with nobody's approval; an error where the device
	// can't say.
	GatewayBudgetDefaults(ctx context.Context, agentId Id) (*GatewayBudgetCaps, error)
	// The device's ledger, and the most a call can be charged.
	GatewayBudgets() HarnessRunBudgets
}

// See GatewayBudgetNetwork: the tightest budgets that count by the agent's id, the policy's where it sets one.
func (self *Sidecar) GatewayBudgetDefaults(ctx context.Context, agentId Id) (*GatewayBudgetCaps, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := self.clock.Now()
	call, err := self.computeBudgetCall(&agentId, now)
	if err != nil {
		return nil, err
	}
	caps := &GatewayBudgetCaps{}
	for _, budget := range ComputeBudgetsFor(call, self.settings.Budget, now) {
		if budget.Name != ComputeBudgetNameAgent {
			continue
		}
		period := &caps.DayNanoUsd
		if budget.Period == ComputeBudgetPeriodMonth {
			period = &caps.MonthNanoUsd
		}
		if amount := int64(min(budget.CapNanoUsd, math.MaxInt64)); *period == 0 || amount < *period {
			*period = amount
		}
	}
	return caps, nil
}

// See GatewayBudgetNetwork.
func (self *Sidecar) GatewayBudgets() HarnessRunBudgets {
	return &sidecarRunBudgets{sidecar: self}
}

// The agent's defaults a grant on network is held to: the args' where a host gave them, else the network's own.
func (self *GatewayServer) agentBudgetCaps(ctx context.Context, network GatewayNetwork, agentId Id) (*GatewayBudgetCaps, error) {
	if self.budgetDefaults != nil {
		return self.budgetDefaults(ctx, network, agentId)
	}
	budgets, ok := network.(GatewayBudgetNetwork)
	if !ok {
		return nil, fmt.Errorf("%w: a grant's limit never passes its agent's own, which this device can't read: make the grant without a limit of its own", ErrGatewayGrantInvalid)
	}
	caps, err := budgets.GatewayBudgetDefaults(ctx, agentId)
	if err != nil {
		return nil, fmt.Errorf("the agent's default budget does not read, so the grant can't name its own: %w", err)
	}
	return caps, nil
}

// The budgets grant names, in the ledger's form: none for a grant at its agent's default.
func (self *GatewayGrant) budgets() []*ComputeBudget {
	budgets := []*ComputeBudget{}
	for _, named := range []struct {
		amount *int64
		period ComputeBudgetPeriod
	}{{amount: self.DayNanoUsd, period: ComputeBudgetPeriodDay}, {amount: self.MonthNanoUsd, period: ComputeBudgetPeriodMonth}} {
		if named.amount != nil {
			budgets = append(budgets, &ComputeBudget{Name: ComputeBudgetNameGrant, SubjectId: self.GrantId, Period: named.period,
				CapNanoUsd: uint64(max(*named.amount, 0)), DeviceCounts: true})
		}
	}
	return budgets
}

// Holds a new call's worst case in the budgets its grant names: nil for a call none binds, else the hold the call's end
// must end; an *InferError, nothing held, where one is short of it or the device can't count it.
func (self *GatewayFronts) holdGrantBudget(ctx context.Context, prepared *gatewayPreparedCall) (*harnessRunBudgetHold, *InferError) {
	named := prepared.caller.Grant.budgets()
	if len(named) == 0 {
		return nil, nil
	}
	refuse := func(period ComputeBudgetPeriod, format string, args ...any) *InferError {
		refusal := newInferError(InferErrorInsufficientQuota, format, args...)
		refusal.Model, refusal.Reason, refusal.Budget = prepared.request.Model, InferQuotaReasonBudget, ComputeBudgetNameGrant
		if period != 0 {
			refusal.Period = period.String()
		}
		return refusal
	}
	catalog, err := inferCatalogForModel(prepared.caller.personalCatalog(ctx), prepared.router, prepared.request.Model)
	if err != nil {
		return nil, refuse(0, "the model's price does not read, so this program's own budget can't count the call")
	}
	resolution, err := catalog.Resolve(prepared.request.Model, prepared.request.Reasoning)
	if err != nil || resolution.Entry == nil {
		return nil, refuse(0, "the model's price does not read, so this program's own budget can't count the call")
	}
	if resolution.Entry.Kind != InferCatalogKindTee && resolution.Entry.Kind != InferCatalogKindDirect {
		return nil, nil
	}
	network, ok := prepared.caller.Network.(GatewayBudgetNetwork)
	if !ok {
		return nil, refuse(0, "this device keeps no ledger, so a program with its own budget sends no priced call")
	}
	budgets := network.GatewayBudgets()
	worstCase, priced := budgets.WorstCase(resolution.Entry)
	if !priced {
		return nil, refuse(0, "the model's worst case does not read, so this program's own budget can't count the call")
	}
	ledger, err := budgets.Ledger()
	if err != nil {
		return nil, refuse(0, "the device's budget ledger does not read, so this program's own budget admits nothing: %s", err)
	}
	callId := NewId()
	if err := ledger.Hold(callId, named, worstCase); err != nil {
		exceeded := &ComputeBudgetExceededError{}
		if errors.As(err, &exceeded) {
			for _, budget := range named {
				if budget.Period == exceeded.Period {
					return nil, refuse(budget.Period, "this program's own budget for the %s has %s left, and the call could cost up to %s", budget.Period,
						ComputeMoneyText(int64(min(exceeded.RoomNanoUsd, math.MaxInt64))), ComputeMoneyText(int64(min(worstCase, math.MaxInt64))))
				}
			}
		}
		return nil, refuse(0, "this program's own budget did not hold the call: %s", err)
	}
	return &harnessRunBudgetHold{ledger: ledger, log: self.log, callId: callId, worstCase: worstCase}, nil
}

// Lowers what is left of the agent's budgets to what is left of the grant's own where that is less, for the program's
// balance.
func gatewayGrantBudgetLeft(network GatewayBudgetNetwork, grant *GatewayGrant, left *ComputeBudgetLeft) error {
	named := grant.budgets()
	if len(named) == 0 {
		return nil
	}
	ledger, err := network.GatewayBudgets().Ledger()
	if err != nil {
		return err
	}
	for _, budget := range named {
		period := &left.Day
		if budget.Period == ComputeBudgetPeriodMonth {
			period = &left.Month
		}
		capNanoUsd, room := int64(budget.CapNanoUsd), int64(ledger.Room(budget))
		if *period == nil || (*period).LeftNanoUsd == nil || room < *(*period).LeftNanoUsd {
			*period = &ComputeBudgetPeriodLeft{CapNanoUsd: &capNanoUsd, LeftNanoUsd: &room}
		}
	}
	return nil
}
