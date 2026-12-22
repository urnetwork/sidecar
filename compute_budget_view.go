//go:build !ios_extension && !sidecar_http && !js

// The device's budgets and what is left of them (DESIGN-COMPUTE §15.1, §16.4), as `ur compute budget` lists them and
// as a budget raise reads the amount it raises: the device's own, and each agent's that runs here. They are the
// budgets a call would be checked against now, from the same rows and the same ledger, holds counted as spent.

package sidecar

import (
	"context"
	"errors"
	"math"
)

// A view's subjects: identifiers.
const (
	ComputeBudgetSubjectAgent  = "agent"
	ComputeBudgetSubjectDevice = "device"
)

// One budget this device counts.
type ComputeBudgetView struct {
	Subject   string `json:"subject"`
	SubjectId Id     `json:"subject_id"`
	// The agent's name; empty for the device's own.
	Name string `json:"name,omitempty"`
	// day or month.
	Period      string `json:"period"`
	CapNanoUsd  int64  `json:"cap_nano_usd"`
	LeftNanoUsd int64  `json:"left_nano_usd"`
}

// The device's budgets, then those of the agents that stand on it, by name. A run's budget is its Harness's, which
// the run's own card shows.
func (self *Sidecar) ComputeBudgets(ctx context.Context) ([]*ComputeBudgetView, error) {
	client, err := self.AgentsClient()
	if err != nil {
		return nil, err
	}
	cards, err := client.Cards(ctx, false)
	// with no agents repo yet no agent has registered, so none has a budget of its own
	if err != nil && !errors.Is(err, ErrAgentReposOff) && !errors.Is(err, ErrAgentsRepoAbsent) {
		return nil, err
	}
	return self.computeBudgetViews(cards)
}

// The views for the device and those of cards whose agent runs on it.
func (self *Sidecar) computeBudgetViews(cards []*AgentCardView) ([]*ComputeBudgetView, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	now := self.clock.Now()
	ledger, err := self.BudgetLedger()
	if err != nil {
		return nil, err
	}
	views := []*ComputeBudgetView{}
	// One subject's budgets, the one with the least left where several cap a period.
	list := func(view ComputeBudgetView, agentId *Id) error {
		call, err := self.computeBudgetCall(agentId, now)
		if err != nil {
			return err
		}
		periodViews := map[ComputeBudgetPeriod]*ComputeBudgetView{}
		for _, budget := range ComputeBudgetsFor(call, self.settings.Budget, now) {
			// an agent's calls spend the device's budgets too, which are listed once, as the device's
			if !budget.DeviceCounts || agentId != nil && budget.Name != ComputeBudgetNameAgent {
				continue
			}
			row := view
			row.Period = budget.Period.String()
			row.CapNanoUsd = int64(min(budget.CapNanoUsd, math.MaxInt64))
			row.LeftNanoUsd = int64(min(ledger.Room(budget), math.MaxInt64))
			if least := periodViews[budget.Period]; least == nil || row.LeftNanoUsd < least.LeftNanoUsd {
				periodViews[budget.Period] = &row
			}
		}
		for _, period := range []ComputeBudgetPeriod{ComputeBudgetPeriodDay, ComputeBudgetPeriodMonth} {
			if row := periodViews[period]; row != nil {
				views = append(views, row)
			}
		}
		return nil
	}
	if err := list(ComputeBudgetView{Subject: ComputeBudgetSubjectDevice, SubjectId: identity.SidecarId}, nil); err != nil {
		return nil, err
	}
	for _, card := range cards {
		// the person's me card and another device's agents hold no budget here
		if card == nil || card.AgentCardRead == nil || card.Card == nil || card.Card.SidecarId != identity.SidecarId || card.Card.AgentId == (Id{}) {
			continue
		}
		view := ComputeBudgetView{Subject: ComputeBudgetSubjectAgent, SubjectId: card.Card.AgentId, Name: string(card.Card.Name)}
		if err := list(view, &card.Card.AgentId); err != nil {
			return nil, err
		}
	}
	return views, nil
}
