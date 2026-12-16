//go:build !ios_extension && !sidecar_http && !js

// The program list's spend and a run's ceilings read the device's budget view: §9.13's spend view through the compute
// broker's client, and the compute block's caps through the budget ledger. The page leg has neither
// (program_budget_sources_js.go).

package sidecar

import (
	"context"
)

// The list's spend source: §9.13's spend view by agent.
func (self *Sidecar) programListSpend() func(ctx context.Context) (map[Id]ProgramAgentSpend, error) {
	return self.programAgentSpend
}

// A run's and an import sheet's ceilings source: the compute block's caps on an agent's own budget.
func (self *Sidecar) programCeilingsSource() func(ctx context.Context) (*ProgramRunCeilings, error) {
	return self.programRunCeilings
}

// Charges by agent from §9.13's spend view by agent: its last day today's, all its days the window's.
func (self *Sidecar) programAgentSpend(ctx context.Context) (map[Id]ProgramAgentSpend, error) {
	client, err := self.ComputeClient()
	if err != nil {
		return nil, err
	}
	view, err := client.Spend(ctx, ComputeSpendByAgent)
	if err != nil {
		return nil, err
	}
	spends := map[Id]ProgramAgentSpend{}
	for _, line := range view.Lines {
		if line == nil {
			continue
		}
		for _, named := range line.Rows {
			if named == nil || named.Row == nil || named.Row.AgentId == nil {
				continue
			}
			spend := spends[*named.Row.AgentId]
			for i, day := range named.Row.Days {
				if day == nil {
					continue
				}
				spend.WindowNanoUsd += day.AmountNanoUsd
				if i == len(named.Row.Days)-1 {
					spend.TodayNanoUsd += day.AmountNanoUsd
				}
			}
			spends[*named.Row.AgentId] = spend
		}
	}
	return spends, nil
}

// The tightest day and month caps an agent of this device spends under now: its defaults or the compute block's per
// agent, the device's ceiling, and the subject's, member's and network's the block sets (ComputeBudgetsFor), the
// raises in force aside. ErrComputePolicyUnread where the device has read no head.
func (self *Sidecar) programRunCeilings(ctx context.Context) (*ProgramRunCeilings, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := self.clock.Now()
	// the per-agent defaults and rows bind every agent alike, so a fresh id stands for the agent the run would start
	agentId := NewId()
	call, err := self.computeBudgetCall(&agentId, now)
	if err != nil {
		return nil, err
	}
	ceilings := &ProgramRunCeilings{}
	tighten := func(ceiling *uint64, capNanoUsd uint64) {
		if capNanoUsd != 0 && (*ceiling == 0 || capNanoUsd < *ceiling) {
			*ceiling = capNanoUsd
		}
	}
	for _, budget := range ComputeBudgetsFor(call, self.settings.Budget, now) {
		switch budget.Period {
		case ComputeBudgetPeriodDay:
			tighten(&ceilings.DayNanoUsd, budget.CapNanoUsd)
		case ComputeBudgetPeriodMonth:
			tighten(&ceilings.MonthNanoUsd, budget.CapNanoUsd)
		}
	}
	return ceilings, nil
}
