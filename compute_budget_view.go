//go:build !ios_extension && !sidecar_http && !js

// This device's budgets as a person sees them (`ur compute budget`): each cap that holds a call from here, the raises a
// person approved included (compute_budget_raised.go), and what is left of it by this device's own ledger, the numbers
// the device's check itself reads (budget_ledger.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
)

// Neither an id nor a label of an agent here.
var errComputeBudgetAgent = errors.New("no agent on this device has that name or id")

// One of this device's budgets as it counts it now.
type ComputeBudgetView struct {
	// The budget's name: agent, tagged, device, ceiling, subject, member or network (ComputeBudgetName…).
	Subject   string `json:"subject"`
	SubjectId Id     `json:"subject_id"`
	// day or month, in UTC.
	Period     string `json:"period"`
	CapNanoUsd int64  `json:"cap_nano_usd"`
	// What is left of it here; nil for a budget that only the server counts, a member's or the network's.
	LeftNanoUsd *int64 `json:"left_nano_usd,omitempty"`
	// Where a raise lifted it, when the raise ends, ms since the epoch.
	RaisedUntilMillis int64 `json:"raised_until_ms,omitempty"`
}

// The agents that spent or hold something here in the day or the month of now, by id.
func (self *BudgetLedger) spendingAgents(now time.Time) ([]Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runBudgetRetired || self.runBudgetNeedsCommit {
		return nil, ErrBudgetLedgerUnreadable
	}
	if err := self.refreshWithLock(); err != nil {
		return nil, err
	}
	agentIds := []Id{}
	for _, tally := range self.state.Tallies {
		parts := strings.Split(tally.Budget, ":")
		if len(parts) != 3 || parts[0] != ComputeBudgetNameAgent || tally.EndsMs <= now.UnixMilli() {
			continue
		}
		raw, err := hex.DecodeString(parts[1])
		if err != nil {
			return nil, ErrBudgetLedgerUnreadable
		}
		agentId, err := IdFromBytes(raw)
		if err != nil {
			return nil, ErrBudgetLedgerUnreadable
		}
		if !slices.Contains(agentIds, agentId) {
			agentIds = append(agentIds, agentId)
		}
	}
	slices.SortFunc(agentIds, func(a Id, b Id) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	return agentIds, nil
}

// This device's budgets now: with no agent named, the device's own and those of each agent that spends here; with one,
// that agent's alone, whether it spent or not. agent is an agent's id or its label on this device; a label no agent has
// is refused, and no agent is made for it.
func (self *Sidecar) ComputeBudgets(ctx context.Context, agent string) ([]*ComputeBudgetView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := self.clock.Now()
	ledger, err := self.BudgetLedger()
	if err != nil {
		return nil, err
	}
	views := []*ComputeBudgetView{}
	add := func(agentId *Id) error {
		call, err := self.computeBudgetCall(agentId, now)
		if err != nil {
			return err
		}
		for _, budget := range ComputeBudgetsFor(call, self.settings.Budget, now) {
			if agentId != nil && budget.Name != ComputeBudgetNameAgent {
				// the device's own, which the call with no agent gives
				continue
			}
			view := &ComputeBudgetView{Subject: budget.Name, SubjectId: budget.SubjectId, Period: budget.Period.String(), CapNanoUsd: computeBudgetInt64(budget.CapNanoUsd)}
			if budget.DeviceCounts {
				left := computeBudgetInt64(ledger.Room(budget))
				view.LeftNanoUsd = &left
			}
			if !budget.RaisedUntil.IsZero() {
				view.RaisedUntilMillis = budget.RaisedUntil.UnixMilli()
			}
			views = append(views, view)
		}
		return nil
	}
	if agent != "" {
		agentId, err := ParseId(agent)
		if err != nil {
			agentId, err = self.resolveAgentId(agent, false)
			if errors.Is(err, ErrSidecarStoreAbsent) || errors.Is(err, ErrSidecarAgentLabel) {
				return nil, errComputeBudgetAgent
			}
			if err != nil {
				return nil, err
			}
		}
		return views, add(&agentId)
	}
	agentIds, err := ledger.spendingAgents(now)
	if err != nil {
		return nil, err
	}
	if err := add(nil); err != nil {
		return nil, err
	}
	for _, agentId := range agentIds {
		if err := add(&agentId); err != nil {
			return nil, err
		}
	}
	return views, nil
}

// A nano-USD amount as the views carry it.
func computeBudgetInt64(nanoUsd uint64) int64 {
	return int64(min(nanoUsd, math.MaxInt64))
}
