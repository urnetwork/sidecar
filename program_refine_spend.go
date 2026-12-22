//go:build !ios_extension && !sidecar_http

// T14 compares recorded costs only. The estimate shown before enabling refinement
// never substitutes for an unavailable charge (QD-2032).
package sidecar

import (
	"math"
	"slices"
	"time"
)

// Amounts in nano-USD from the owner's completed run and its closest preceding
// plain run under the same entry model and effort. A nil amount is unavailable.
type ProgramRefinementSpend struct {
	RunNanoUsd           uint64  `json:"run_nano_usd"`
	PreviousPlainRunId   *Id     `json:"previous_plain_run_id,omitempty"`
	PreviousPlainNanoUsd *uint64 `json:"previous_plain_nano_usd,omitempty"`
}

// One completed run as observed by the live Harness, without any model text.
type programRunCharge struct {
	program    Id
	model      string
	started    time.Time
	completed  time.Time
	refined    bool
	incomplete bool
	nanoUsd    uint64
}

// Snapshot the entry selection and charge together. The meter includes the reference,
// sessions, probes, composition and delivery. A history gap never establishes a baseline.
func (self *harnessAgent) completedProgramCharge() *programRunCharge {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	meter := self.meter
	if self.running || self.spec.Program == nil || meter.started.IsZero() || meter.entryModel == "" || meter.completed.Before(meter.started) {
		return nil
	}
	return &programRunCharge{program: *self.spec.Program, model: meter.entryModel, started: meter.started, completed: meter.completed, refined: meter.refined,
		incomplete: !meter.charged || meter.incomplete, nanoUsd: meter.usage.ChargeNanoUsd}
}

// Add the charges of every participating agent. A missing amount or an overflow
// invalidates the total even when the list still has a day or window estimate.
func (self *programRunCharge) include(agent *programLiveAgent) {
	if agent.local == nil || agent.local.charge == nil {
		self.incomplete = true
		return
	}
	held := agent.local.charge
	if held.program != self.program || held.incomplete || held.nanoUsd > math.MaxInt64-self.nanoUsd {
		self.incomplete = true
		return
	}
	self.nanoUsd += held.nanoUsd
	if held.completed.After(self.completed) {
		self.completed = held.completed
	}
}

// Without a meter the run may have been plain. It has no trustworthy completion
// time, so a compatible earlier start leaves the closest plain run uncertain.
func (self *programRunCharge) possiblePredecessor(agent *programLiveAgent) bool {
	return agent.program == self.program && (agent.model == "" || agent.model == self.model) &&
		(agent.started.IsZero() || agent.started.Before(self.started))
}

// Use the nearest earlier completed plain run, including a genuinely free run. An
// incomplete charge on that run cannot make an older comparison current.
func compareProgramCharges(runs []*ProgramPageRun, charges map[Id]*programRunCharge, unknown []*programLiveAgent) {
	for _, run := range runs {
		own := charges[run.RunId]
		if own == nil || !own.refined || own.incomplete || run.Running {
			continue
		}
		spend := &ProgramRefinementSpend{RunNanoUsd: own.nanoUsd}
		run.RefinementSpend = spend
		if slices.ContainsFunc(unknown, own.possiblePredecessor) {
			continue
		}
		var previous *programRunCharge
		var previousId Id
		tied := false
		for id, other := range charges {
			if other.refined || other.program != own.program || other.model != own.model || !other.started.Before(own.started) || other.completed.After(own.started) {
				continue
			}
			if previous == nil || other.completed.After(previous.completed) {
				previous, previousId, tied = other, id, false
			} else if other.completed.Equal(previous.completed) {
				tied = true
			}
		}
		if previous != nil && !previous.incomplete && !tied {
			amount := previous.nanoUsd
			spend.PreviousPlainNanoUsd = &amount
			spend.PreviousPlainRunId = &previousId
		}
	}
}
