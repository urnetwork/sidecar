//go:build !ios_extension && !sidecar_http && !js

// QD-2179. Spend may report one positive difference proved by the
// current device during this enrollment. These amounts do not enter
// accounts, shared activity, signed records, telemetry or remote reads.
package sidecar

import (
	"context"
	"math"
	"slices"
	"time"
)

// A generation token names one live local client, including a restart
// with the same credential. It retains no credential or key material.
type computeSavingScope struct {
	done       <-chan struct{}
	network    Id
	member     Id
	device     Id
	generation int64
}

// Derive the member from the current signed state, never an API argument.
func (self *ComputeClient) savingScope() computeSavingScope {
	device, _ := self.host.(*Sidecar)
	if device == nil || self.ctx == nil || self.ctx.Err() != nil {
		return computeSavingScope{}
	}
	return device.appDisplayScope(self.clock)
}

// Bind a local device display to the current signed member and enrollment.
// A process restart invalidates the scope even if it reuses the same keys.
func (self *Sidecar) appDisplayScope(clock Clock) computeSavingScope {
	if self == nil || clock == nil {
		return computeSavingScope{}
	}
	generation := self.runningGeneration()
	identity := self.currentIdentity()
	if generation == nil || generation.ctx == nil || generation.ctx.Err() != nil || identity == nil ||
		identity.Generation <= 0 || generation.generation != identity.Generation || !computeSpendIdentityMatches(identity, generation.identity) {
		return computeSavingScope{}
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || state.NetworkId() != identity.NetworkId || state.Suspended(identity.SidecarId) || state.Parked(identity.SidecarId) {
		return computeSavingScope{}
	}
	row, active := state.standingSidecar(identity.SidecarId, clock.Now().UnixMilli())
	member, ok := configRowMember(row)
	if !ok || !active || !configRowMemberDevice(row) || member == (Id{}) || configRowEnclave(row) {
		return computeSavingScope{}
	}
	return computeSavingScope{done: generation.ctx.Done(), network: identity.NetworkId, member: member, device: identity.SidecarId, generation: identity.Generation}
}

// Reject a cancelled app generation even before its replacement starts.
func (self computeSavingScope) current() bool {
	if self.done == nil || self.generation <= 0 || self.network == (Id{}) || self.member == (Id{}) || self.device == (Id{}) {
		return false
	}
	select {
	case <-self.done:
		return false
	default:
		return true
	}
}

// A new approval cannot inherit an earlier approval's paid work.
type computeWaitTarget struct {
	program  Id
	schedule Id
	approval Id
}

// The three references all come from the same signed activation.
func (self computeWaitTarget) valid() bool {
	return self.program != (Id{}) && self.approval != (Id{}) && self.schedule != (Id{})
}

// Store no prompt, price hint, location or model name. The request key
// deduplicates settlement and the charge key detects a reused charge.
type computeWaitSaving struct {
	computeWaitTarget
	charge Id
	at     time.Time
	paid   uint64
	amount uint64
}

// Protected by the compute client's state lock. On overflow withhold
// the amount instead of silently dropping older charges in the window.
type computeWaitBook struct {
	scope      computeSavingScope
	records    map[Id]computeWaitSaving
	incomplete bool
}

// Preserve the first entry for an identical delivery. Ambiguity
// invalidates the total for the rest of this generation.
func (self *computeWaitBook) add(scope computeSavingScope, limit int, request Id, entry computeWaitSaving) {
	if !scope.current() {
		return
	}
	if self.scope != scope {
		*self = computeWaitBook{scope: scope, records: map[Id]computeWaitSaving{}}
	}
	if self.incomplete {
		return
	}
	if request == (Id{}) || entry.charge == (Id{}) || !entry.computeWaitTarget.valid() || entry.at.IsZero() ||
		entry.amount == 0 || entry.paid == 0 || entry.paid > math.MaxInt64 || entry.amount > math.MaxInt64-entry.paid {
		self.incomplete = true
		return
	}
	if held, ok := self.records[request]; ok {
		if held != entry {
			self.incomplete = true
		}
		return
	}
	if len(self.records) >= limit {
		self.incomplete = true
		return
	}
	for _, previous := range self.records {
		if previous.charge == entry.charge {
			self.incomplete = true
			return
		}
	}
	self.records[request] = entry
}

// Require a complete current window of settled inference. A refund
// anywhere in the inference totals makes its attribution ambiguous.
func (self *computeWaitBook) total(scope computeSavingScope, view *ComputeSpendView, now time.Time, target computeWaitTarget) uint64 {
	if self.scope != scope || !scope.current() || self.incomplete || len(self.records) == 0 || view == nil ||
		view.WindowStart.IsZero() || view.WindowEnd.IsZero() || len(view.Days) == 0 || view.UpdateTime.Before(view.WindowStart) ||
		view.UpdateTime.After(now) || now.Before(view.WindowStart) || !now.Before(view.WindowEnd) ||
		!view.WindowStart.AddDate(0, 0, len(view.Days)).Equal(view.WindowEnd) {
		return 0
	}
	var inference *ComputeSpendViewLine
	for _, line := range view.Lines {
		if line == nil {
			return 0
		}
		if line.Kind == ComputeChargeKindInference {
			if inference != nil {
				return 0
			}
			inference = line
		}
	}
	if inference == nil || inference.Total == nil || inference.Total.RefundedNanoUsd != 0 || len(inference.Days) != len(view.Days) {
		return 0
	}
	start := view.WindowStart
	if target != (computeWaitTarget{}) {
		if !target.valid() {
			return 0
		}
		year, month, _ := now.UTC().Date()
		start = time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
		if start.Before(view.WindowStart) {
			return 0
		}
	}
	type coverage struct {
		remaining int64
		count     int64
	}
	days := make(map[string]coverage, len(view.Days))
	for index, date := range view.Days {
		day := inference.Days[index]
		if day == nil || date != view.WindowStart.AddDate(0, 0, index).UTC().Format(computeDayLayout) ||
			day.RefundedNanoUsd != 0 || day.AmountNanoUsd < 0 || day.Count < 0 {
			return 0
		}
		days[date] = coverage{remaining: day.AmountNanoUsd, count: day.Count}
	}
	var total uint64
	for _, entry := range self.records {
		if entry.at.Before(start) {
			continue
		}
		if entry.at.After(view.UpdateTime) {
			return 0
		}
		date := entry.at.UTC().Format(computeDayLayout)
		covered := days[date]
		if covered.count <= 0 || entry.paid > uint64(covered.remaining) {
			return 0
		}
		covered.remaining -= int64(entry.paid)
		covered.count--
		days[date] = covered
		if target == (computeWaitTarget{}) || entry.computeWaitTarget == target {
			if entry.amount > math.MaxInt64-total {
				return 0
			}
			total += entry.amount
		}
	}
	return total
}

// The normal runner already checks the signed activation and claim.
// Repeat the exact run, agent and approval checks solely to attribute
// the confirmed paid difference. An unproved record omits the line.
func scheduleSavingSink(ctx context.Context, agent *harnessAgent, offer inferTeeOffer) func(*inferTeeWaitReceipt) {
	run := agent.run.schedule
	if !run.cheapestBy || run.runner == nil || run.schedule == (Id{}) || run.approval == (Id{}) || run.root == (Id{}) || run.version == (Id{}) ||
		run.deadline.IsZero() || agent.lifeCtx == nil || agent.spec == nil || run.models[agent.spec.Name] != offer.name {
		return nil
	}
	client, err := run.runner.ComputeClient()
	if err != nil || client == nil {
		return nil
	}
	scope := client.savingScope()
	current := func() bool {
		if !scope.current() || scope.device != run.runnerId || agent.lifeCtx.Err() != nil || run.checkWindow(ctx) != nil ||
			!run.currentInference(ctx) || scope != client.savingScope() {
			return false
		}
		life := &run.life
		life.stateLock.Lock()
		defer life.stateLock.Unlock()
		return life.started && !life.closed && life.outcome == nil && !life.pauseExpired && slices.Contains(life.agents, agent) &&
			agent.run.schedule == run && agent.run.scheduleRestricted && agent.lifeCtx.Err() == nil && run.checkWindow(ctx) == nil
	}
	if !current() {
		return nil
	}
	return func(receipt *inferTeeWaitReceipt) {
		var entry computeWaitSaving
		var request Id
		if current() && receipt != nil {
			request = receipt.request
			entry = computeWaitSaving{computeWaitTarget: computeWaitTarget{program: run.program, approval: run.approval, schedule: run.schedule},
				charge: receipt.charge, at: client.clock.Now().UTC(), paid: receipt.usage.ChargeNanoUsd, amount: receipt.savings(offer, receipt.original)}
		}
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		if !client.closed && scope.current() {
			client.waitBook.add(scope, client.settings.WaitSavingMaxCount, request, entry)
		}
	}
}

// The app's private projection. A missing amount leaves the exact
// old JSON shape. A daemon or tool writer never sees this envelope.
type computeLocalSpend struct {
	*ComputeSpendView
	SavedByWaitingNanoUsd uint64 `json:"saved_by_waiting_nano_usd,omitempty"`
}

// Called while the recent read's original authorization is still
// checked on both sides of serialization.
func (self *ComputeClient) localWaitTotal(view *ComputeSpendView, target computeWaitTarget) uint64 {
	self.stateLock.Lock()
	empty := self.waitBook.incomplete || len(self.waitBook.records) == 0
	self.stateLock.Unlock()
	if empty {
		return 0
	}
	scope := self.savingScope()
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || !scope.current() {
		return 0
	}
	return self.waitBook.total(scope, view, now, target)
}
