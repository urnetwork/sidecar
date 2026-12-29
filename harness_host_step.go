//go:build !ios_extension && !sidecar_http

// Only independent, already permitted work can leave a host. Every
// launch still goes through the receiving Harness's admission, origin,
// depth, tool and budget checks in its own management session.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// The native reporter identifies the exact run on a carried-origin link.
type harnessSchedulerAgent struct{}

// A transport owns the remote handles and their terminal state. Its
// completion callback fires once, including for an already settled launch.
type harnessPlacedChild interface {
	Checked() bool
	Cancel()
	// Cancels it and returns once nothing more can come from its host.
	end()
	onDone(func())
	// Called each time its host reports that it keeps the child waiting.
	onHeld(func())
	parentAnswer(context.Context) (*HarnessOrigin, string, error)
}

// The caller cannot select a remote principal, model hint or tool grant
// by filling out a host sample.
type harnessStepLauncher func(context.Context, *harnessAgent, *HarnessLaunchSpec) (harnessPlacedChild, error)

// Local branches and private or tainted state stay where they are. A
// tool-less declaration inherits an unknown default set, so it stays too.
// So does work for a guest, whose limit counts on this device alone
// (harness_guest_budget.go).
func (self *harnessAgent) portableStep(step AgentWorkStep) bool {
	if self.worksForGuest() {
		return false
	}
	if step.Agent == nil || step.Agent.Workspace != "" || len(step.After) > 0 || len(step.Makes) > 0 ||
		len(step.Agent.Tools) == 0 || self.run.Tainted() || !self.remotePromptGroup() ||
		len(step.Agent.AnswerSchema) == 0 {
		return false
	}
	if marks, err := self.run.Marks(); err != nil || marks != 0 {
		return false
	}
	for _, name := range step.Agent.Tools {
		self.stateLock.Lock()
		tool, spec, ok := self.toolSet.tool(name)
		self.stateLock.Unlock()
		if !ok || !spec.BuiltIn || !slices.Contains(spec.Profiles, self.profile) {
			return false
		}
		if name == AgentToolWorkPlan {
			continue
		}
		if _, variable := tool.(HarnessRunTier); variable || tool.Tier() != HarnessToolTierRead {
			return false
		}
	}
	return true
}

// Read a stale link only for a real candidate. Authorization is checked
// before the request, at the reader, at reservation and again on use. While
// another host answers, one that missed this read stays a candidate: a step
// may wait a while, and only hosts read since can be given it.
func (self *harnessAgent) stepTargets(ctx context.Context, step AgentWorkStep) []harnessHostTarget {
	pool := self.harness.hostPool()
	var local, targets []harnessHostTarget
	answered := false
	for _, source := range pool.sourceSnapshot() {
		if source.Local {
			local = append(local, harnessHostTarget{id: source.SidecarId})
			continue
		}
		if !source.takesStepsOf(self) || source.Enclave != (self.profile == HarnessProfileEnclave) || !source.Allowed(ctx) {
			continue
		}
		pool.stateLock.Lock()
		host := pool.activeHostWithLock(source)
		refresh := host != nil && (!host.reachable || pool.clock.Now().Sub(host.sample.At) > pool.settings.MaximumAge)
		pool.stateLock.Unlock()
		if host == nil {
			continue
		}
		if refresh {
			run := context.WithValue(ctx, harnessSchedulerAgent{}, self)
			_, err := pool.refresh(run, source, false)
			if err != nil && self.harness.log != nil {
				self.harness.log.Warningf("[harness]%s gave no report to a step that may go there: %v", source.SidecarId, err)
			}
			answered = answered || err == nil
		} else {
			answered = true
		}
		targets = append(targets, harnessHostTarget{id: source.SidecarId, transfer: int64(len(step.Agent.Instructions))})
	}
	if !answered {
		return local
	}
	return append(local, targets...)
}

// Gives the step the host that fits it best, and reports false where that is
// this one or it may not leave.
func (self *harnessAgent) placeStep(ctx context.Context, place *harnessStepPlace) (bool, error) {
	room, err := self.stepRoom(ctx, place)
	if err != nil {
		return true, err
	}
	if room == nil {
		return false, nil
	}
	return self.startOnHost(ctx, place, room)
}

// Room for one step on one host, bound to what may end it.
type harnessStepRoom struct {
	lease  *harnessHostLease
	limit  *harnessTimedAction
	reader *harnessReaderSchema
	cancel context.CancelFunc
	// Ends the turn's hold on the launch.
	stopTurn func() bool
}

// Frees the host with everything that was bound to its room.
func (self *harnessStepRoom) release() {
	self.stopTurn()
	self.limit.close()
	self.lease.close()
	self.cancel()
}

// The hosts a step may go to now. One that moves is not given back to a
// host it left, and once the run has read something private or untrusted it
// can only come home.
func (self *harnessAgent) placeTargets(ctx context.Context, place *harnessStepPlace) []harnessHostTarget {
	if self.portableStep(place.step) {
		targets := self.stepTargets(ctx, place.step)
		if len(place.left) == 0 && len(targets) < 2 {
			return nil
		}
		return slices.DeleteFunc(targets, func(target harnessHostTarget) bool { return slices.Contains(place.left, target.id) })
	}
	var home []harnessHostTarget
	for _, source := range self.harness.hostPool().sourceSnapshot() {
		if len(place.left) != 0 && source.Local && !slices.Contains(place.left, source.SidecarId) {
			home = append(home, harnessHostTarget{id: source.SidecarId})
		}
	}
	return home
}

// Reserves a host for the step, or answers nil where it stays. A step's
// first launch waits for room. One that moves takes only what is free now,
// and stops nothing for it.
func (self *harnessAgent) stepRoom(ctx context.Context, place *harnessStepPlace) (*harnessStepRoom, error) {
	if self.harness.hostPool() == nil || self.lifeCtx == nil {
		return nil, nil
	}
	step := place.step
	targets := self.placeTargets(ctx, place)
	if len(targets) == 0 {
		return nil, nil
	}
	reader, err := harnessCompileReader(place.spec.AnswerSchema, self.harness.settings.ReaderValueCount)
	if err != nil || reader == nil {
		return nil, errHarnessReaderSchema
	}
	started := self.harness.clock.Now()
	reading := self.deadlineSnapshot(started)
	later, err := self.childPass(nil, place.receipt, reading, started)
	if err != nil {
		return nil, err
	}
	plan, _ := self.run.work.deadlinePlan()
	work := harnessHostWork{kind: "independent child", targets: targets, short: step.Estimate == 1, optional: len(place.left) != 0,
		on: HarnessWait{RunId: self.run.Id(), AgentId: self.id, Holds: HarnessWaitHoldsAgent}}
	if later {
		work.rank = harnessHostLater
	}
	if resolution, err := self.harness.turnModelEntry(ctx, step.Agent.Model); err == nil {
		// a child on a local model thinks on its host's own processor
		work.heavy = resolution.Entry.Kind == InferCatalogKindLocal
	}
	if plan != nil {
		if graph, err := plan.Graph(); err == nil {
			work.critical = slices.Contains(graph.CriticalPath, step.Id)
		}
	}
	life, cancel := context.WithCancel(self.lifeCtx)
	room := &harnessStepRoom{reader: reader, cancel: cancel, stopTurn: context.AfterFunc(ctx, cancel), limit: self.watchChildLimit(cancel)}
	room.lease, err = self.harness.reserveHost(life, work)
	if err != nil {
		room.release()
		return nil, err
	}
	return room, nil
}

// Launches the step where it has room. A new private launch borrows turn
// cancellation only until the remote acknowledges it. Its parent lifetime
// and the original wrap-up still bind it.
func (self *harnessAgent) startOnHost(ctx context.Context, place *harnessStepPlace, room *harnessStepRoom) (bool, error) {
	defer room.stopTurn()
	lease, limit, release := room.lease, room.limit, room.release
	source := lease.host.source
	if source.Local {
		release()
		return false, nil
	}
	if !source.takesStepsOf(self) || ctx.Err() != nil || !limit.available() || !source.Allowed(lease.ctx) {
		release()
		return true, errors.New("child placement authorization expired")
	}
	if !self.portableStep(place.step) {
		// Another child's answer reached the run while this step waited, so
		// the step stays on this host with what the run has read.
		release()
		return false, nil
	}
	remote := *place.spec
	remote.place = place
	remote.Deadline = self.deadlineSnapshot(self.harness.clock.Now()).WrapAt
	if item := self.activeItemClock(self.harness.clock.Now()); !item.Due.IsZero() && (remote.Deadline.IsZero() || item.Due.Before(remote.Deadline)) {
		remote.Deadline = item.Due
	}
	// Measured there like other work, so the next step can join it.
	lease.startObservation()
	child, err := source.launch(lease.ctx, self, &remote)
	if err != nil || child == nil {
		release()
		return true, errors.New("the remote host refused the child")
	}
	room.stopTurn()
	stopCancel := context.AfterFunc(lease.ctx, child.Cancel)
	// The step's answer is still to wake this run, as a child's here is.
	arrived := self.awaitWaking()
	child.onDone(sync.OnceFunc(func() {
		defer arrived()
		defer release()
		stopCancel()
		if place.settle() {
			self.receiveHostStep(place.receipt, source, child, lease.ctx, limit, room.reader)
		}
	}))
	child.onHeld(func() { self.stepHeld(place, source.SidecarId, child.end) })
	return true, nil
}

// Failed checks or lost authorization must never pass an authored answer
// to the parent. Its ordinary step journal rejects late or duplicate results.
func (self *harnessAgent) receiveHostStep(receipt *harnessStepReceipt, source HarnessHostSource, child harnessPlacedChild, ctx context.Context, limit *harnessTimedAction, reader *harnessReaderSchema) {
	if self.lifeCtx.Err() != nil {
		return
	}
	origin := HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted())
	state := AgentWorkFailed
	text := fmt.Sprintf("Step %q stopped: its host returned no usable answer. The steps that need it cannot start.", receipt.Step)
	if child.Checked() && limit.available() && source.Allowed(ctx) && ctx.Err() == nil {
		caller, answer, err := child.parentAnswer(ctx)
		canonical, _, check := reader.answer(answer)
		if err == nil && check == nil && caller != nil && caller.Tainted && caller.Kind == HarnessOriginRun &&
			caller.RunId != nil && *caller.RunId != (Id{}) && caller.AgentId != nil && *caller.AgentId != (Id{}) &&
			answer != "" && limit.available() && source.Allowed(ctx) && ctx.Err() == nil {
			origin = caller
			state = AgentWorkDone
			text = "Child answer\n" + canonical
		}
	}
	if err := self.deliverStepMessage(self.lifeCtx, origin, text, receipt.finish(state)); err != nil && self.harness.log != nil {
		self.harness.log.Warningf("[harness] unable to deliver remote child result")
	}
}
