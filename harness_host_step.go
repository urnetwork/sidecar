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
	onDone(func())
	parentAnswer(context.Context) (*HarnessOrigin, string, error)
}

// The caller cannot select a remote principal, model hint or tool grant
// by filling out a host sample.
type harnessStepLauncher func(context.Context, *harnessAgent, *HarnessLaunchSpec) (harnessPlacedChild, error)

// Local branches and private or tainted state stay where they are. A
// tool-less declaration inherits an unknown default set, so it stays too.
func (self *harnessAgent) portableStep(step AgentWorkStep) bool {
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
		if source.launch == nil || source.Enclave != (self.profile == HarnessProfileEnclave) || !source.Allowed(ctx) {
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

// A new private launch borrows turn cancellation only until the remote
// acknowledges it. Its parent lifetime and the original wrap-up still bind it.
func (self *harnessAgent) placeStep(ctx context.Context, receipt *harnessStepReceipt, step AgentWorkStep, spec *HarnessLaunchSpec) (bool, error) {
	if self.harness.hostPool() == nil || self.lifeCtx == nil || !self.portableStep(step) {
		return false, nil
	}
	reader, err := harnessCompileReader(spec.AnswerSchema, self.harness.settings.ReaderValueCount)
	if err != nil || reader == nil {
		return true, errHarnessReaderSchema
	}
	targets := self.stepTargets(ctx, step)
	if len(targets) < 2 {
		return false, nil
	}
	started := self.harness.clock.Now()
	reading := self.deadlineSnapshot(started)
	later, err := self.childPass(nil, receipt, reading, started)
	if err != nil {
		return true, err
	}
	plan, _ := self.run.work.deadlinePlan()
	work := harnessHostWork{kind: "independent child", targets: targets, short: step.Estimate == 1,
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
	stopTurn := context.AfterFunc(ctx, cancel)
	defer stopTurn()
	limit := self.watchChildLimit(cancel)
	lease, err := self.harness.reserveHost(life, work)
	if err != nil {
		limit.close()
		cancel()
		return true, err
	}
	release := func() {
		limit.close()
		lease.close()
		cancel()
	}
	source := lease.host.source
	if source.Local {
		release()
		return false, nil
	}
	if source.launch == nil || ctx.Err() != nil || !limit.available() || !source.Allowed(lease.ctx) {
		release()
		return true, errors.New("child placement authorization expired")
	}
	if !self.portableStep(step) {
		// Another child's answer reached the run while this step waited, so
		// the step stays on this host with what the run has read.
		release()
		return false, nil
	}
	remote := *spec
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
	stopTurn()
	stopCancel := context.AfterFunc(lease.ctx, child.Cancel)
	child.onDone(sync.OnceFunc(func() {
		defer release()
		stopCancel()
		self.receiveHostStep(receipt, source, child, lease.ctx, limit, reader)
	}))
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
