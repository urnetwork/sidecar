//go:build !ios_extension && !sidecar_http

// A plan's step leaves a device that no longer has room for it: its person
// came back, its battery ran low, it warmed, or other work filled it
// (DESIGN-COMPUTE §35.19). Only a step the scheduler could place itself
// moves, to a host that already holds room for it. It starts there again
// from its instructions, since it has written nothing.
package sidecar

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"
)

// One launch of a plan's step. It ends once, with an answer or by leaving
// its host, so a step is never answered twice or lost between two hosts.
type harnessStepPlace struct {
	receipt *harnessStepReceipt
	step    AgentWorkStep
	spec    *HarnessLaunchSpec
	// The hosts it left, which are not given it again.
	left []Id
	// The agent's stopCount as the step first started.
	stopCount int

	stateLock sync.Mutex
	settled   bool
	moved     bool
	looking   bool
	nextLook  time.Time
}

// Whether what this launch came to is the step's to report. One that moved
// has nothing to say, and one launched outside a plan always reports.
func (self *harnessStepPlace) settle() bool {
	if self == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.moved {
		return false
	}
	self.settled = true
	return true
}

// Gives the step up to another host, unless this launch already ended.
func (self *harnessStepPlace) leave() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settled || self.moved {
		return false
	}
	self.moved = true
	return true
}

// Admits one search for another host at a time, and the next only once the
// hosts have had an interval to report something new.
func (self *harnessStepPlace) look(now time.Time, interval time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settled || self.moved || self.looking || now.Before(self.nextLook) {
		return false
	}
	self.looking, self.nextLook = true, now.Add(interval)
	return true
}

// Ends the search that look admitted.
func (self *harnessStepPlace) looked() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.looking = false
}

// The step's launch after the one on host from. The receipt stays the same,
// and the new agent has a name of its own beside the one it replaces.
func (self *harnessStepPlace) after(from Id) *harnessStepPlace {
	spec := *self.spec
	left := append(slices.Clone(self.left), from)
	spec.Name = fmt.Sprintf("step-%s-%d", self.receipt.Launch, len(left)+1)
	return &harnessStepPlace{receipt: self.receipt, step: self.step, spec: &spec, left: left, stopCount: self.stopCount}
}

// The launch of a plan's step, before it has a host.
func (self *harnessAgent) newStepPlace(receipt *harnessStepReceipt, step AgentWorkStep, spec *HarnessLaunchSpec) *harnessStepPlace {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &harnessStepPlace{receipt: receipt, step: step, spec: spec, stopCount: self.stopCount}
}

// The context of one move, which ends when the agent is told to stop, and
// what gives it back. Nil once the agent was told to stop since the step
// started: what a person stopped starts nowhere again.
func (self *harnessAgent) startMove(place *harnessStepPlace) (context.Context, func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.stopCount != place.stopCount {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(self.lifeCtx)
	if self.moves == nil {
		self.moves = map[*harnessStepPlace]context.CancelFunc{}
	}
	self.moves[place] = cancel
	return ctx, func() {
		cancel()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.moves, place)
	}
}

// Whether a call of the run has waited for this device past the hold. An
// enclave is nobody's device and keeps its work (§35.16).
func (self *HarnessHostPool) heldUp(run Id) bool {
	if self == nil || self.settings.MoveCount <= 0 {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	return slices.ContainsFunc(self.queue, func(request *harnessHostRequest) bool {
		return request.work.on.RunId == run && now.Sub(request.asked) >= self.settings.MoveWait &&
			!slices.ContainsFunc(request.work.targets, func(target harnessHostTarget) bool {
				host := self.hosts[target.id]
				return host == nil || !host.source.Local || host.source.Enclave
			})
	})
}

// Whether this device keeps the agent waiting and nobody but its parent has
// told it anything, which a fresh start elsewhere would not know. Neither
// the cause of the wait nor who is at the device is part of the answer.
func (self *harnessAgent) heldUp() bool {
	self.stateLock.Lock()
	told := len(self.personMessages) != 0 || len(self.steering) != 0 || len(self.followUps) != 0
	self.stateLock.Unlock()
	return !told && self.harness.hostPool().heldUp(self.run.Id())
}

// The step's own launch on host from has waited there past the hold. The
// caller is a timer or the link that reported it, so the search runs beside
// them, as work the parent's run still waits for.
func (self *harnessAgent) stepHeld(place *harnessStepPlace, from Id, stop func()) {
	pool := self.harness.hostPool()
	if pool == nil || pool.settings.MoveCount <= len(place.left) || !place.look(self.harness.clock.Now(), pool.settings.SampleInterval) {
		return
	}
	if !self.goWakingOpen(func() {
		defer place.looked()
		self.moveStep(place, from, stop)
	}) {
		place.looked()
	}
}

// Reserves room elsewhere first, and only then stops the step here. With no
// room now the step stays and waits, since waiting costs less than starting
// again to wait somewhere else.
func (self *harnessAgent) moveStep(place *harnessStepPlace, from Id, stop func()) {
	ctx, end := self.startMove(place)
	if ctx == nil {
		return
	}
	defer end()
	now := self.harness.clock.Now()
	if !self.run.work.awaitsStep(place.receipt) || self.canStartStep(place.step, self.deadlineSnapshot(now), now) != nil {
		return
	}
	next := place.after(from)
	room, err := self.stepRoom(ctx, next)
	if err != nil || room == nil {
		return
	}
	if !place.leave() {
		room.release()
		return
	}
	stop()
	if placed, err := self.startOnHost(ctx, next, room); placed && err == nil || self.lifeCtx.Err() != nil {
		return
	}
	reason := "its host had no more room, and no other could start it"
	if ctx.Err() == nil {
		// The room was on this device, or the other host did not take the step
		// after all. It runs here then, for as long as it has to wait.
		if err := self.startHere(ctx, next); err == nil || self.lifeCtx.Err() != nil {
			return
		}
	}
	if ctx.Err() != nil {
		reason = "the run was stopped"
	}
	origin := HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted())
	text := fmt.Sprintf("Step %q stopped: %s. The steps that need it cannot start.", place.step.Id, reason)
	if err := self.deliverStepMessage(self.lifeCtx, origin, text, place.receipt.finish(AgentWorkFailed)); err != nil && self.harness.log != nil {
		self.harness.log.Warningf("[harness]a step that found no other host did not report: %v", err)
	}
}

// Watches one of a step's calls while it waits for this device.
type harnessHoldWatch struct {
	agent *harnessAgent
	from  Id

	stateLock sync.Mutex
	closed    bool
	stop      func() bool
}

// Wakes the watch after wait, unless the call got its room before.
func (self *harnessHoldWatch) arm(wait time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.closed {
		self.stop = self.agent.harness.clock.AfterFunc(wait, self.fire)
	}
}

// Tells the parent, and looks again after the hosts' next reports.
func (self *harnessHoldWatch) fire() {
	child := self.agent
	if child.heldUp() {
		child.parent.stepHeld(child.place, self.from, child.closeTree)
	}
	self.arm(child.harness.hostPool().settings.SampleInterval)
}

// The call got its room, or gave up.
func (self *harnessHoldWatch) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	if self.stop != nil {
		self.stop()
	}
}

// Watches a step's call from the moment it first waits for the device from,
// and answers what ends the watch. Every other agent's call is its own.
func (self *harnessAgent) watchHold(work *harnessHostWork, from HarnessHostSource) func() {
	settings := self.harness.hostPool().settings
	if self.place == nil || self.parent == nil || from.Enclave || settings.MoveCount <= len(self.place.left) {
		return func() {}
	}
	watch := &harnessHoldWatch{agent: self, from: from.SidecarId}
	held := work.held
	work.held = func() error {
		if held != nil {
			if err := held(); err != nil {
				return err
			}
		}
		watch.arm(settings.MoveWait)
		return nil
	}
	return watch.close
}
