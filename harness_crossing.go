//go:build !ios_extension && !sidecar_http

// The two durable directions of the private/container crossing
// (§7.8, QD-2062, QD-2066). Only a measured Harness may ask.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// What a job's crossing answers. Its run goes on from the entry the person's yes would be for (QD-2062), so they are not
// asked for one that could not count.
var errHarnessCrossingJob = fmt.Errorf("%w. This call is a job and its run goes on, so its person's yes could not hold. "+
	"Call it again without background, and it waits for them", ErrConnectionPrivateContainer)

// Installed only on the measured container. The same role checks the
// sponsor and route before presenting and immediately before spending.
type harnessCrossingRole interface {
	crossingView(context.Context) (*harnessCrossingView, error)
}

// A fake shell in a local profile has no authority to request a crossing.
func (self *HarnessRun) crossingRole() harnessCrossingRole {
	if self == nil || self.harness == nil {
		return nil
	}
	role, _ := self.harness.container.(harnessCrossingRole)
	return role
}

// Tells the role of an agents' enclave that this run takes untrusted input, before the taint is written.
func (self *HarnessRun) noteTaint() {
	if self == nil || self.harness == nil {
		return
	}
	if role, ok := self.harness.container.(interface{ noteTaint() }); ok {
		role.noteTaint()
	}
}

// Only an exact dispatched call may use an approval. No authority passes
// to a different agent's run through a child, continuation or message.
func (self *HarnessRun) validCrossingCall(call *HarnessCall) bool {
	return call != nil && call.Run() == self && call.Profile() == HarnessProfileEnclave &&
		call.ToolCallId() != "" && call.ToolName() != "" && len(call.dispatchHash) == sha256.Size &&
		call.agent != nil && call.agent.run == self && call.agent.id == self.agentId && call.agent.harness == self.harness &&
		call.agent.profile == HarnessProfileEnclave
}

// The turn of one crossing at a time. A response's calls start together
// (§34), so a call that finds the turn taken waits for it rather than
// being refused for another call's. The zero value is free.
type harnessCrossingLock struct {
	stateLock sync.Mutex
	// Closed when the call that has the turn gives it up, nil while free.
	released chan struct{}
}

// Takes the turn where it is free, and answers what the call waits on where it is not.
func (self *harnessCrossingLock) take() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.released != nil {
		return self.released
	}
	self.released = make(chan struct{})
	return nil
}

// Gives the turn up to whoever waits.
func (self *harnessCrossingLock) release() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	close(self.released)
	self.released = nil
}

// A call's turn at the crossing, which it gives up while it waits for its own response (cross).
type harnessCrossingTurn struct {
	run  *HarnessRun
	wait *HarnessWait
	held bool
	// lets the call become a job again
	answered func()
}

// Waits for the crossing's turn, within ctx, for the caller to release. It is
// a call behind another call's hold on the same thing, which is the container.
// The call becomes no job until then, however long its person takes.
func (self *HarnessRun) takeCrossing(ctx context.Context) (*harnessCrossingTurn, error) {
	turn := &harnessCrossingTurn{run: self, answered: func() {},
		wait: &HarnessWait{Row: "K-19", Cause: HarnessWaitKey, Holds: HarnessWaitHoldsCall, RunId: self.runId, AgentId: self.agentId,
			On: "another call's crossing between private data and the container"}}
	if call, ok := HarnessCallFromContext(ctx); ok {
		turn.wait.CallId = call.ToolCallId()
		turn.answered = call.job.stay(ctx)
	}
	if err := turn.take(ctx); err != nil {
		turn.answered()
		return nil, err
	}
	return turn, nil
}

// Waits until the turn is this call's.
func (self *harnessCrossingTurn) take(ctx context.Context) error {
	for {
		taken := self.run.crossingLock.take()
		if taken == nil {
			self.held = true
			return nil
		}
		if err := self.run.harness.Wait(ctx, self.wait, taken, nil); err != nil {
			return err
		}
	}
}

// Gives the turn up for good.
func (self *harnessCrossingTurn) release() {
	self.leave()
	self.answered()
}

// Gives the turn up, where the call has it.
func (self *harnessCrossingTurn) leave() {
	if self.held {
		self.held = false
		self.run.crossingLock.release()
	}
}

// Does what must not hold the turn, and takes it again. Nil is a crossing outside any turn.
func (self *harnessCrossingTurn) outside(ctx context.Context, do func() error) error {
	if self == nil {
		return do()
	}
	self.leave()
	if err := do(); err != nil {
		return err
	}
	return self.take(ctx)
}

// Even a declined crossing taints conservatively. Keep the mark and the
// opposing check serialized across a concurrent private read.
func (self *HarnessRun) enterContainer(ctx context.Context, role harnessCrossingRole) error {
	turn, err := self.takeCrossing(ctx)
	if err != nil {
		return err
	}
	defer turn.release()
	if err := self.runs.Taint(ctx, self.runId, harnessContainerTaint); err != nil {
		return err
	}
	return self.crossing(ctx, role, false, turn)
}

// A tool of either class still crosses after both marks stand. Failure
// to read the file or its authoritative reasons grants no isolated path.
func (self *HarnessRun) crossing(ctx context.Context, role harnessCrossingRole, private bool, turn *harnessCrossingTurn) error {
	err := self.cross(ctx, role, private, turn)
	if errors.Is(err, errHarnessCrossingJob) {
		return err
	}
	if errors.Is(err, ErrConnectionPrivateContainer) {
		// the agent learns that it may not cross, and no more
		self.harness.log.Infof("[harness]a crossing between private data and the container was refused: %v", err)
		if stopped := ctx.Err(); stopped != nil {
			// a call stopped while it asked is queued again where it only gave its room back (executeOnHost)
			return fmt.Errorf("%w: %w", ErrConnectionPrivateContainer, stopped)
		}
		return ErrConnectionPrivateContainer
	}
	return err
}

// Decides a crossing in its turn, and says why it is refused.
func (self *HarnessRun) cross(ctx context.Context, role harnessCrossingRole, private bool, turn *harnessCrossingTurn) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrConnectionPrivateContainer, why) }
	file, err := self.runs.Get(self.runId)
	if err != nil || file == nil || file.RunId != self.runId || !file.NativeHarness ||
		file.Tainted && len(file.TaintReasons) == 0 || slices.Contains(file.TaintReasons, RunTaintFileMissing) {
		return refuse("its run's file does not hold its marks")
	}
	for _, mark := range file.Marks {
		if mark != "private" && mark != "limited_use" {
			return refuse("its run's file has a mark of another kind")
		}
	}
	marks, err := self.Marks()
	if err != nil {
		return refuse("its run's marks could not be read")
	}
	usedContainer := slices.Contains(file.TaintReasons, harnessContainerTaint)
	if !private && !usedContainer {
		return refuse("its run never used the container")
	}
	if (private && !usedContainer) || (!private && marks&HarnessMarkPrivate == 0) {
		return ctx.Err()
	}
	view, err := role.crossingView(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectionPrivateContainer, err)
	} else if !view.valid() {
		return refuse("its enclave's view is not whole")
	}
	if !view.reaches() {
		return ctx.Err()
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || !self.validCrossingCall(call) {
		return refuse("its call was not dispatched by the enclave")
	}
	var changed []string
	if yes := call.crossed; yes != nil && !private && !call.crossingAhead {
		call.crossed = nil
		if changed = yes.changedTo(view); len(changed) == 0 {
			return ctx.Err()
		}
	}
	if call.job.published() {
		return errHarnessCrossingJob
	}
	if read, ok := ctx.Value(harnessEarlyJobKey{}).(*harnessEarlyRead); ok {
		stands, err := read.stands()
		if err != nil {
			return err
		}
		if !stands {
			// the response's own entry is still to come, and a yes given before it would be for the one before. What decides
			// whether the response stands may cross itself, as a review's test does, so the read waits outside its turn
			if err := turn.outside(ctx, func() error { return read.awaitResponse(ctx, call) }); err != nil {
				return err
			}
			// others had the turn since
			return self.cross(ctx, role, private, turn)
		}
	}
	return self.askCrossing(ctx, call, role, view, private, changed)
}

// A tool of the agents' container, whose call crosses as it starts.
type harnessContainerTool interface {
	// Whether a call with args gets as far as the container.
	entersContainer(args []byte) bool
}

// Asks the person for a private run's crossing into the agents' container before the call takes room on a host, which
// other runs' calls wait for, and before a call with background: true becomes a job, whose run goes on. The tool still
// crosses as it starts, and takes this yes there while the enclave is as they saw it. So does an attempt the host makes
// again.
func (self *HarnessCall) crossAhead(ctx context.Context, tool HarnessTool, args []byte) error {
	container, ok := tool.(harnessContainerTool)
	if !ok || self.run.crossingRole() == nil || !container.entersContainer(args) {
		return nil
	}
	if marks, err := self.run.Marks(); err != nil || marks&HarnessMarkPrivate == 0 {
		return nil
	}
	self.crossingAhead = true
	defer func() { self.crossingAhead = false }()
	return self.run.Taint(harnessCallContext(ctx, self), harnessContainerTaint)
}
