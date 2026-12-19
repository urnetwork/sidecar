//go:build !ios_extension && !sidecar_http

// The two durable directions of the private/container crossing
// (§7.8, QD-2062, QD-2066). Only a measured Harness may ask.
package sidecar

import (
	"context"
	"crypto/sha256"
	"slices"
)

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

// Only an exact dispatched call may use an approval. No authority passes
// to a different agent's run through a child, continuation or message.
func (self *HarnessRun) validCrossingCall(call *HarnessCall) bool {
	return call != nil && call.Run() == self && call.Profile() == HarnessProfileEnclave &&
		call.ToolCallId() != "" && call.ToolName() != "" && len(call.dispatchHash) == sha256.Size &&
		call.agent != nil && call.agent.run == self && call.agent.id == self.agentId && call.agent.harness == self.harness &&
		call.agent.profile == HarnessProfileEnclave
}

// Even a declined crossing taints conservatively. Keep the mark and the
// opposing check serialized across a concurrent private read.
func (self *HarnessRun) enterContainer(ctx context.Context, role harnessCrossingRole) error {
	if !self.crossingLock.TryLock() {
		return ErrConnectionPrivateContainer
	}
	defer self.crossingLock.Unlock()
	if err := self.runs.Taint(ctx, self.runId, harnessContainerTaint); err != nil {
		return err
	}
	return self.crossing(ctx, role, false)
}

// A tool of either class still crosses after both marks stand. Failure
// to read the file or its authoritative reasons grants no isolated path.
func (self *HarnessRun) crossing(ctx context.Context, role harnessCrossingRole, private bool) error {
	file, err := self.runs.Get(self.runId)
	if err != nil || file == nil || file.RunId != self.runId || !file.NativeHarness ||
		file.Tainted && len(file.TaintReasons) == 0 || slices.Contains(file.TaintReasons, RunTaintFileMissing) {
		return ErrConnectionPrivateContainer
	}
	for _, mark := range file.Marks {
		if mark != "private" && mark != "limited_use" {
			return ErrConnectionPrivateContainer
		}
	}
	marks, err := self.Marks()
	if err != nil {
		return ErrConnectionPrivateContainer
	}
	usedContainer := slices.Contains(file.TaintReasons, harnessContainerTaint)
	if !private && !usedContainer {
		return ErrConnectionPrivateContainer
	}
	if (private && !usedContainer) || (!private && marks&HarnessMarkPrivate == 0) {
		return ctx.Err()
	}
	view, err := role.crossingView(ctx)
	if err != nil || !view.valid() {
		return ErrConnectionPrivateContainer
	}
	if !view.reaches() {
		return ctx.Err()
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || !self.validCrossingCall(call) {
		return ErrConnectionPrivateContainer
	}
	return self.askCrossing(ctx, call, role, view, private)
}
