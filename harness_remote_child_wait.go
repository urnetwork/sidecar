//go:build !ios_extension && !sidecar_http

// A parent may wait or stop only the exact child it launched. The
// authenticated id or full remote name never resolves to a local agent.
package sidecar

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// Look up a child only within this parent. A reused name is ambiguous.
func (self *harnessAgent) linkedChild(name string) (harnessRemoteReference, error) {
	if self == nil {
		return nil, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var result harnessRemoteReference
	for id, child := range self.remoteChildren {
		registered := child.agentResult("")
		if name != id.String() && name != registered.Where+"/"+registered.Name {
			continue
		}
		if result != nil {
			return nil, ErrHarnessAgentUnknown
		}
		result = child
	}
	return result, nil
}

// Keep the usual K-32 timeout while releasing the parent's work slot.
func (self *harnessAgent) remoteWait(ctx context.Context, call *HarnessCall, child harnessRemoteReference, timeout time.Duration) (*HarnessToolResult, error) {
	if call.Run() != self.run || call.AgentId() != self.id {
		return nil, ErrHarnessAgentUnknown
	}
	out := child.agentResult("working")
	wait := &HarnessWait{Row: "K-32", Cause: HarnessWaitAgent, Holds: HarnessWaitHoldsAgent, RunId: self.run.Id(), AgentId: self.id,
		Deadline: self.harness.clock.Now().Add(timeout), On: "agent " + out.Name, CallId: call.ToolCallId()}
	var settled bool
	self.yieldWorkSlot(ctx, func() { settled = self.harness.Wait(ctx, wait, child.Done(), nil) == nil })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !settled {
		return harnessAgentResult(out, HarnessToolTrusted)
	}
	if remote, ok := child.(*HarnessRemoteChild); ok {
		defer self.takeBackRemote(remote)
	}
	out, origin := remoteChildEnd(ctx, child)
	if origin == nil {
		return harnessAgentResult(out, HarnessToolTrusted)
	}
	return harnessAgentResult(out, HarnessToolUntrusted)
}

// How a child on another host ended: its answer and the origin of its words, or why there is none, and no origin. Only
// an answer that passes every check of the link is read; anything else is told in this host's own words.
func remoteChildEnd(ctx context.Context, child harnessRemoteReference) (*harnessAgentOut, *HarnessOrigin) {
	out := child.agentResult("settled")
	origin, text, err := child.readAnswer(ctx, false)
	if err != nil || origin == nil || origin.Kind != HarnessOriginRun || !origin.Tainted {
		out.StopReason, out.StopMessage = HarnessStopError, "its host returned no usable answer"
		return out, nil
	}
	out.StopReason, out.Message = HarnessStopEnded, text
	return out, origin
}

// Tells this agent that a child it launched on another host ended, as tellParent does for a child here (D-PAR-6). A
// child its parent stopped, or that went with its parent's own stop, was answered there.
func (self *harnessAgent) hearRemoteChild(child *HarnessRemoteChild) error {
	if !self.harness.settings.PushChildAnswers || !self.controls.PushChildAnswers.enabled(true) || child.wasStopped() {
		return nil
	}
	ctx := self.lifeCtx
	if ctx == nil || ctx.Err() != nil {
		return nil
	}
	child.tellLock.Lock()
	defer child.tellLock.Unlock()
	if child.told {
		return nil
	}
	heading := "Child answer"
	out, origin := remoteChildEnd(ctx, child)
	if origin == nil {
		heading, origin = harnessChildNoAnswer, HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted())
	}
	text, err := harnessJsonOf(out)
	if err != nil {
		return err
	}
	return self.deliverWake(ctx, &harnessQueued{wake: true, origin: origin, text: fmt.Sprintf("%s\n%s", heading, text), remote: child})
}

// agent_wait returned how the child ended, so the message that says the same is taken back, or never sent.
func (self *harnessAgent) takeBackRemote(child *HarnessRemoteChild) {
	child.tellLock.Lock()
	defer child.tellLock.Unlock()
	child.told = true
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := len(self.steering)
		self.steering = slices.DeleteFunc(self.steering, func(item *harnessQueued) bool { return item.remote == child })
		return len(self.steering) != before
	}()
	if taken {
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	}
}

// Whether its parent ended it.
func (self *HarnessRemoteChild) wasStopped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopped
}
