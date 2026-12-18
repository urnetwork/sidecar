//go:build !ios_extension && !sidecar_http

// A parent may wait or stop only the exact child it launched. The
// authenticated id or full remote name never resolves to a local agent.
package sidecar

import (
	"context"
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
	origin, text, err := child.readAnswer(ctx, false)
	if err != nil || origin == nil || origin.Kind != HarnessOriginRun || !origin.Tainted {
		return nil, ErrHarnessAgentUnknown
	}
	out.Status, out.StopReason, out.Message = "settled", HarnessStopEnded, text
	return harnessAgentResult(out, HarnessToolUntrusted)
}
