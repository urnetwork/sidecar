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
	_, child, err := self.linkedChildById(name)
	return child, err
}

// linkedChild, with the child's id. The id of an agent that is open here is that agent's and no child's, for a session may
// be opened again after another host gave its child the session's id: the child is then met as <where>/<name> alone.
func (self *harnessAgent) linkedChildById(name string) (Id, harnessRemoteReference, error) {
	if self == nil {
		return Id{}, nil, nil
	}
	held := false
	if id, err := ParseId(name); err == nil {
		_, held = self.harness.agentOf(id)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var resultId Id
	var result harnessRemoteReference
	for id, child := range self.remoteChildren {
		registered := child.agentResult("")
		if (held || name != id.String()) && name != registered.Where+"/"+registered.Name {
			continue
		}
		if result != nil {
			return Id{}, nil, ErrHarnessAgentUnknown
		}
		resultId, result = id, child
	}
	return resultId, result, nil
}

// Whether id, which another host gave the child it started, is no agent's here: a stop or a wait by that id would meet
// the child in the place of the agent that had it.
func (self *harnessAgent) childIdFree(id Id) bool {
	if _, held := self.harness.agentOf(id); held {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.remoteChildren[id] == nil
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
	defer child.takeBack(self)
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
