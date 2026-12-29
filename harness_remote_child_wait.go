//go:build !ios_extension && !sidecar_http

// A parent may wait or stop only the exact child it launched. The
// authenticated id or full remote name never resolves to a local agent.
package sidecar

import (
	"context"
	"fmt"
	"time"
)

// Look up a child only within this parent. A reused name is ambiguous.
func (self *harnessAgent) linkedChild(name string) (harnessRemoteReference, error) {
	_, child, err := self.linkedChildById(name)
	return child, err
}

// An agent open here and a child on another host both have the id that a call names: a session opened again after that host
// gave its child the session's id. The caller may mean either, so a call by the id meets neither.
var errHarnessChildIdTwice = fmt.Errorf("%w: an agent here and a child on another host both have that id; name the child as <where>/<name>", ErrHarnessAgentUnknown)

// linkedChild, with the child's id. Where an agent open here has that id too, the answer is an error, and the child is met as
// <where>/<name> alone.
func (self *harnessAgent) linkedChildById(name string) (Id, harnessRemoteReference, error) {
	if self == nil {
		return Id{}, nil, nil
	}
	if self.childIdTwice(name) {
		return Id{}, nil, errHarnessChildIdTwice
	}
	namedId, err := ParseId(name)
	byId := err == nil
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var resultId Id
	var result harnessRemoteReference
	for id, child := range self.remoteChildren {
		registered := child.agentResult("")
		if (!byId || namedId != id) && name != registered.Where+"/"+registered.Name {
			continue
		}
		if result != nil {
			return Id{}, nil, ErrHarnessAgentUnknown
		}
		resultId, result = id, child
	}
	return resultId, result, nil
}

// Whether name is the id both of an agent open here and of a child this agent launched on another host. The child's launch
// told the caller that id, so no call of the caller's by it may reach the agent here: a stop would close another session, a
// wait read its answer, a prompt write to it.
func (self *harnessAgent) childIdTwice(name string) bool {
	if self == nil {
		return false
	}
	id, err := ParseId(name)
	if err != nil {
		return false
	}
	if _, held := self.harness.agentOf(id); !held {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.remoteChildren[id] != nil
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
	if origin == nil || origin.Trusted() {
		return harnessAgentResult(out, HarnessToolTrusted)
	}
	return harnessAgentResult(out, HarnessToolUntrusted)
}

// How a child on another host ended: its answer and the origin of its words, tainted where the answer is, or why there is
// none, and no origin. Only an answer that passes every check of the link is read; anything else is told in this host's
// own words.
func remoteChildEnd(ctx context.Context, child harnessRemoteReference) (*harnessAgentOut, *HarnessOrigin) {
	out := child.agentResult("settled")
	origin, text, err := child.readAnswer(ctx, false)
	if err != nil || origin == nil || origin.Kind != HarnessOriginRun {
		out.StopReason, out.StopMessage = HarnessStopError, "its host returned no usable answer"
		return out, nil
	}
	out.StopReason, out.Message = HarnessStopEnded, text
	return out, origin
}
