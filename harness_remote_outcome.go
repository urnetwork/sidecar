//go:build !ios_extension && !sidecar_http

// A carried child can report only the result of the current invocation.
// The launch transport owns authentication, marks and the bounded reply.
package sidecar

import "time"

// Validate the terminal assistant text against the originally admitted
// shape. A failed independent check cannot be disguised by valid JSON.
func (self *harnessAgent) settledTypedAnswer(messages []*HarnessPiMessage, end *harnessRunEnd) bool {
	if self.reader == nil || end == nil || end.stopReason != HarnessStopEnded || self.amplifier.checks.status == "failed" {
		return false
	}
	for i := len(messages) - 1; i >= 0; i-- {
		message := messages[i]
		if message == nil || message.Role() != HarnessPiRoleAssistant {
			continue
		}
		if len(message.ToolCalls()) != 0 {
			return false
		}
		_, _, err := self.reader.answer(message.Text())
		return err == nil
	}
	return false
}

// The transport checks this after the child's idle channel closes.
// Never read an active turn's amplifier or reuse its predecessor's answer.
func (self *harnessAgent) remoteChildOutcome() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.running || self.paused != nil || self.lastStopReason != HarnessStopEnded || self.lastMessage == nil {
		return false
	}
	if self.reader != nil {
		return self.lastTypedPassed
	}
	return self.lastCheckPassed
}

// Reject expired grants and program-bound callers. A live undated prompt
// has a zero wrap time. This distinction never extends an existing cap.
func (self *harnessAgent) remoteChildWrapAt(now time.Time) (time.Time, bool) {
	if self == nil || self.harness == nil || self.spec == nil || self.spec.Program != nil || self.restrictedProgram || self.lifeCtx == nil || self.lifeCtx.Err() != nil || self.isClosed() {
		return time.Time{}, false
	}
	clock := self.deadlineSnapshot(now)
	wrap := clock.WrapAt
	if item := self.activeItemClock(now); !item.Due.IsZero() && (wrap.IsZero() || item.Due.Before(wrap)) {
		wrap = item.Due
	}
	return wrap, clock.Revision > 0 && !clock.Stopped && clock.Phase != "stop" && (wrap.IsZero() || now.Before(wrap))
}
