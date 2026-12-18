//go:build !ios_extension && !sidecar_http

// A carried child can report only the result of the current invocation.
// The launch transport owns authentication, marks and the bounded reply.
package sidecar

import (
	"context"
	"encoding/json"
	"time"
)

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

// QD-2074. An ordinary root can carry recording metadata only after
// its native version was recorded. This is an eligibility check. The
// transport independently verifies the signed group at each endpoint.
func (self *harnessAgent) remotePromptGroup() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	spec := self.spec
	if spec == nil || self.restrictedProgram || spec.programStart || spec.continuousProgram ||
		spec.programWindow != 0 || spec.programItemWindow != 0 {
		return false
	}
	if spec.Program == nil {
		return true
	}
	return self.parent == nil && spec.Parent == nil && *spec.Program != (Id{}) && self.promptProgram != nil &&
		self.promptProgram.recorded && self.promptProgram.trusted
}

// Reject expired grants and program-bound callers. A live undated prompt
// has a zero wrap time. This distinction never extends an existing cap.
func (self *harnessAgent) remoteChildWrapAt(now time.Time) (time.Time, bool) {
	if self == nil || self.harness == nil || !self.remotePromptGroup() || self.lifeCtx == nil || self.lifeCtx.Err() != nil || self.isClosed() {
		return time.Time{}, false
	}
	clock := self.deadlineSnapshot(now)
	wrap := clock.WrapAt
	if item := self.activeItemClock(now); !item.Due.IsZero() && (wrap.IsZero() || item.Due.Before(wrap)) {
		wrap = item.Due
	}
	return wrap, clock.Revision > 0 && !clock.Stopped && clock.Phase != "stop" && (wrap.IsZero() || now.Before(wrap))
}

// Compile independently at both ends. The receiver pins the admitted
// schema on the child. Only the authenticated parent's side records
// the target values, before the checked answer can enter its queue.
func (self *Harness) remoteReader(raw json.RawMessage, start *harnessAgentStart) (func(context.Context, *harnessAgent, string) (string, error), error) {
	reader, err := harnessCompileReader(raw, self.settings.ReaderValueCount)
	if err != nil || reader == nil {
		return nil, errHarnessReaderSchema
	}
	if start != nil {
		start.reader = reader
	}
	return func(ctx context.Context, parent *harnessAgent, text string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		canonical, values, err := reader.answer(text)
		if err != nil {
			return "", err
		}
		if parent != nil {
			if parent.harness != self || parent.run == nil || parent.isClosed() || start != nil {
				return "", errHarnessReaderAnswer
			}
			current, err := self.workAgent(parent.id, parent.run.Id())
			if err != nil || current != parent {
				return "", errHarnessReaderAnswer
			}
			if err := parent.rememberReaderTargets(ctx, values); err != nil {
				return "", err
			}
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return canonical, nil
	}, nil
}
