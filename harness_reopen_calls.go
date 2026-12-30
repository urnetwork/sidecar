//go:build !ios_extension && !sidecar_http

// The calls a daemon left with no result (DESIGN-COMPUTE §24.7, §34.6). A batch's results are journaled together once its
// last call ends, so a daemon that dies before that leaves the message that made the calls without them. A provider
// refuses a conversation that goes on past such a call, and the run could never go on. So the reopened run answers each
// one in its place: a parked call waits still, and of any other nothing is known but that nothing runs it any more.

package sidecar

import (
	"cmp"
	"context"
	"slices"
)

// Answers the calls that path, the reopened run's, ends in without a result. The agent's context and leaf stand at its
// end, and nothing runs it yet. A run whose journal takes no answer opens as it was left, and the next daemon answers
// the rest.
func (self *harnessAgent) answerCutCalls(ctx context.Context, path []*HarnessJournalNode) {
	calls := self.cutCalls(path)
	if self.paused != nil || slices.ContainsFunc(calls, func(call *HarnessPiToolCall) bool { return call.Name == HarnessToolAskPerson }) {
		// a question's batch goes on by its own record (harness_question_journal.go)
		return
	}
	for _, call := range calls {
		// no result, so that an outward act which the call began stays open after the next restart too (harness_act_mark.go)
		result := &harnessCallResult{toolCall: call, keep: true, isError: true, isReceipt: true}
		lost := []*harnessPaidSearch{}
		// the newest first, since a model may give two calls one id
		at := len(self.reopenedParks) - 1
		for 0 <= at && self.reopenedParks[at].view.CallId != call.Id {
			at -= 1
		}
		if 0 <= at {
			answer := self.reopenedParks[at].view.answer()
			result.isError, result.text, result.details = false, answer.text, answer.details
		} else {
			lost = self.run.paidSearches.take(func(search *harnessPaidSearch) bool { return search.call == call.Id })
			result.text = "[sidecar] This call has no result: " + cmp.Or(harnessCutSearchText(lost), harnessParkedLostText(true)) + "."
		}
		if _, err := self.journalMessageOf(ctx, result.message(self.harness.clock.Now().UnixMilli(), true), false, "tool "+call.Name,
			&HarnessJournalTool{Name: call.Name}); err != nil {
			self.harness.log.Warningf("[harness]a call that a restart cut off was not answered: %v", err)
			self.run.paidSearches.add(lost)
			return
		}
		self.markSearchesTold(ctx, lost, "")
	}
}

// The calls of the message that path ends in, or ends in some results of, that have none.
func (self *harnessAgent) cutCalls(path []*HarnessJournalNode) []*HarnessPiToolCall {
	// by call id, which a model may give twice: the results stand in the calls' order
	results := map[string]int{}
	for i := len(path) - 1; 0 <= i; i-- {
		message := path[i].Entry.Message()
		if message == nil || sessionHarnessIsSystem(path[i].Entry) {
			continue
		}
		if message.Role() == HarnessPiRoleToolResult {
			results[message.ToolCallId()]++
			continue
		}
		if path[i].RunId != self.run.Id() || path[i].AgentId != self.id {
			return nil
		}
		// a message that does not read is left as it is
		calls, _ := harnessRecordedToolCalls(message)
		return slices.DeleteFunc(calls, func(call *HarnessPiToolCall) bool {
			answered := 0 < results[call.Id]
			results[call.Id]--
			return answered
		})
	}
	return nil
}
