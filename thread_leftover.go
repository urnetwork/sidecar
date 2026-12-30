//go:build !ios_extension && !sidecar_http

// Finish of what a run itself left (DESIGN-COMPUTE §36.7's harness), whose Finish is the run's and not git's, and of an
// ask the run continues with:
//
//	later list   Finish goes on with the listed items in the run, and the thread closes when that turn ends
//	job result   Finish goes on with the result, which the run's end kept in its conversation
//	parked call  Finish is its approval, given on the request itself
//	child branch its Finish is work (thread_finish.go); Drop only leaves the branch where it is
//	ask          the ask is the prompt, and the thread closes with the answer that comes, never with the prompt
//
// The run goes on in its own agent while that is open and idle, and otherwise as a new run from where the old one
// stopped (§24.7).

package sidecar

import (
	"context"
	"errors"
)

// What a Finish asks for that only the request's own approval gives.
const threadNeedApproval = "approval"

// The prompt a job result's Finish sends. The result itself is already in the conversation.
const threadJobResultPrompt = "[sidecar] The job's result came after the run ended, and is above. Go on with it."

// Starts a run from where a closed one stopped, as this device's own. A store that reads no runs does not implement it.
type threadSessions interface {
	threadContinue(ctx context.Context, harness *Harness, runId Id) (HarnessAgent, error)
}

var _ threadSessions = (*harnessSidecarThreads)(nil)

// Continues the closed run by the vault's copy of it.
func (self *harnessSidecarThreads) threadContinue(ctx context.Context, harness *Harness, runId Id) (HarnessAgent, error) {
	sessions, err := self.sidecar.SessionContinue()
	if err != nil {
		return nil, err
	}
	continued, err := sessions.Continue(ctx, &SessionContinueSpec{RunId: runId})
	if err != nil {
		return nil, err
	}
	agent, ok := harness.Agent(continued.AgentId)
	if !ok {
		return nil, ErrHarnessAgentClosed
	}
	return agent, nil
}

// A thread whose Finish has its run at work: the end of that turn closes it, or opens it again.
type threadContinued struct {
	threadId Id
	what     ThreadWhat
	runId    Id
}

// Whether t's Finish goes on in its run, with no work of git's to do.
func threadRunFinishes(t *Thread) bool {
	switch t.What {
	case ThreadWhatLaterList, ThreadWhatJobResult, ThreadWhatParkedCall:
		return true
	}
	return false
}

// The Finish of what the run left, or the Drop of a child's branch, its whole effect in the preview.
func (self *threadDecision) leftover(h *Harness, choice *ThreadChoice) error {
	t := self.version.Thread
	if choice.Practice != "" || choice.Always || choice.ClosePull {
		return ErrThreadInvalid
	}
	switch {
	case choice.Verb == ThreadRestore:
		self.preview.note(ThreadNote{Id: ThreadNoteReopened}, "Reopen this thread")
		return nil
	case choice.Verb == ThreadDrop:
		self.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: threadKeptDays(self.store.Settings().DroppedKept)},
			"Drop only this thread. Keep all branches and files. Restore the thread within 30 days.")
		return nil
	case t.What == ThreadWhatParkedCall:
		return self.parkedCall(h)
	case t.What == ThreadWhatJobResult:
		self.message = threadJobResultPrompt
		self.origin = HarnessRunOrigin(*self.sourceRun(), *self.sourceAgent(), self.version.Flagged)
	default:
		// the items are the run's own words
		self.message = t.Next
		self.origin = HarnessUnknownOrigin("the run's later list")
	}
	self.continueRun(h)
	return nil
}

// The thread's run, zero where its source names none.
func (self *threadDecision) sourceRun() *Id {
	if id := self.version.Thread.Source.RunId; id != nil {
		return id
	}
	return &Id{}
}

// The thread's agent, zero where its source names none.
func (self *threadDecision) sourceAgent() *Id {
	if id := self.version.Thread.Source.AgentId; id != nil {
		return id
	}
	return &Id{}
}

// The waiting request a parked call's thread names. Only that request's own approval runs the call, so the preview
// names it and confirms nothing.
func (self *threadDecision) parkedCall(h *Harness) error {
	id, err := ParseId(self.version.Thread.Where.Message)
	if err != nil {
		return ErrThreadInvalid
	}
	for _, call := range h.ParkedCalls(*self.sourceRun()) {
		if call.Id != id {
			continue
		}
		self.preview.Lines = append(self.preview.Lines, "Waiting on "+HarnessSanitizeLine(call.WaitingOn))
		self.preview.Need = threadNeedApproval
		self.preview.block(ThreadBlockedApproval, "", "Decide the request itself to finish this")
		if call.ApprovalId != (Id{}) {
			self.preview.Approval = call.ApprovalId.String()
		}
		return nil
	}
	return ErrThreadReviewChanged
}

// Whether another action of the thread's agent waits on the request too. It wasn't dropped, so the request stays.
func (self *harnessParkedCalls) othersWaitOn(thread *Thread, approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.agents[*thread.Source.AgentId] {
		if entry.threadId != thread.Id && entry.view.ApprovalId == approvalId && (entry.view.Outcome == "" || entry.view.Outcome == HarnessParkedChanged) {
			return true
		}
	}
	return false
}

// Has the decision continue the thread's run with its message, or says what to open first.
func (self *threadDecision) continueRun(h *Harness) {
	source := &self.version.Thread.Source
	if source.AgentId == nil || source.RunId == nil {
		self.preview.note(ThreadNote{Id: ThreadNoteContinue, Text: self.message}, "Continue the original run with", self.message)
		self.preview.block(ThreadBlockedNoSession, "", ErrThreadNoSession.Error())
		return
	}
	agent, open := h.Agent(*source.AgentId)
	if open && agent.Run() != nil && agent.Run().Id() == *source.RunId {
		self.preview.note(ThreadNote{Id: ThreadNoteContinue, Text: self.message}, "Continue the original run with", self.message)
		native, ok := agent.(*harnessAgent)
		if ok && !native.takesPrompt() || !ok && agent.Running() {
			self.preview.block(ThreadBlockedRunBusy, "", "Open the original run when it is idle")
			return
		}
		self.agent = agent
		return
	}
	if sessions, ok := h.threads.store.(threadSessions); ok {
		self.sessions = sessions
		self.preview.note(ThreadNote{Id: ThreadNoteContinue, Text: self.message}, "Continue the closed run in a new one with", self.message)
		return
	}
	self.preview.note(ThreadNote{Id: ThreadNoteContinue, Text: self.message}, "Continue the original run with", self.message)
	self.preview.block(ThreadBlockedRunBusy, "", "Open the original run when it is idle")
}

// Whether the thread closes only with what the continued turn brings.
func (self *threadDecision) closesAtTheEnd() bool {
	what := self.version.Thread.What
	return what == ThreadWhatAsk || what == ThreadWhatLaterList
}

// Claims this exact version, then has the run go on. No vault lock spans the prompt, and a prompt that did not start
// opens the thread again.
func (self *threadDecision) applyContinue(ctx context.Context, h *Harness) error {
	if native, ok := self.agent.(*harnessAgent); ok {
		// Every view reads the agent idle from its agent_settled on, while the run's last record may still be leaving.
		// Waited for before the claim, so that a caller who leaves meanwhile has changed nothing.
		if err := native.awaitLeft(ctx); err != nil {
			return err
		}
		if !native.takesPrompt() {
			// another prompt came first
			return ErrThreadReviewChanged
		}
	}
	claimed, err := self.mark(ctx, ThreadStateFinishing, 0, "")
	if err != nil {
		return err
	}
	self.version = claimed
	threadId := claimed.Thread.Id
	err = func() error {
		agent := self.agent
		if agent == nil {
			if agent, err = self.sessions.threadContinue(ctx, h, *self.sourceRun()); err != nil {
				return err
			}
		}
		h.threads.continues(&threadContinued{threadId: threadId, what: claimed.Thread.What, runId: agent.Run().Id()})
		return agent.PromptAs(ctx, self.origin, self.message, nil)
	}()
	if err != nil {
		h.threads.takeContinued(threadId)
		_, resetErr := self.mark(context.WithoutCancel(ctx), ThreadStateOpen, 0, "")
		return errors.Join(err, resetErr)
	}
	if self.closesAtTheEnd() {
		return nil
	}
	defer h.threads.takeContinued(threadId)
	evidence, text := ThreadEvidenceAnswer, threadAnswerText(self.store, claimed.Thread.Source.RunId, self.message)
	if claimed.Thread.What == ThreadWhatJobResult {
		evidence, text = ThreadEvidenceSettled, "the run went on with the result"
	}
	_, err = self.mark(context.WithoutCancel(ctx), ThreadStateFinished, evidence, text)
	return err
}

// Holds a thread whose run is going on with it, so no other check of that run closes it first.
func (self *harnessThreads) continues(one *threadContinued) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.continued == nil {
		self.continued = map[Id]*threadContinued{}
	}
	self.continued[one.threadId] = one
}

// Takes a held thread, nil where it is not held.
func (self *harnessThreads) takeContinued(threadId Id) *threadContinued {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	one := self.continued[threadId]
	delete(self.continued, threadId)
	return one
}

// Whether a decision of the person's has this thread's run at work now. A thread that reads finishing with none is one
// whose device stopped meanwhile, and can be decided again.
func (self *harnessThreads) continuing(threadId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.continued[threadId] != nil
}

// The threads runId's turn goes on with that close only at its end.
func (self *harnessThreads) takeContinuedRun(runId Id) []*threadContinued {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ended := []*threadContinued{}
	for threadId, one := range self.continued {
		if one.runId == runId && (one.what == ThreadWhatAsk || one.what == ThreadWhatLaterList) {
			ended = append(ended, one)
			delete(self.continued, threadId)
		}
	}
	return ended
}

// Closes at the end of a run's turn the threads the person had it go on with: an ask with the answer that came, a
// later list as gone on with. A turn that was stopped or failed, or that answered nothing, opens them again.
func (self *harnessThreads) closeContinued(ctx context.Context, runId Id, ended bool, answer string) {
	settings := self.store.Settings()
	for _, one := range self.takeContinuedRun(runId) {
		text, evidence := self.store.Words(&runId, answer, settings.WhyMaxCharCount), ThreadEvidenceAnswer
		if one.what == ThreadWhatLaterList {
			text, evidence = "the run went on with them", ThreadEvidenceSettled
		}
		_, err := self.store.Change(ctx, one.threadId, RecordSourceObserved, func(thread *Thread) error {
			if thread.State != ThreadStateFinishing {
				return nil
			}
			now := self.store.Now().UnixMilli()
			thread.ActivityMillis = max(thread.ActivityMillis, now)
			if !ended || text == "" {
				thread.State = ThreadStateOpen
				return nil
			}
			thread.State = ThreadStateFinished
			thread.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: now, Evidence: evidence, Text: text}
			return nil
		})
		if err != nil {
			self.harness.log.Warningf("[harness]a finished thread did not close: %v", err)
		}
	}
}
