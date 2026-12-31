//go:build !ios_extension && !sidecar_http

// The turn loop (DESIGN-COMPUTE §7.4, Pi's agent-loop.js): a prompt runs turns until no work remains. A turn streams
// one assistant response from InferRouter.Infer, each request rendered from the run's journaled nodes through the
// HarnessContextJournal, so a rebuild equals what was sent; then runs its tool calls (harness_tools_run.go); then
// polls the steering queue. Once no tool call or steer remains, the follow-up queue is polled; with none, the run ends.
//
// Events go out in Pi's order: agent_start, turn_start, the prompt's message_start and message_end, the assistant's
// message_start, its message_update deltas and message_end, the tool calls' events and their results' messages,
// turn_end, and at the end agent_end and agent_settled, which carries the Harness's stop reason. A run that ended with
// an answer after its tools read mail emits the mail_summary card just before agent_end (harness_mail_summary.go).
//
// Journal first (IC-19): each context node is journaled before the call that carries it, and the response's message
// before the event that completes it (message_end), so before any tool it asks for can start; a context that cannot
// be journaled is not sent. A call that failed leaves its partial message journaled off the path, beside the leaf, so
// the record keeps each retry and abort and the next call's context does not carry it.
//
// A prompt, and each follow-up taken up once no work remained, is counted on the run (HarnessRun.PromptCount), and
// opens with the situation note, journaled before the person's words (harness_situation_prompt.go).
//
// MaxTurnCount turns per prompt end the run with stop reason max_turns; a weak run whose run budget is enforced, or
// that spends nothing, takes WeakMaxTurnCount's backstop instead (harness_run_budget.go's turnCap). On a phone the loop starts no
// model call and no tool call while the app is in the background, settling with stop reason backgrounded at the item
// boundary, and Resume takes it up again from what it left.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// The prompt's message as the model reads it: the text, with images as blocks.
func (self *harnessAgent) userMessage(input *harnessInput) *HarnessPiMessage {
	images := []*HarnessPiBlock{}
	for _, image := range input.images {
		images = append(images, NewHarnessPiImageBlock(image, harnessImageMediaType(image)))
	}
	return NewHarnessPiUserMessage(input.text, images, self.harness.clock.Now().UnixMilli())
}

// An image's media type by its first bytes: png, jpeg, gif or webp, else application/octet-stream.
func harnessImageMediaType(data []byte) string {
	switch {
	case strings.HasPrefix(string(data), "\x89PNG"):
		return "image/png"
	case strings.HasPrefix(string(data), "\xff\xd8\xff"):
		return "image/jpeg"
	case strings.HasPrefix(string(data), "GIF8"):
		return "image/gif"
	case len(data) >= 12 && string(data[0:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp"
	}
	return "application/octet-stream"
}

// What a run came to.
type harnessRunEnd struct {
	// A failed outward review, never an ordinary check or tool failure.
	delivery     *HarnessReview
	stopReason   string
	aborted      bool
	errorMessage string
	// the error behind errorMessage, where a schedule acts on what it is (program_schedule_failure.go)
	cause error
	// the device that has the session, where that is why
	device Id
}

// The model call's refusal that ended the run, nil for any other end.
func (self *harnessRunEnd) failure() *InferError {
	var failure *InferError
	errors.As(self.cause, &failure)
	return failure
}

// Runs one prompt to its end, on its own goroutine, and marks the agent idle. It works only while it holds one of the
// Harness's work slots (§7.9's agents at work), a prompt past them waiting its turn, and an abort while it waits settling
// it aborted.
func (self *harnessAgent) runPrompt(ctx context.Context, input *harnessInput) {
	defer self.endRun()
	// a run can end before its prompt is journaled
	defer self.leaveInbox(ctx, []*harnessQueued{{origin: input.origin, text: input.text, wake: true, inbox: input.inbox}})
	self.takeWork(input.origin, true)
	if err := self.lease.wake(ctx); err != nil {
		self.settle(ctx, nil, self.fatalEnd(ctx, err))
		return
	}
	// a new session's prompt program is recorded before its run journals anything more, so the record's write
	// never meets the run's own appends; the reply to the prompt never waits on the vault (QD-1647)
	self.recordPromptProgram(ctx, input.program)
	self.harness.openRunWorking(self, true)
	if self.driver != nil {
		self.driver.prompt(ctx, self, input)
		return
	}
	if !input.wake {
		// the items of the prompt before end with it, on its own clock
		if err := self.leaveLaterItems(ctx); err != nil {
			self.harness.log.Warningf("[harness]a later item was not put aside: %v", err)
		}
	}
	// what wakes a run goes on with the prompt before it and its pins, and is the first prompt of a run that had none
	pins := !input.wake || self.run.promptCount.Load() == 0 && self.delivery.protected == nil && !self.delivery.unread
	self.startDeadline(input)
	asked := harnessAskedText(input.origin, input.text)
	self.noteAsked(asked, false)
	finishReports := self.reportHosts(ctx)
	defer finishReports()
	if pins && self.workspace != nil {
		if err := self.freezeChecks(ctx); err != nil {
			self.settle(ctx, nil, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	self.startThreadCheck()
	if !input.wake {
		// a new prompt is new work, which a wake of the same run is not
		self.lostSummary = nil
	}
	if self.workEntryAgent().workActivity.openProgress(self.id) {
		self.workProgressChanged()
	}
	if err := self.takeWorkSlotObserved(ctx); err != nil {
		self.settle(ctx, nil, self.slotEnd(ctx, err))
		return
	}
	defer self.releaseWorkSlot()
	self.run.startPrompt()
	if err := self.beginDeliveryReview(ctx, asked); err != nil {
		self.settle(ctx, nil, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: err.Error()})
		return
	}
	if input.wake {
		self.followDelivery()
	}
	defer self.leaveDeliveryReview()
	started := NewHarnessAgentStartEvent()
	if !self.pickWarningShown && self.spec.pickWarning != "" {
		started.fields.set("pick_warning", self.spec.pickWarning)
		self.pickWarningShown = true
	}
	self.emit(started)
	self.emit(NewHarnessTurnStartEvent())
	newMessages := []*HarnessPiMessage{}
	if err := self.noteEnvironment(ctx, &newMessages); err != nil {
		self.settle(ctx, newMessages, self.aborted())
		return
	}
	if pins {
		if err := self.freezeCheckout(ctx); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	self.pinReviewCheckout(ctx)
	plan := (!input.wake && self.spec.PlanFirst) || self.planning.required
	if body, ok := strings.CutPrefix(input.text, "/plan "); !input.wake && ok {
		plan = true
		input.text = body
	}
	if plan && !self.planning.required {
		// before the prompt is in the journal, so that no restart finds the prompt without its wait
		revision, _ := self.currentPlan()
		if err := self.startPlanning(revision); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	message := self.userMessage(input)
	message.decisions = input.decisions
	harnessStampPerson(message, input.origin)
	harnessStampResultOf(message, input.resultOf)
	message.object.set(harnessQuestionStartsPrompt, true)
	// text from an origin that is not trusted tainted the run before it started, and the model reads it fenced
	untrusted, sender := !input.origin.Trusted(), ""
	if untrusted {
		sender = input.origin.SenderLabel()
	}
	// the situation note opens the prompt, before the person's words (harness_situation_prompt.go)
	if err := self.teaching(ctx, &newMessages); err != nil {
		self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
		return
	}
	if err := self.recallMemory(ctx, input.origin, message.Text(), &newMessages); err != nil {
		self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
		return
	}
	self.deliverSituationNote(ctx, message, untrusted, sender, &newMessages)
	if input.waiting != nil {
		self.deliverInboxNote(ctx, input.waiting.note, &newMessages)
	}
	entry, err := self.journalMessage(ctx, message, untrusted, sender)
	if err != nil {
		self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
		return
	}
	if input.waiting != nil {
		input.waiting.delivered()
	}
	input.inbox.take()
	if err := self.recordStep(ctx, input.step); err != nil {
		self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
		return
	}
	if pins {
		self.keepPins()
	}
	if err := self.journalDeadlines(ctx); err != nil {
		self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
		return
	}
	self.rememberPerson(entry)
	self.memory.task, _ = harnessPersonMessageOf(entry)
	self.startQuestionPrompt(ctx, entry)
	self.threadsNextMessage(ctx, input.origin, input.text)
	self.startMeter(entry.Timestamp())
	self.startAmplifier()
	self.recordOutcome(self.jobs.consume(input.job))
	self.recordOutcome(input.decided)
	seq := self.emitDeliveredMessage(message, &newMessages)
	input.calendar.publish(ctx, self, input.origin, message, seq)
	if input.material != "" {
		if err := self.deliver(ctx, []*harnessQueued{{origin: harnessMaterialOrigin(), text: input.material}}, &newMessages, false); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	approved := self.programWorkApproved
	declared, err := self.startProgramWork(ctx, &newMessages)
	if err != nil {
		self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
		return
	}
	if declared && approved && !self.spec.PlanFirst {
		// /plan is a choice for one prompt, and the person's Go to this graph is how the program came to keep it
		if plan {
			self.endPlanning()
		}
		plan = false
	}
	if plan && declared {
		// the program's declared plan is the one to review, before the first model call
		if err := self.startPlanning(0); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
		if end := self.reviewPlan(ctx, false, &newMessages); end != nil {
			self.settle(ctx, newMessages, end)
			return
		}
	} else if plan {
		if err := self.beginPlan(ctx, &newMessages); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	// a message to the inbox is worth one turn, and not several attempts at once
	if !input.wake && !plan && (!declared || self.refinement != nil) && len(input.images) == 0 && input.material == "" && input.waiting == nil && input.inbox == nil {
		if err := self.programAttempts(ctx, input.text, &newMessages); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	// Late replies queued before the idle transition belong in this first
	// request together, even when the first one claims the run on its own.
	if input.wake {
		late := self.takeSteering()
		defer self.leaveInbox(ctx, late)
		if err := self.deliver(ctx, late, &newMessages, false); err != nil {
			self.settle(ctx, newMessages, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()})
			return
		}
	}
	end := self.turns(ctx, &newMessages, nil)
	self.lastWords(ctx, end, &newMessages)
	self.settle(ctx, newMessages, end)
}

// Takes up a run paused at an item boundary when the app left the foreground.
func (self *harnessAgent) Resume(ctx context.Context) error {
	if self.lease.isResting() {
		// nothing is paused here
		return nil
	}
	if err := self.lease.work(ctx); err != nil {
		return err
	}
	runCtx, paused, err := func() (context.Context, *harnessPause, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.paused == nil {
			return nil, nil, nil
		}
		runCtx, err := self.startRunWithLock()
		if err != nil {
			return nil, nil, err
		}
		paused := self.paused
		if paused.foreground != nil {
			close(paused.foreground)
		}
		self.paused = nil
		return runCtx, paused, nil
	}()
	if err != nil || paused == nil {
		return err
	}
	go func() {
		defer self.endRun()
		self.harness.openRunWorking(self, true)
		if err := self.takeWorkSlotObserved(runCtx); err != nil {
			if runCtx.Err() != nil {
				self.harness.questions.stopPaused(runCtx, self.questionPrompt, paused)
			}
			self.settle(runCtx, nil, self.slotEnd(runCtx, err))
			return
		}
		defer self.releaseWorkSlot()
		if err := self.resumeDeliveryReview(runCtx); err != nil {
			self.settle(runCtx, nil, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: err.Error()})
			return
		}
		defer self.leaveDeliveryReview()
		self.emit(NewHarnessAgentStartEvent())
		newMessages := []*HarnessPiMessage{}
		end := self.turns(runCtx, &newMessages, paused)
		self.lastWords(runCtx, end, &newMessages)
		self.settle(runCtx, newMessages, end)
	}()
	return nil
}

// The model is about to be called with the whole conversation. A run that paused before such a call, and that a prompt overtook, has nothing
// left to do then: going on with it would ask the model once more after its answer.
func (self *harnessAgent) overtakePause() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paused := self.paused
	if paused == nil || paused.message != nil || len(paused.remaining) != 0 || paused.recoveredQuestion != nil {
		return
	}
	if paused.foreground != nil {
		close(paused.foreground)
	}
	self.paused = nil
}

// Emits agent_end and agent_settled with the run's end, keeping the run's last assistant message and stop reason for
// agent_wait (harness_launch.go).
func (self *harnessAgent) settle(ctx context.Context, newMessages []*HarnessPiMessage, end *harnessRunEnd) {
	if ctx.Err() != nil && (end.stopReason == HarnessStopError || end.stopReason == HarnessStopCheckFailed && end.delivery == nil) {
		// a stop wins: the step it cuts, such as the prompt's own entry, a memory read or a compaction, answers an error that
		// is no failure of the run. So what its queue holds waits for its person and starts nothing (claimRunMessageWithLock)
		end = self.aborted()
	}
	if end.stopReason != HarnessStopBackgrounded && self.delivery.laterActive != 0 {
		if err := self.finishLater(context.WithoutCancel(ctx), "", true); err != nil {
			end = &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	}
	// Children go on with their items beside a run that ended by itself with time left, and wake it as each ends.
	if end.stopReason != HarnessStopBackgrounded && (end.stopReason != HarnessStopEnded || self.deadlineSnapshot(self.harness.clock.Now()).Phase == "stop") {
		if err := self.leaveLaterItems(ctx); err != nil {
			end = &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	}
	if end.stopReason != HarnessStopBackgrounded && end.stopReason != HarnessStopPlanPending {
		// whatever ended it, a run past its deadline lists what is left (§35.9)
		self.stopAtDeadline(self.harness.clock.Now(), false)
	}
	if end.deliversPartial() {
		if err := self.deliverPartial(context.WithoutCancel(ctx)); err != nil && end.errorMessage == "" {
			// what ended the run already says more than its delivery's failure
			end = &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	}
	if err := self.journalDeadlines(context.WithoutCancel(ctx)); err != nil {
		end = &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	var branches []harnessChildReport
	if end.stopReason == HarnessStopEnded && 0 < len(self.branches) {
		branches = self.publishBranches(ctx)
	}
	typed := self.settledTypedAnswer(newMessages, end)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.lastTypedPassed = typed
		self.lastStopReason, self.lastStopCause = end.stopReason, end.cause
		self.lastDisclosureStop, self.lastFailure, self.lastError = "", end.failure(), end.errorMessage
		if end.stopReason == HarnessStopDisclosureRequired {
			self.lastDisclosureStop = end.errorMessage
		}
		self.meter.completed = time.Time{}
		if end.stopReason == HarnessStopEnded {
			self.meter.completed = self.harness.clock.Now()
		}
		if self.run != nil && self.run.schedule != nil && end.stopReason == HarnessStopCheckFailed {
			self.failedDelivery = end.delivery
		}
		self.lastCheckPassed = self.amplifier.checks.status == "passed"
		self.lastBranches = branches
		for i := len(newMessages) - 1; 0 <= i; i-- {
			if newMessages[i].Role() == HarnessPiRoleAssistant {
				self.lastMessage = newMessages[i]
				break
			}
		}
	}()
	self.keepGuestAnswer(end.stopReason)
	outcome := self.amplifier.checks
	if end.stopReason != HarnessStopEnded && end.stopReason != HarnessStopCheckFailed {
		outcome = harnessOutcome{}
	}
	if outcome.status == "" {
		outcome.status = "none"
	}
	if end.stopReason != HarnessStopBackgrounded {
		// before the agent reads idle, so its card never shows an ended run without its check
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.lastCheck = outcome
		}()
	}
	cut := self.cutShort(newMessages)
	if end.stopReason != HarnessStopBackgrounded {
		if err := self.settleChanges(context.WithoutCancel(ctx), !cut && end.stopReason == HarnessStopEnded); err != nil {
			self.harness.log.Warningf("[harness]a later child's changes stayed in its parent's folder: %v", err)
		}
	}
	self.workEntryAgent().workActivity.setRunning(self.id, end.stopReason == HarnessStopBackgrounded)
	if end.stopReason == string(InferErrorPlanLimit) {
		self.workEntryAgent().workActivity.setPlanWait(self.id, end.errorMessage)
	}
	self.finishWorkProgress(end.stopReason)
	self.workActivityChanged()
	if end.stopReason == HarnessStopEnded {
		// the prompt's mail, after the answer that closed it (harness_mail_summary.go)
		if summary := self.mailSummaryOf(newMessages); summary != nil {
			self.emit(summary)
		}
	}
	ended := NewHarnessAgentEndEvent(newMessages, false)
	if len(self.delivery.results) != 0 {
		ended.SetField("deliveries", self.delivery.results)
	}
	if self.parent == nil {
		if waits := self.workActivity.resultWaits(); len(waits) != 0 {
			ended.SetField("longWaits", waits)
		}
	}
	ended.SetField("check", outcome.status)
	if len(self.amplifier.parallel) > 0 {
		ended.SetField("attempts", self.amplifier.parallel)
	}
	if end.stopReason == HarnessStopEnded && len(self.memory.saved) > 0 {
		ended.SetField("remembered", self.memory.saved)
	}
	if notStored := self.notesNotStored(); notStored != nil {
		ended.SetField(harnessNotesNotStoredMember, notStored)
	}
	if outcome.detail != "" {
		ended.SetField("checkDetail", outcome.detail)
	}
	// what the run left open (§36.10's result, §7.6): a run that ended otherwise is checked now
	self.closeReadJobThreads(context.WithoutCancel(ctx))
	later := self.fileLaterList(context.WithoutCancel(ctx))
	leftOpen := self.threadsLeftOpen(newMessages, end)
	if later != nil && !slices.ContainsFunc(leftOpen, func(view *HarnessThreadView) bool { return view.Id == later.Id }) {
		leftOpen = append(slices.Clone(leftOpen), later)
	}
	self.stateLock.Lock()
	self.lastLeftOpen = leftOpen
	self.stateLock.Unlock()
	if 0 < len(leftOpen) {
		ended.fields.set(harnessThreadsLeftOpenMember, leftOpen)
	}
	if len(self.threadCheck.asks) > 0 {
		ended.fields.set("asks", slices.Clone(self.threadCheck.asks))
	}
	if end.stopReason != HarnessStopBackgrounded {
		if changed := self.changedInPrompt(context.WithoutCancel(ctx)); changed != nil {
			ended.SetField(harnessChangedFilesMember, changed)
		}
	}
	if unanswered := harnessQuestionsUnanswered(newMessages); len(unanswered) != 0 {
		ended.fields.set(harnessQuestionUnansweredMember, unanswered)
		self.harness.questions.emit(self.id, ended)
	} else {
		self.emit(ended)
	}
	settled := NewHarnessAgentSettledEvent(end.aborted, end.stopReason)
	if end.errorMessage != "" {
		settled.SetField("errorMessage", end.errorMessage)
	}
	if end.device != (Id{}) {
		settled.SetField("device", end.device)
	}
	if end.stopReason == HarnessStopAgentRefused {
		self.lease.lateCard().tell()
	}
	self.markSettled()
	if end.stopReason != HarnessStopBackgrounded {
		self.stateLock.Lock()
		self.leaving = true
		self.stateLock.Unlock()
	}
	self.emit(settled)
	if err := self.harness.journal.TurnEnd(context.Background(), self.run.Id()); err != nil {
		self.harness.log.Warningf("[harness]the turn's entries did not leave: %v", err)
	}
	self.keepProgramWork(ctx)
	if self.parent != nil && end.stopReason != HarnessStopBackgrounded {
		spoke := slices.ContainsFunc(newMessages, func(message *HarnessPiMessage) bool {
			return message.Role() == HarnessPiRoleAssistant
		})
		if err := self.tellParent(cut, spoke); err != nil && !errors.Is(err, ErrHarnessAgentClosed) {
			self.harness.log.Warningf("[harness]child answer withheld: %v", err)
		}
	}
	if end.stopReason != HarnessStopEnded && end.stopReason != HarnessStopAborted {
		return
	}
	queuesEmpty := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return !self.closed && len(self.steering) == 0 && len(self.followUps) == 0
	}()
	if !queuesEmpty {
		return
	}
	self.hooks(func(hook HarnessTurnHook) {
		if settledHook, ok := hook.(harnessRunSettledHook); ok {
			settledHook.runSettled(self)
		}
	})
}

// Delivers queued text as user messages before the next request, text from an origin that is not trusted fenced (its
// run was tainted when it was queued).
func (self *harnessAgent) deliver(ctx context.Context, queued []*harnessQueued, newMessages *[]*HarnessPiMessage, followUp bool) error {
	for i, item := range queued {
		self.takeWork(item.origin, false)
		text := item.text
		if given := self.jobs.givenNotice(item.job, *newMessages); given != "" {
			text = given
		}
		message := self.userMessage(&harnessInput{text: text, images: item.images})
		message.decisions = item.decisions
		harnessStampPerson(message, item.origin)
		harnessStampResultOf(message, item.resultOf)
		if item.note {
			message.object.set(harnessNoteMember, true)
		}
		startsPrompt := followUp && i == 0
		if startsPrompt {
			message.object.set(harnessQuestionStartsPrompt, true)
		}
		untrusted, sender := !item.origin.Trusted(), ""
		if untrusted {
			sender = item.origin.SenderLabel()
		}
		if startsPrompt {
			// a follow-up opens a new prompt, so its situation note comes first (harness_situation_prompt.go)
			if err := self.recallMemory(ctx, item.origin, message.Text(), newMessages); err != nil {
				return err
			}
			self.deliverSituationNote(ctx, message, untrusted, sender, newMessages)
		}
		entry, err := self.journalMessage(ctx, message, untrusted, sender)
		if err != nil {
			return err
		}
		item.inbox.take()
		self.rememberPerson(entry)
		if err := self.recordStep(ctx, item.step); err != nil {
			return err
		}
		if startsPrompt {
			self.memory.task, _ = harnessPersonMessageOf(entry)
			self.startQuestionPrompt(ctx, entry)
			self.startAmplifier()
		}
		self.recordOutcome(self.jobs.consume(item.job))
		self.recordOutcome(item.decided)
		seq := self.emitDeliveredMessage(message, newMessages)
		item.calendar.publish(ctx, self, item.origin, message, seq)
		if item.material != "" {
			if err := self.deliver(ctx, []*harnessQueued{{origin: harnessMaterialOrigin(), text: item.material}}, newMessages, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// Return the original message_end stamp only after the message is in the journal.
func (self *harnessAgent) emitDeliveredMessage(message *HarnessPiMessage, newMessages *[]*HarnessPiMessage) uint64 {
	self.emit(NewHarnessMessageStartEvent(message))
	seq, err := self.harness.publishEventByOrigin(self.id, NewHarnessMessageEndEvent(message), nil, false, false)
	if err != nil {
		self.harness.log.Warningf("[harness]an event did not emit: %v", err)
	}
	*newMessages = append(*newMessages, message)
	return seq
}

// The verdict covers one delivery with every preview (§49.6). A foreground
// pause is not a new attempt. Resume already checked the reviewer and holds.
// Each pending call must still rebuild its request, match the original review
// in releaseDelivery and pass every current approval and effect gate.
func (self *harnessAgent) reviewToolBatch(ctx context.Context, message *HarnessPiMessage, calls []*HarnessPiToolCall,
	messages *[]*HarnessPiMessage, resume *harnessPause) (harnessReviewBatch, bool, *harnessRunEnd) {
	if resume == nil || resume.reviewed == nil {
		return self.reviewer.batch(ctx, message, calls, messages)
	}
	reviewer := self.reviewer
	if reviewer == nil || reviewer != resume.reviewer || reviewer.agent != self || reviewer.blocked ||
		message != resume.message || ctx.Err() != nil {
		return nil, false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: ErrHarnessReviewBlocked.Error()}
	}
	return resume.reviewed, false, nil
}

// The turns of one run, from a fresh prompt or from where a pause left them, until no work remains: what it came to.
func (self *harnessAgent) turns(ctx context.Context, newMessages *[]*HarnessPiMessage, paused *harnessPause) *harnessRunEnd {
	turnCount := 0
	if paused != nil {
		turnCount = paused.turnCount
	}
	if self.amplifier.start == nil {
		self.startAmplifier()
	}
	// after the reviews are joined, which can still raise it
	defer self.endMentorAsk()
	reviews := newHarnessStepReviews(ctx, self.harness.settings.MentorConsultCount)
	defer func() { reviews.close() }()
	defer self.closePlanCard()
	defer self.endIdleHelp(ctx)
	first := paused == nil
	if first {
		self.progress = self.newProgress()
	}
	pending := []*harnessQueued{}
	// a run can end with these undelivered
	defer func() { self.leaveInbox(ctx, pending) }()
	followUp := false
	for {
		hasMoreToolCalls := true
		for hasMoreToolCalls || 0 < len(pending) {
			if ctx.Err() != nil || !self.lease.open() {
				self.harness.questions.stopPaused(ctx, self.questionPrompt, paused)
				return self.aborted()
			}
			if paused != nil && paused.message == nil {
				// paused before its model call: the turn starts again
				paused = nil
			}
			resuming := paused != nil
			if !resuming {
				if turnCap := self.turnCap(); 0 < turnCap && turnCap <= turnCount {
					return &harnessRunEnd{stopReason: HarnessStopMaxTurns}
				}
				if !first {
					self.emit(NewHarnessTurnStartEvent())
				}
			}
			first = false
			if !resuming {
				// before the messages that wait for this turn, which a fresh session would otherwise leave behind
				if err := self.rotateIfDue(ctx, newMessages); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
			}
			if err := self.deliver(ctx, pending, newMessages, followUp); err != nil {
				return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
			}
			pending = nil
			followUp = false
			if !resuming {
				if err := self.deliverInbox(ctx, newMessages); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
			}

			var message *HarnessPiMessage
			var toolCalls []*HarnessPiToolCall
			var results []*HarnessPiMessage
			var recoveredQuestion *harnessQuestionRecord
			resume := paused
			if resuming {
				message, toolCalls = paused.message, paused.remaining
				recoveredQuestion = paused.recoveredQuestion
				paused = nil
			} else {
				self.hooks(func(hook HarnessTurnHook) { hook.TurnStart(self) })
				if !self.foreground() {
					// the item boundary before the model call: Resume starts the turn again from here
					if err := self.pause(ctx, nil, nil, nil, turnCount, nil, nil); err != errHarnessBackgrounded {
						return self.aborted()
					}
					return &harnessRunEnd{stopReason: HarnessStopBackgrounded}
				}
				self.overtakePause()
				turnCount += 1
				if err := self.tellWorkspace(ctx, newMessages); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				if err := self.tellCard(ctx, newMessages); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				self.lastTurn = turnCount
				if end := self.beforeDeadlineCall(ctx, newMessages); end != nil {
					return end
				}
				err := self.settleLaterItems(ctx)
				if err == nil {
					err = self.startReadySteps(ctx)
				}
				if err == nil {
					err = self.helpWhileIdle(ctx, newMessages)
				}
				if err != nil {
					if ctx.Err() != nil {
						return self.aborted()
					}
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				self.deliverBatchReminder(ctx, newMessages)
				self.deliverGraphReminder(ctx, newMessages)
				self.deliverWorkPlanReminder(ctx, newMessages)
				var end *harnessRunEnd
				message, end = self.respond(ctx)
				if end != nil {
					if end.stopReason == HarnessStopBackgrounded && self.harness.trialSettings == nil {
						// the app left before the call or under it, and nothing of it is kept: Resume makes it again from here (§6.5), the
						// turn counted once. A trial has no app to come back to: it ends, and its tuning makes it again
						if err := self.pause(ctx, nil, nil, nil, turnCount-1, nil, nil); err != errHarnessBackgrounded {
							return self.aborted()
						}
					}
					return end
				}
				self.jobs.answered()
				*newMessages = append(*newMessages, message)
				toolCalls = message.ToolCalls()
			}

			if end := self.deadlineBoundary(ctx); end != nil {
				// none of the response's calls runs, and the run's end waits for none that started ahead of it
				for _, read := range message.earlyReads {
					read.cancel()
				}
				self.dropEarlyReads(ctx, message.earlyReads)
				return end
			}
			toolCtx, reopenedQuestion := harnessQuestionBatchTurn(ctx, message, self.questionPrompt, self.contextStrength(), self.controls.QuestionCap, turnCount, recoveredQuestion, self.programQuestionTimeout)
			var meter *HarnessTurnMeter
			response := harnessResponseUsageOf(message)
			self.lastResponse, self.lastTurn = response, turnCount
			if 0 < len(toolCalls) {
				settleMeter := func() *HarnessTurnMeter {
					self.progress.settle()
					meter = self.settleMeter(ctx, response, turnCount)
					return meter
				}
				if self.reviewer != nil || resume != nil && resume.reviewed != nil {
					reviewed, retry, end := self.reviewToolBatch(toolCtx, message, toolCalls, newMessages, resume)
					if retry || end != nil {
						// the turn goes on without the reads, so their person is not asked for them
						settleEarlyReads(message.earlyReads, true)
						for _, read := range message.earlyReads {
							read.routeJob(nil, harnessEarlyAccepted)
						}
						if !reopenedQuestion {
							self.emitResponseUsage(message.Model(), response, settleMeter())
						}
						if end != nil {
							return end
						}
						hasMoreToolCalls = true
						continue
					}
					toolCtx = context.WithValue(toolCtx, harnessReviewBatchKey{}, reviewed)
				}
				var batch []*HarnessPiMessage
				var err error
				if reopenedQuestion {
					batch, err = self.runTools(toolCtx, message, toolCalls, resume, turnCount, nil)
				} else {
					batch, err = self.runTools(toolCtx, message, toolCalls, resume, turnCount, settleMeter)
				}
				if err != nil {
					if errors.Is(err, errHarnessBackgrounded) {
						return &harnessRunEnd{stopReason: HarnessStopBackgrounded}
					}
					if !reopenedQuestion {
						self.emitResponseUsage(message.Model(), response, nil)
					}
					if ctx.Err() != nil {
						return self.aborted()
					}
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				results = batch
				*newMessages = append(*newMessages, results...)
				if !reopenedQuestion {
					self.emitResponseUsage(message.Model(), response, meter)
				}
				// an edit the turn's context_edit accepted, taken now its results are journaled (harness_context_edit.go)
				if err := self.applyContextEdit(ctx); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
			}
			self.emit(NewHarnessTurnEndEvent(message, results))
			self.hooks(func(hook HarnessTurnHook) { hook.TurnEnd(self) })
			self.countWorkPlanTurn()
			if err := self.harness.journal.TurnEnd(ctx, self.run.Id()); err != nil {
				self.harness.log.Warningf("[harness]the turn's entries did not leave: %v", err)
			}
			if end := self.checkProgress(ctx, reviews, meter); end != nil {
				return end
			}
			hasMoreToolCalls = 0 < len(toolCalls)
			if ctx.Err() != nil {
				return self.aborted()
			}
			if 0 < len(toolCalls) {
				self.observeDeadlineDrift(message, results)
				if err := self.checkFirstPass(ctx, message.Text()); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				if err := self.teacherHint(ctx, results, newMessages); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				reviews.observe(self)
				if end := self.checkLoop(ctx, reviews, message, results, newMessages); end != nil {
					return end
				}
			} else if message.StopReason() == HarnessPiStopLength && self.amplifier.continuations < self.harness.settings.AnswerContinuationCount {
				self.amplifier.continuations++
				if err := self.steerAmplifier(ctx, nil, "Your answer was cut at the output token limit. Continue exactly where you stopped.", newMessages); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				hasMoreToolCalls = true
			}
			if self.planning.required {
				if end := self.reviewPlan(ctx, !hasMoreToolCalls, newMessages); end != nil {
					return end
				}
				hasMoreToolCalls = true
			}
			if arrived, err := reviews.deliver(ctx, self, newMessages); err != nil {
				return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
			} else if arrived {
				hasMoreToolCalls = true
			}
			pending = self.takeSteering()
			if len(pending) > 0 {
				self.amplifier.calls = nil
				self.amplifier.firstLoop = nil
				self.amplifier.detections = 0
			}
			if !hasMoreToolCalls && len(pending) == 0 && self.delivery.laterActive != 0 {
				if err := self.finishLater(ctx, message.Text(), false); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				continue
			}
			if !hasMoreToolCalls && len(pending) == 0 {
				if err := self.checkFirstPass(ctx, message.Text()); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				retry, end := self.verifyAnswer(ctx, reviews, message, newMessages)
				if end != nil {
					return end
				}
				if !retry {
					self.finishMemory(ctx)
					if self.reviewer != nil && self.template == nil {
						self.reviewer.judged = true
					}
				}
				hasMoreToolCalls = retry
			}
		}
		pending = self.takeFollowUps()
		if len(pending) == 0 {
			item, err := self.nextLater(ctx)
			if err != nil {
				return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
			}
			if item != nil {
				pending = []*harnessQueued{item}
			}
		}
		if len(pending) == 0 {
			// the end-of-run check (harness_thread_check.go): a strong harness's one follow-up takes another turn
			if self.threadsEndCheck(ctx, newMessages) {
				// its answer needs a check, which no item takes from it
				self.followDelivery()
				continue
			}
			return &harnessRunEnd{stopReason: HarnessStopEnded}
		}
		reviews.close()
		reviews = newHarnessStepReviews(ctx, self.harness.settings.MentorConsultCount)
		self.run.startPrompt()
		// Only a new user prompt supplies new task text. A tool wake or
		// a job receipt cannot replace the task with its result.
		if prompts := harnessQueuedPrompts(pending); 0 < len(prompts) {
			// an agreed item goes on under the two checks held for the run, so it holds none of its own (§49.12)
			if self.reviewer == nil || self.delivery.laterActive == 0 {
				if err := self.beginDeliveryReview(ctx, strings.Join(prompts, "\n\n")); err != nil {
					return &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: err.Error()}
				}
			}
			self.pinReviewCheckout(ctx)
			if self.delivery.laterActive == 0 {
				// the items of the prompt before go on beside the follow-ups queued while the run worked
				for _, item := range pending {
					if item.isPrompt() && item.origin != nil && item.origin.Kind == HarnessOriginPerson {
						self.noteAsked(item.text, true)
					}
				}
				self.followDelivery()
			}
		} else {
			self.followDelivery()
		}
		self.progress = self.newProgress()
		self.startThreadCheck()
		followUp = true
		turnCount = 0
	}
}

// Why a run ended whose session's claim did, by the store's answer or by its term (harness_session_lease.go).
const harnessStopUnclaimed = "this device's claim on its session ran out, or another device took the session"

// The run's end on an abort. One that nobody asked for says why it came: the run's hold on its session is gone.
func (self *harnessAgent) aborted() *harnessRunEnd {
	if end := self.cardEnd(); end != nil {
		return end
	}
	end := &harnessRunEnd{stopReason: HarnessStopAborted, aborted: true}
	if !self.lease.open() {
		end.errorMessage = harnessStopUnclaimed
	}
	return end
}

// Calls each turn hook.
func (self *harnessAgent) hooks(call func(hook HarnessTurnHook)) {
	for _, hook := range self.harness.turnHooks {
		call(hook)
	}
}

// One block of the response as it streams.
type harnessStreamBlock struct {
	kind     string
	text     strings.Builder
	toolCall *HarnessPiToolCall
	closed   bool
	deferred bool
}

// The response as it streams: its blocks, its usage and its charge.
type harnessStream struct {
	responseEnd  chan struct{}
	waitingCalls sync.WaitGroup
	nextRead     int
	prefixClosed bool
	earlyReads   []*harnessEarlyRead
	agent        *harnessAgent
	receipt      *harnessTurnReceipt
	model        string
	provider     string
	label        ComputeLabel
	tier         ModelTier
	maxOutput    int64
	blocks       []*harnessStreamBlock
	toolIndexes  map[string]int
	usage        *HarnessPiUsage
	actualUsage  *InferUsage
	started      bool
	silent       bool
	// the id a remote path sent the call under, zero for any other's
	requestId Id
}

// The assistant message the blocks make so far, with stopReason.
func (self *harnessStream) message(stopReason string, errorMessage string) *HarnessPiMessage {
	return self.messageAt(stopReason, errorMessage, nil)
}

// Uses the captured terminal time when assembling an owned response. Live messages read their clock after building blocks.
func (self *harnessStream) messageAt(stopReason string, errorMessage string, capturedAt *time.Time) *HarnessPiMessage {
	content := []*HarnessPiBlock{}
	for _, block := range self.blocks {
		switch block.kind {
		case HarnessPiBlockText:
			content = append(content, NewHarnessPiTextBlock(block.text.String()))
		case HarnessPiBlockThinking:
			content = append(content, NewHarnessPiThinkingBlock(block.text.String()))
		case HarnessPiBlockToolCall:
			content = append(content, NewHarnessPiToolCallBlock(block.toolCall))
		}
	}
	if capturedAt == nil {
		now := self.agent.harness.clock.Now()
		capturedAt = &now
	}
	return NewHarnessPiAssistantMessage(&HarnessPiAssistant{
		Content:      content,
		Api:          HarnessPiApi,
		Provider:     self.provider,
		Model:        self.model,
		Usage:        self.usage,
		StopReason:   stopReason,
		TimestampMs:  capturedAt.UnixMilli(),
		ErrorMessage: errorMessage,
	})
}

// Emits message_start once, and for a model without a TEE its label.
func (self *harnessStream) start() {
	if self.started {
		return
	}
	self.started = true
	if !self.silent {
		start := NewHarnessMessageStartEvent(self.message(HarnessPiStopPending, ""))
		start.turnReceipt = self.receipt
		self.agent.emit(start)
		if self.label.Valid() && !self.label.Tee() {
			// no result will come for a model without a TEE, so its message shows its label alone (§7.6)
			self.agent.emit(NewHarnessAttestationEvent(self.model, self.label, nil))
		}
	}
}

// Emits one message_update.
func (self *harnessStream) update(nested *HarnessAssistantMessageEvent) {
	self.start()
	if !self.silent {
		self.agent.emit(NewHarnessMessageUpdateEvent(self.usage, nested))
	}
}

// Closes the open text or thinking block, emitting its end.
func (self *harnessStream) closeOpen() {
	if len(self.blocks) == 0 {
		return
	}
	index := len(self.blocks) - 1
	block := self.blocks[index]
	if block.closed || block.kind == HarnessPiBlockToolCall {
		return
	}
	block.closed = true
	endType := HarnessAssistantEventTextEnd
	if block.kind == HarnessPiBlockThinking {
		endType = HarnessAssistantEventThinkingEnd
	}
	self.update(&HarnessAssistantMessageEvent{Type: endType, ContentIndex: index, Content: block.text.String()})
}

// Appends a text or thinking delta, opening its block where the last is not one of its kind.
func (self *harnessStream) delta(kind string, text string) {
	index := len(self.blocks) - 1
	if index < 0 || self.blocks[index].kind != kind || self.blocks[index].closed {
		self.closeOpen()
		self.blocks = append(self.blocks, &harnessStreamBlock{kind: kind})
		index = len(self.blocks) - 1
		startType := HarnessAssistantEventTextStart
		if kind == HarnessPiBlockThinking {
			startType = HarnessAssistantEventThinkingStart
		}
		self.update(&HarnessAssistantMessageEvent{Type: startType, ContentIndex: index})
	}
	self.blocks[index].text.WriteString(text)
	deltaType := HarnessAssistantEventTextDelta
	if kind == HarnessPiBlockThinking {
		deltaType = HarnessAssistantEventThinkingDelta
	}
	self.update(&HarnessAssistantMessageEvent{Type: deltaType, ContentIndex: index, Delta: text})
}

// Takes one of the router's events.
func (self *harnessStream) take(event *InferEvent) {
	switch event.Kind {
	case InferEventStart:
		self.start()
	case InferEventText:
		self.delta(HarnessPiBlockText, event.Text)
	case InferEventReasoning:
		self.delta(HarnessPiBlockThinking, event.Text)
	case InferEventToolCallStart:
		// The id pairs deltas with the open block. Once that block ends,
		// a new start may reuse its id and needs a separate execution.
		if index, seen := self.toolIndexes[event.ToolCall.Id]; seen && !self.blocks[index].closed {
			return
		}
		self.closeOpen()
		toolCall := &HarnessPiToolCall{Id: event.ToolCall.Id, Name: event.ToolCall.Name}
		self.blocks = append(self.blocks, &harnessStreamBlock{kind: HarnessPiBlockToolCall, toolCall: toolCall})
		index := len(self.blocks) - 1
		self.toolIndexes[toolCall.Id] = index
		self.update(&HarnessAssistantMessageEvent{Type: HarnessAssistantEventToolCallStart, ContentIndex: index,
			Id: toolCall.Id, ToolName: toolCall.Name})
	case InferEventToolCallArgs:
		index, ok := self.toolIndexes[event.ToolCall.Id]
		if !ok {
			return
		}
		block := self.blocks[index]
		if block.closed {
			return
		}
		block.text.WriteString(event.ToolCall.Arguments)
		self.update(&HarnessAssistantMessageEvent{Type: HarnessAssistantEventToolCallDelta, ContentIndex: index,
			Delta: event.ToolCall.Arguments, workPayload: block.toolCall.Name == "" || harnessWorkToolName(block.toolCall.Name)})
	case InferEventToolCallEnd:
		index, ok := self.toolIndexes[event.ToolCall.Id]
		if !ok {
			self.closeOpen()
			self.blocks = append(self.blocks, &harnessStreamBlock{kind: HarnessPiBlockToolCall,
				toolCall: &HarnessPiToolCall{Id: event.ToolCall.Id}})
			index = len(self.blocks) - 1
			self.toolIndexes[event.ToolCall.Id] = index
		}
		block := self.blocks[index]
		if block.closed {
			return
		}
		if event.ToolCall.Name != "" {
			block.toolCall.Name = event.ToolCall.Name
		}
		arguments := event.ToolCall.Arguments
		if arguments == "" {
			arguments = block.text.String()
		}
		block.toolCall.Arguments = []byte(arguments)
		block.closed = true
		self.update(&HarnessAssistantMessageEvent{Type: HarnessAssistantEventToolCallEnd, ContentIndex: index,
			ToolCall: block.toolCall})
	case InferEventUsage:
		usage := event.Usage
		if usage == nil {
			return
		}
		self.usage = harnessPiUsageOf(usage)
		self.actualUsage = usage
	case InferEventAttestation:
		if !self.silent {
			holder := event.Attest.GetHolder()
			if holder == inferTeeAnonymous {
				holder = ""
			}
			self.agent.emit(NewHarnessAttestationEvent(self.model, self.label, event.Attest).withTier(self.tier, self.provider, holder))
		}
	}
}

// Whether the response was cut by its output limit, as its usage tells (InferUsage.CutByLength): the provider said so,
// or its output reached the request's maximum or, with none asked, the model's.
func (self *harnessStream) cutByLength() bool {
	return self.actualUsage.CutByLength(self.maxOutput)
}

// Chooses the Pi outcome of a finished response. The output limit takes precedence over running its tools.
func (self *harnessStream) finalStopReason(failure *InferError, aborted bool, hasTools bool) string {
	if failure != nil {
		if aborted {
			return HarnessPiStopAborted
		}
		return HarnessPiStopError
	}
	if self.cutByLength() {
		return HarnessPiStopLength
	}
	if hasTools {
		return HarnessPiStopToolUse
	}
	return HarnessPiStopStop
}

// A main turn's rendered request and the catalog selection used to prepare it.
type harnessTurnCall struct {
	request   *InferRequest
	selection *InferCatalogResolution
	receipt   *harnessTurnReceipt
}

// The native journal whose calls keep receipts, nil where the journal or the router is not the native one.
func (self *harnessAgent) receiptJournal() *harnessSessionJournal {
	journal, nativeJournal := self.harness.journal.(*harnessSessionJournal)
	router, nativeRouter := self.harness.router.(*harnessSidecarRouter)
	if runtime.GOARCH == "wasm" || !nativeRouter || router == nil || !nativeJournal || journal.recorder == nil ||
		journal.recorder.harness.Load() != self.harness || self.harness.observer == nil {
		return nil
	}
	return journal
}

// Renders one of the agent's own calls, with the receipt its signed model_call is written from, nil where the run keeps
// none.
func (self *harnessAgent) renderReceipted(ctx context.Context, args *HarnessRenderArgs, advisory bool) (*InferRequest, *harnessTurnReceipt, error) {
	journal := self.receiptJournal()
	if journal == nil {
		request, err := self.harness.journal.Render(ctx, args)
		return request, nil, err
	}
	receipt := &harnessTurnReceipt{journal: journal, runId: args.RunId, agentId: self.id, advisory: advisory}
	request, err := journal.renderTurn(ctx, args, receipt)
	return request, receipt, err
}

// Resolves the current model and renders one request from the turn's journaled context.
func (self *harnessAgent) prepareTurnCall(ctx context.Context) (*harnessTurnCall, *InferError, error) {
	if err := self.deliverFileNotices(ctx); err != nil {
		return nil, nil, err
	}
	model := self.currentModel()
	resolution, err := self.harness.turnModelEntry(ctx, model)
	if err != nil {
		return nil, harnessModelUnresolved(model, err), nil
	}
	// the tools tools_load declared and accepted, rechecked and declared for this turn (harness_tools_load_run.go)
	if err := self.admitToolsLoad(ctx, resolution); err != nil {
		return nil, nil, err
	}
	systemNodeId, leafNodeId := func() (string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.systemNodeId, self.leafNodeId
	}()
	runId, agentId := self.run.Id(), self.id
	var budget *InferBudgetRef
	if self.spec.Budget != nil {
		budget = &InferBudgetRef{Kind: InferBudgetHarness, Id: self.spec.Budget.Id}
	}
	args := &HarnessRenderArgs{RunId: runId, InputNodeId: leafNodeId,
		SystemNodeId: systemNodeId, Model: model, AgentId: &agentId, Budget: budget}
	_, nativeJournal := self.harness.journal.(*harnessSessionJournal)
	request, receipt, err := self.renderReceipted(ctx, args, false)
	if err != nil {
		return nil, nil, fmt.Errorf("the context did not render, so nothing was sent: %w", err)
	}
	if !nativeJournal {
		// Injected journals can return a request independently of the render parameters.
		request.Model = model
		request.Budget = budget
	}
	if err := self.applyRefinement(request); err != nil {
		return nil, nil, err
	}
	if err := self.checkLoadedToolsRendered(request); err != nil {
		return nil, nil, err
	}
	if refused := self.checkRenderedToolBudget(resolution, request); refused != nil {
		return nil, refused, nil
	}
	// the run's affinity, so a retry goes where the call before it went, and the tools it may call where the head
	// lists more (harness_cache_affinity.go). The effort stays in the model's name, measured or not: a field the render
	// did not hash would part the request from its receipt, and the record would lose the call (§24.6)
	self.bindRequest(request)
	deferred := self.deferLoadedTools(request, resolution)
	self.stateLock.Lock()
	self.toolsLoad.deferred = deferred
	self.stateLock.Unlock()
	return &harnessTurnCall{request: request, selection: resolution, receipt: receipt}, nil, nil
}

// One call: the request rendered from the journal, sent through the router, its stream turned into Pi's events; the
// message journaled before message_end. Answers the message, or the router's error with what streamed so far, or a
// fatal error where the journal or the renderer failed, which no retry cures: nothing that would carry an unjournaled
// context is sent, and the run ends.
func (self *harnessAgent) callOnce(ctx context.Context) (*HarnessPiMessage, *InferError, error) {
	return self.call(ctx, true)
}

// callOnce, taking a pending model change first only where applyPending: a retry of a call whose selection changed
// before admission stays on its model, and a later change waits for the next call.
func (self *harnessAgent) call(ctx context.Context, applyPending bool) (*HarnessPiMessage, *InferError, error) {
	if err := self.lease.work(ctx); err != nil {
		return nil, nil, err
	}
	if applyPending {
		if err := self.applyPendingModel(ctx); err != nil {
			refused := &InferError{}
			if errors.As(err, &refused) {
				return nil, refused, nil
			}
			return nil, nil, err
		}
	}
	var beside *inferCacheLead
	if self.ahead != nil {
		// a summary prepared beside this call goes at its first token, or at its end where it has none
		beside = self.ahead.call
		defer beside.release()
	}
	prepared, refused, fatal := self.prepareTurnCall(ctx)
	if refused != nil || fatal != nil {
		return nil, refused, fatal
	}
	request, resolution, receipt := prepared.request, prepared.selection, prepared.receipt
	request.cacheLead = beside
	self.stateLock.Lock()
	self.clearCacheHeadWithLock()
	self.stateLock.Unlock()
	answered := self.openAnswer()
	defer answered()
	ctx, engine, err := self.engineLease(ctx, resolution)
	if err != nil {
		return nil, nil, err
	}
	defer engine.completed(false)
	if engine == nil {
		// the device has nothing of its own to do for this call
		defer self.helpWhileWaiting(ctx)()
	}
	var lastToken time.Time
	// the run's budget admits the call's worst case before anything is sent (harness_run_budget.go)
	hold, refused := self.admitRunBudget(resolution)
	if refused != nil {
		return nil, refused, nil
	}
	// the tools this request offers, in the strength its context was rendered in, admit the answer's tool calls
	// (harness_tool_schema.go)
	toolAdmission := newHarnessToolAdmission(request, self.contextStrength())
	var observed *inferDispatchedCall
	if receipt != nil {
		observed = &receipt.dispatched
	}
	model := request.Model
	maxOutput := int64(request.MaxOutput)
	if maxOutput == 0 {
		maxOutput = resolution.Entry.MaxOutput
	}
	stream := &harnessStream{agent: self, receipt: receipt, model: model, provider: resolution.Entry.Provider, label: resolution.Entry.Label,
		tier: resolution.Entry.modelTier(), maxOutput: maxOutput, toolIndexes: map[string]int{}}
	// Until ownership passes to runTools, failed calls must join and record reads they started.
	defer func() { self.dropEarlyReads(ctx, stream.earlyReads) }()
	var failure *InferError
	// the bytes the call sends, which its cache miss label compares with the last call's (harness_cache_miss.go)
	watchedCtx, cacheBody := harnessWatchCacheBody(ctx)
	receive := func(event *InferEvent) {
		if engine != nil && (event.Kind == InferEventText || event.Kind == InferEventReasoning ||
			event.Kind == InferEventToolCallStart || event.Kind == InferEventToolCallArgs) {
			at := self.harness.clock.Now()
			if lastToken.IsZero() {
				engine.firstToken(at)
			}
			lastToken = at
		}
		switch event.Kind {
		case InferEventEnd:
			if receipt != nil {
				receipt.ended = true
			}
		case InferEventError:
			failure = event.Error
			if failure == nil {
				failure = newInferError(InferErrorEngineFailed, "the call failed")
			}
		default:
			if event.Kind == InferEventAttestation && receipt != nil {
				receipt.attestation = event.Attest
			}
			if event.requestId != (Id{}) {
				stream.requestId = event.requestId
				if receipt != nil {
					receipt.requestId = event.requestId
				}
			}
			stream.take(event)
			if event.Kind == InferEventToolCallEnd && failure == nil {
				readCtx := context.WithValue(ctx, harnessTeacherPackKey{}, toolAdmission.taught)
				stream.startReadyReads(readCtx, toolAdmission)
				stream.waitForResponseEnd(ctx)
			}
		}
	}
	var move string
	var callErr error
	if route := self.turnRoute(ctx, request, resolution); route != nil {
		winner, first, err := route.choose(ctx, hold)
		if err != nil {
			return nil, inferErrorOf(err), nil
		}
		defer winner.cancel()
		hold, cacheBody = winner.hold, winner.cacheBody
		warm := winner.observed.warmHead
		winner.observed.warmHead = nil
		if observed != nil {
			*observed = winner.observed
		}
		move = route.notice(winner)
		if winner.hedge || winner.selection.Name != resolution.Name {
			resolution = winner.selection
			model = resolution.Name
			stream.model, stream.provider, stream.label = model, resolution.Entry.Provider, resolution.Entry.Label
		}
		toolAdmission.taught = self.taughtPack(resolution)
		winner.relay(ctx, self, first, receive)
		if failure == nil && ctx.Err() == nil {
			self.keepCacheHead(warm, stream.actualUsage)
		}
		answered()
		if winner.hedge {
			self.noteHedge(stream.actualUsage, false)
		}
	} else {
		toolAdmission.taught = self.taughtPack(resolution)
		harnessPriorityWorker(engine.priority(), func() {
			callErr = self.inferWithObservedWork(watchedCtx, request, resolution, "working on a turn", "K-6", receive, observed)
		})
	}
	if failure == nil && callErr == nil {
		engine.generated(stream.actualUsage, lastToken)
	}
	engine.completed(false)
	if stream.responseEnd != nil {
		close(stream.responseEnd)
		stream.waitingCalls.Wait()
	}
	if err := callErr; err != nil {
		hold.release()
		return nil, inferErrorOf(err), nil
	}
	hold.end(stream.actualUsage, failure, stream.started)
	self.labelCacheMiss(cacheBody, stream.actualUsage)
	if receipt != nil && stream.actualUsage != nil {
		usage := *stream.actualUsage
		receipt.usage = &usage
	}
	response := &harnessResponseUsage{Call: stream.actualUsage, ContextWindow: uint64(max(resolution.Entry.ContextWindow, 0)),
		Billing: harnessMeterBilling(resolution.Entry)}
	if resolution.Entry.Kind == InferCatalogKindPlan && stream.actualUsage != nil {
		response.Plan = resolution.Entry.Provider
	}
	if budget := resolution.Entry.Amplifiers.WorkingBudget; budget > 0 {
		response.ContextWindow = uint64(budget)
	}
	response.RunNanoUsd = self.countUsage(response.Call, failure == nil)
	if failure == nil {
		response.ProviderMove = move
	}
	self.stateLock.Lock()
	response.Hedges, response.HedgeNanoUsd = self.meter.hedges, self.meter.hedgeNanoUsd
	self.stateLock.Unlock()
	hasTools := len(stream.toolIndexes) != 0
	if failure != nil || !hasTools {
		var meter *HarnessTurnMeter
		if failure == nil && 0 < len(self.amplifier.parallel) {
			// no tool turn follows to show the prompt's attempts and their costs on the meter
			meter = self.settleMeter(ctx, response, self.lastTurn)
		}
		self.emitResponseUsage(model, response, meter)
	}
	stream.closeOpen()
	if failure != nil {
		stopReason := stream.finalStopReason(failure, failure.Code == InferErrorCanceled && ctx.Err() != nil, hasTools)
		partial := stream.message(stopReason, failure.Error())
		partial.object.set(harnessResponseUsageMember, response)
		if receipt != nil {
			receipt.cut = true
		}
		// the failed call's partial output is kept beside the leaf, off the context's path, and is what its signed call
		// names as written (§6.8)
		self.journalAside(partial, receipt)
		if stream.started {
			self.emitCallEnd(partial, resolution.Entry.Kind, receipt, stream.requestId)
		} else if receipt != nil && stream.actualUsage != nil {
			receipt.journal.recorder.abandonTurnReceipt(receipt)
		}
		return nil, failure, nil
	}
	stopReason := stream.finalStopReason(nil, false, hasTools)
	stream.start()
	message := stream.message(stopReason, "")
	if !hasTools {
		response.Parallel = self.parallelMeter(self.harness.clock.Now())
	}
	message.object.set(harnessResponseUsageMember, response)
	if resolution.Entry.Kind.personal() && stream.actualUsage != nil && stream.actualUsage.planReasoning != nil {
		message.object.set(harnessPlanReasoningMember, stream.actualUsage.planReasoning)
	}
	asksPerson := slices.ContainsFunc(message.ToolCalls(), func(call *HarnessPiToolCall) bool { return call.Name == HarnessToolAskPerson })
	if asksPerson {
		message.object.set(harnessQuestionPromptIdMember, self.questionPrompt.Entry.Key)
	}
	journalCtx := ctx
	if receipt != nil {
		journalCtx = context.WithValue(ctx, harnessTurnAppendKey{}, receipt)
	}
	self.amplifier.turn = self.turnPoint()
	self.amplifier.policy = resolution.Entry.Amplifiers
	self.amplifier.effort = resolution.Effort
	entry, err := self.journalMessage(journalCtx, message, false, "")
	if err != nil {
		if hasTools {
			self.emitResponseUsage(model, response, nil)
		}
		if receipt != nil {
			receipt.journal.recorder.abandonTurnReceipt(receipt)
		}
		return nil, nil, err
	}
	if receipt != nil && (receipt.output != nil || receipt.outputWaits) && (entry != receipt.outputEntry || entry.Id() != receipt.outputKey) {
		receipt.output, receipt.outputWaits = nil, false
		receipt.context.OutputNodeIds = nil
	}
	self.emitCallEnd(message, resolution.Entry.Kind, receipt, stream.requestId)
	if asksPerson {
		message.object.set(harnessQuestionTurnIdMember, entry.Id())
	}
	message.toolAdmission = toolAdmission
	message.earlyReads, stream.earlyReads = stream.earlyReads, nil
	return message, nil, nil
}

// Gives the recorder the local route the completed call was admitted to, and the id a remote one was sent under.
func (self *harnessAgent) emitCallEnd(message *HarnessPiMessage, kind InferCatalogKind, receipt *harnessTurnReceipt, requestId Id) {
	event := NewHarnessMessageEndEvent(message)
	event.turnReceipt, event.callRequestId = receipt, requestId
	if _, err := self.harness.publishEvent(self.id, event, nil, kind == InferCatalogKindLocal); err != nil {
		self.harness.log.Warningf("[harness]an event did not emit: %v", err)
	}
}

// Journals a failed call's partial message beside the leaf, leaving the leaf where it was.
func (self *harnessAgent) journalAside(message *HarnessPiMessage, receipt *harnessTurnReceipt) {
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), message)
	marks, err := self.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	node := &HarnessJournalNode{names: self.workspaceNames(), session: self.cardName(), RunId: self.run.Id(), AgentId: self.id, Entry: entry, Tainted: self.run.Tainted(), Marks: marks}
	// a stopped call's context has ended, and its output is kept all the same
	ctx := context.Background()
	if receipt != nil {
		ctx = context.WithValue(ctx, harnessTurnAppendKey{}, receipt)
	}
	if err := self.appendNode(ctx, node); err != nil {
		self.harness.log.Warningf("[harness]a failed call's output did not journal: %v", err)
	}
}

// The response of one turn: the call, its retries, compaction and the failure choice (harness_failure.go). Answers the
// message, or the run's end where the turn cannot go on.
func (self *harnessAgent) respond(ctx context.Context) (*HarnessPiMessage, *harnessRunEnd) {
	for {
		err := self.compactIfDue(ctx)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, self.aborted()
		}
		if lost := inferMaybeChargedOf(err); lost != nil {
			again, end := self.failureChoice(ctx, lost)
			if end != nil {
				return nil, end
			}
			if again {
				self.lostSummary = nil
			}
			continue
		}
		if harnessLeftLocalCall(err) {
			return nil, &harnessRunEnd{stopReason: HarnessStopBackgrounded}
		}
		return nil, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: fmt.Sprintf("compaction failed: %v", err)}
	}
	return self.callWithRecovery(ctx)
}
