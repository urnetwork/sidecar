//go:build !ios_extension && !sidecar_http

// A turn's tool calls (DESIGN-COMPUTE §7.4's Tools and Length stop rows, Pi's executeToolCalls, §34.6's keys, D-PAR-4):
// a batch runs at once, except calls whose keys conflict, the same key or nested ones where at least one writes, which
// run in call order (harness_tool_keys.go), each such wait a wait of cause key (K-19) through Harness.Wait; a batch
// holding a call whose effect is the turn's own (harnessToolTurnWide) runs in call order as Pi's sequential tools did;
// tool_execution_start in call order, each end as its call settles; the results journaled and emitted in call order.
// A response cut by length fails every tool call it carries, none run, since their arguments may be truncated.
//
// Each model call first passes the tools and schemas its turn offered (DESIGN-COMPUTE §31.5, harness_tool_schema.go). Its
// arguments are read by its tool's schema (harness_tool_reading.go), and what follows has them as they were read.
// A call to a tool the turn did not offer, or with arguments that do not fit, never reaches the mutation queue, the
// tool's tier, its approvals or the outward gate, and answers the model with an error of at most
// HarnessSettings.ToolRefusalByteCount bytes naming the valid choices. Each call admitted runs through
// harnessRunToolCall (harness_tool.go): its profile, its tier and an O call's before-hook, and an untrusted result's
// taint before it returns. A built-in tool's keep: false details are held in memory only: the event carries them, the
// journal never does (§24.9). An ordinary read's details past what a session entry holds go the same way. A call past
// HarnessSettings.ToolCallSlowAfter calls the turn hooks' ToolCallSlow. The native status hook also tracks when each
// call waits on an approval, so a slow timer does not turn Waiting back into Working. On a phone no call starts while
// the app is in the background: the batch pauses at the call boundary, and Resume runs what is left.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// What one call came to.
type harnessCallResult struct {
	// Only a successfully marked native result has this execution witness.
	taintJob    *harnessJob
	files       *fileCallActivity
	readResult  bool
	resumeError error
	readback    harnessReadback
	writtenPath string
	readSo      []string
	note        string
	// The file a refused write or edit would have left unparseable, empty for any other result, and the digest of the one
	// that stands there instead, empty for none.
	unparsedPath string
	unparsedOver string
	// Typed invocation that produced the completed result, absent on a job receipt.
	executed *HarnessPiToolCall
	// A command of the bash tool's started, though the call failed or was stopped after that.
	commandStarted bool
	// A command's actual built-in for retention, redaction and billing.
	commandTool string
	toolCall    *HarnessPiToolCall
	text        string
	details     json.RawMessage
	keep        bool
	isError     bool
	// no result: the call runs on as a job, waits for a person, or was cut off by a restart (harness_act_mark.go)
	isReceipt bool
	// the other calls whose results it holds, a job tool's
	resultOf   []string
	untrusted  bool
	durationMs *int64
	// whether the tool is built into sidecar, whose keep: false the record honors (§24.9)
	builtIn bool
	// why the call never reached its tool, HarnessRefusedCallTool or HarnessRefusedCallArguments, empty where it did
	refused string
	// Its file has no place that it could be written to, so nobody was asked about it.
	isUnplaced bool
	// Another way to what it was to do, "" for none that is known (harness_refused_again.go).
	way string
	// The one member that a call refused for its arguments is right without (harness_repeat.go).
	leaveOut string
	// the tool's record stub, SRCH's web search stub, which the journal keeps for a built-in's keep: false result
	searchStub []byte
	// Live notices from this Harness's own Calendar Add.
	calendarProposals *calendarProposalProjection
	// Whether context_edit may replace the result: ordinary only for an R or W call that presented nothing to the
	// gate, as the call observed it; unknown, and so protected, otherwise (harness_context_edit.go).
	authority harnessContextEditAuthority
}

// The tool result message of a settled call; its details left out where they are not to be kept.
func (self *harnessCallResult) message(timestampMs int64, withDetails bool) *HarnessPiMessage {
	details := self.details
	if !withDetails || !self.keep {
		details = nil
	}
	message := NewHarnessPiToolResultMessage(self.toolCall.Id, self.toolCall.Name,
		[]*HarnessPiBlock{NewHarnessPiTextBlock(self.text)}, details, self.isError, timestampMs)
	if self.isReceipt {
		message.object.set(harnessReceiptMember, true)
	}
	note := self.toolCall.reading.with(self.readSo).Note()
	if note != "" && self.note != "" {
		note += "\n[sidecar] "
	}
	if note += self.note; note != "" && self.refused == "" {
		message.object.set(harnessCallReadMember, note)
	}
	harnessStampResultOf(message, self.resultOf)
	return message
}

// Whether err refused the entry of an ordinary read for its size, which its details are part of. The model reads the
// text alone, so the entry can go without them. Any other result's details may be a receipt the run reads back.
func (self *harnessCallResult) detailsPastCap(err error) bool {
	var past *sessionItemCapError
	return self.readResult && self.keep && 0 < len(self.details) && errors.As(err, &past)
}

// The payload a tool_execution_end carries.
func (self *harnessCallResult) payload() *HarnessToolResultPayload {
	return &HarnessToolResultPayload{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(self.text)}, Details: self.details}
}

// Changes in a native call's execution, keyed by the actual call object rather than a model-supplied ID.
type harnessToolActivity uint8

const (
	harnessToolStarted harnessToolActivity = iota
	harnessToolWaiting
	harnessToolResumed
	harnessToolSlow
	harnessToolFinished
)

// A private turn-hook extension that distinguishes a tool doing work from an active approval wait.
type harnessToolActivityHook interface {
	toolActivity(agent HarnessAgent, call *HarnessCall, activity harnessToolActivity)
}

// Sends the native lifetime to the status hook while preserving the existing slow callback for other hooks.
func (self *harnessAgent) toolActivity(call *HarnessCall, activity harnessToolActivity) {
	self.hooks(func(hook HarnessTurnHook) {
		if nativeHook, ok := hook.(harnessToolActivityHook); ok {
			nativeHook.toolActivity(self, call, activity)
		} else if activity == harnessToolSlow {
			hook.ToolCallSlow(self, call.ToolCallId(), call.ToolName())
		}
	})
}

// A built-in the Harness itself calls for an agent whose set does not declare it, such as the git that saves a weak
// child's branch. No model call's context carries one.
type harnessOwnTool struct {
	tool HarnessTool
	spec *HarnessToolSpec
}

// The context key of a *harnessOwnTool.
type harnessOwnToolKey struct{}

// Runs one call: the tool found in the agent's set, the call built, the hooks told if it runs long.
func (self *harnessAgent) invokeCall(ctx context.Context, run *HarnessRun, toolCall *HarnessPiToolCall, args []byte, job *harnessJob) *harnessCallResult {
	result := &harnessCallResult{toolCall: toolCall, keep: true}
	if err := self.lease.work(ctx); err != nil {
		result.text = err.Error()
		result.isError = true
		return result
	}
	tool, spec, ok := self.toolSet.tool(toolCall.Name)
	if own, given := ctx.Value(harnessOwnToolKey{}).(*harnessOwnTool); !ok && given && own.spec.Name == toolCall.Name {
		tool, spec, ok = own.tool, own.spec, true
	}
	if !ok {
		result.text = fmt.Sprintf("Tool %s not found", toolCall.Name)
		result.isError = true
		return result
	}
	result.builtIn = spec.BuiltIn
	var command *harnessUrInvocation
	if toolCall.Name == harnessToolUr {
		resolved, err := self.urInvocation(ctx, spec, args)
		if err != nil {
			result.text = harnessQuoteOwnLines(harnessBoundToolRefusal(err.Error(), self.harness.settings.ToolRefusalByteCount))
			result.isError = true
			return result
		}
		command = resolved
		tool, spec, args = resolved.tool, resolved.spec, resolved.args
		result.commandTool = spec.Name
	}
	placed, err := self.placeWrite(ctx, run, toolCall, tool, args)
	if err != nil {
		result.isUnplaced, result.way = true, harnessAnotherWay(toolCall, err)
		result.text = harnessQuoteOwnLines(harnessBoundToolRefusal(err.Error(), self.harness.settings.ToolRefusalByteCount))
		result.isError = true
		return result
	}
	if placed != nil {
		tool, spec, args = placed.tool, placed.spec, placed.args
	}
	resolvedCall := *toolCall
	resolvedCall.Name, resolvedCall.Arguments, resolvedCall.reading = spec.Name, args, nil
	call := self.newLoopCall(run, &resolvedCall)
	call.edited, call.leftNumbers = placed.edited(), placed.leftNumbers()
	if call.ToolName() == HarnessToolSkillRead {
		call.taught, _ = ctx.Value(harnessTeacherPackKey{}).(HarnessTeacherPack)
	}
	if self.laterCall(tool, args) {
		if job != nil {
			job.later = true
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		call.timer = self.watchLater(cancel)
		defer call.timer.close()
		if !call.timer.available() {
			result.isError, result.text = true, "Later work stopped at the deadline."
			return result
		}
	}
	if batch, ok := ctx.Value(harnessReviewBatchKey{}).(harnessReviewBatch); ok {
		call.reviewRequired = true
		call.review = batch[toolCall.Id]
	}
	// The native plan report writes only to the staged copy of this run.
	// Keep ordinary writes and item changes blocked until Go.
	if work, ok := tool.(*harnessWorkTool); ok && spec.BuiltIn && work.name == AgentToolWorkPlan && run != self.run {
		call.planFirst = false
	}
	defer self.harness.parked.release(call)
	call.job = job
	call.approvalWait = func(waiting bool) {
		if waiting {
			self.toolActivity(call, harnessToolWaiting)
		} else {
			self.toolActivity(call, harnessToolResumed)
		}
	}
	self.toolActivity(call, harnessToolStarted)
	defer self.toolActivity(call, harnessToolFinished)
	stopSlow := self.harness.clock.AfterFunc(self.harness.settings.ToolCallSlowAfter, func() {
		self.toolActivity(call, harnessToolSlow)
	})
	started := self.harness.clock.Now()
	update := func(partial *HarnessToolUpdate) {
		if job != nil {
			job.update(partial.Text)
		}
		self.emit(harnessUrCard(NewHarnessToolExecutionUpdateEvent(toolCall.Id, toolCall.Name, toolCall.Arguments,
			&HarnessToolResultPayload{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(partial.Text)}, Details: partial.Details}), toolCall, result.commandTool))
	}
	ran, err := harnessRunToolCall(ctx, call, spec, tool, args, update)
	if err == nil && command != nil && command.model != "" {
		err = command.selectModel(ran.result)
	}
	stopSlow()
	durationMs := self.harness.clock.Now().Sub(started).Milliseconds()
	result.durationMs = &durationMs
	result.authority = harnessContextEditAuthorityOf(call)
	result.readResult = err == nil && call.tier == HarnessToolTierRead && result.authority == harnessContextEditOrdinary
	if stopped := (*harnessShellParked)(nil); errors.As(err, &stopped) {
		// a script ended at a command that waits: the command parks, and not the script, which would do its work twice
		answer := self.harness.parked.park(self, stopped.call, stopped.spec, stopped.tool, stopped.toolCall, stopped.parked)
		run.registerRead(stopped.text)
		result.text = answer.first + stopped.text + answer.text
		result.details = answer.details
		result.isReceipt = true
		result.untrusted = run.Tainted()
		return result
	}
	if parked := (*harnessParkedError)(nil); errors.As(err, &parked) {
		// §34.6: the call answers at once, and its result comes as a message once the person decides
		answer := self.harness.parked.park(self, call, spec, tool, &resolvedCall, parked)
		result.text = answer.first + answer.text
		result.details = answer.details
		result.isReceipt = true
		return result
	}
	result.commandStarted = call.commandStarted.Load()
	if err != nil {
		result.text, result.way = harnessQuoteOwnLines(err.Error()), harnessAnotherWay(toolCall, err)
		result.details = harnessNeedDetailsOf(err)
		result.isError = true
		result.noteUnparsed(err)
		return result
	}
	result.taintJob = ran.taintJob
	result.files = ran.files
	result.readback = call.readback
	result.writtenPath = ran.result.writtenPath
	result.readSo = append(placed.read(), ran.result.readSo...)
	ran.result.Details = placed.shown(ran.result.Details)
	result.resultOf = ran.result.resultOf
	result.executed = &resolvedCall
	if placed != nil && ran.result.answerKind == "" {
		ran.result.answerKind = harnessAnswerChange
	}
	ran.result.tellChange(resolvedCall.Name)
	result.text = self.answerText(ctx, call, ran.result)
	result.details = ran.result.Details
	result.note = ran.result.note
	result.keep = ran.keep
	result.untrusted = ran.result.Trust == HarnessToolUntrusted
	result.searchStub = ran.result.SearchStub
	result.calendarProposals = self.bindCalendarProposals(tool, result, ran.result.calendarProposals)
	return result
}

// The call the loop builds for one model call: its run, agent, profile and workspace, its tool's events emitted as the
// agent's, a ui_request asked of the run, and parked where the person decides, while parking is on (harness_wait_park.go).
func (self *harnessAgent) newLoopCall(run *HarnessRun, toolCall *HarnessPiToolCall) *HarnessCall {
	call := NewHarnessCall(&HarnessCallArgs{
		Run:        run,
		AgentName:  self.cardName(),
		Profile:    self.profile,
		ToolCallId: toolCall.Id,
		ToolName:   toolCall.Name,
		Emit: func(event *HarnessEvent) error {
			if event != nil {
				event = event.Clone()
				if harnessToolEventHasAccounting(event) {
					return fmt.Errorf("%w: usage is emitted by the Harness", ErrHarnessEventInvalid)
				}
			}
			return self.harness.Emit(self.id, event)
		},
		Ask: func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
			return self.harness.ui.Ask(ctx, self.run.Id(), self.id, request)
		},
		Attached: func() bool {
			return self.harness.ui.Attached(self.run.Id())
		},
		Workspace: self.checkingWorkspace(),
	})
	// Capture the current planning requirement and enclave checkout even
	// when remaking a parked call while a person reviews the plan.
	strong := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		call.planFirst = self.planning.required
		call.enclaveDir = self.enclaveDir
		return self.strength.effective() != HarnessStrengthWeak
	}()
	call.guidance = &self.guidance
	call.guidanceBytes = self.harness.settings.RepositoryGuidanceByteCount
	call.guidanceSkillCount = self.harness.settings.RepositorySkillCount
	call.parseGates = self.controls.ParseGates.enabled(strong)
	call.commandSyntax = self.controls.CommandSyntax.enabled(strong)
	call.agent = self
	call.work = self.currentWork()
	call.parkable = func() bool {
		return self.harness.approvals != nil && self.harness.parked.reserve(call)
	}
	return call
}

// Refuses a model call before it can affect scheduling or ask a tool for its tier. The offered schema reads and checks
// the arguments, while the current set still governs whether the tool may execute. The reading is left beside the call,
// where everything that judges, asks for or runs it takes it.
func (self *harnessAgent) modelToolRefusal(ctx context.Context, admission *harnessToolAdmission, call *HarnessPiToolCall) *harnessCallResult {
	limit := self.harness.settings.ToolRefusalByteCount
	if self.run != nil && self.run.schedule != nil && !slices.Contains(self.spec.Tools, call.Name) {
		return &harnessCallResult{toolCall: call, text: "This tool is outside the approved schedule.", keep: true, isError: true, refused: HarnessRefusedCallTool}
	}
	tool, spec, allowed := self.toolSet.tool(call.Name)
	if admission != nil && allowed {
		if schema, offered := admission.schemas[call.Name]; offered {
			reading := harnessReadCall(schema, tool, spec, call, limit)
			leaveOut := ""
			if reading.Refusal() != "" {
				leaveOut = harnessLeaveOut(schema, tool, spec, call, limit)
			}
			self.readPlace(ctx, reading)
			call.reading = reading
			issue := reading.Refusal()
			if issue == "" {
				return nil
			}
			if spec.Name == HarnessToolAskPerson && !harnessWithdraws(call.Arguments) {
				issue = harnessQuestionNotAsked + ". " + issue
			}
			return &harnessCallResult{toolCall: call, text: harnessBoundToolRefusal(issue, limit), keep: true, isError: true, builtIn: spec.BuiltIn,
				refused: HarnessRefusedCallArguments, leaveOut: leaveOut}
		}
	}
	issue := self.modelToolChoices(ctx, admission, call.Name)
	return &harnessCallResult{toolCall: call, text: harnessBoundToolRefusal(issue, limit), keep: true, isError: true, refused: HarnessRefusedCallTool}
}

// Names only tools from the registry and the current offered set. Weak can suggest loading a known tool when
// tools_load is offered and the agent's ceiling, profile and feature availability permit the requested tool.
func (self *harnessAgent) modelToolChoices(ctx context.Context, admission *harnessToolAdmission, requested string) string {
	if admission == nil {
		return "This turn has no available tools."
	}
	if admission.strength == HarnessStrengthWeak && admission.schemas["tools_load"] != nil {
		if hint := self.urHint(ctx, requested); hint != "" {
			return hint
		}
		_, _, canLoad := self.toolSet.tool("tools_load")
		if _, declared := admission.schemas[requested]; canLoad && !declared &&
			(len(self.spec.Tools) == 0 || slices.Contains(self.spec.Tools, requested)) {
			if tool, spec, ok := self.harness.tools.Tool(requested, self.profile); ok {
				if available, dynamic := tool.(HarnessToolAvailable); !dynamic || available.Available(ctx) {
					return "Use tools_load to load " + strconv.Quote(spec.Name) + " before calling it."
				}
			}
		}
	}
	choices := make([]string, 0, len(admission.names))
	for _, name := range admission.names {
		if _, spec, ok := self.toolSet.tool(name); ok && admission.schemas[name] != nil {
			choices = append(choices, strconv.Quote(spec.Name))
		}
	}
	if len(choices) == 0 {
		return "This turn has no available tools."
	}
	return harnessToolChoicesRefusal("That tool is unavailable. Available tools: ", choices, self.harness.settings.ToolRefusalByteCount)
}

// Whether any call of the batch is a call whose effect is the turn's own (harnessToolTurnWide), so the batch runs in
// call order.
func (self *harnessAgent) batchTurnWide(toolCalls []*HarnessPiToolCall, refusals []*harnessCallResult) bool {
	for index, toolCall := range toolCalls {
		if refusals[index] != nil {
			continue
		}
		if tool, _, ok := self.toolSet.tool(toolCall.Name); ok && harnessToolTurnWide(tool) {
			return true
		}
	}
	return false
}

// The keys of each call the batch admitted, nil for a refused call, which touches nothing.
func (self *harnessAgent) batchKeys(ctx context.Context, toolCalls []*HarnessPiToolCall, refusals []*harnessCallResult) [][]HarnessToolKey {
	keys := make([][]HarnessToolKey, len(toolCalls))
	for index, toolCall := range toolCalls {
		if refusals[index] != nil {
			continue
		}
		tool, spec, ok := self.toolSet.tool(toolCall.Name)
		if !ok {
			continue
		}
		args, _, err := harnessJobArguments(toolCall)
		if err == nil {
			keys[index] = self.commandKeys(ctx, tool, spec, args)
		} else {
			refusals[index] = &harnessCallResult{toolCall: toolCall, text: errHarnessAgentArguments.Error(), isError: true, keep: true, refused: HarnessRefusedCallArguments}
		}
	}
	return keys
}

// A batch made entirely of unknown effects has no independent work. Run it
// one item at a time so a phone can pause at each item boundary.
func harnessAllExclusive(keys [][]HarnessToolKey) bool {
	for _, held := range keys {
		if !slices.ContainsFunc(held, func(key HarnessToolKey) bool { return key.Kind == string(harnessKeyEvery) && key.Writes }) {
			return false
		}
	}
	return len(keys) > 0
}

// Even a serial turn shares keys with an action resuming after approval.
// A nil result means the key came free while the app was in the background.
func (self *harnessAgent) runSerialCall(ctx context.Context, call *HarnessPiToolCall, keys []HarnessToolKey) *harnessCallResult {
	claim := self.workspaceRef.keyQueue.reserveCall(self.id, keys, call.Id)
	release := func() { self.workspaceRef.keyQueue.release(claim) }
	if err := claim.acquire(ctx, self); err != nil {
		release()
		return &harnessCallResult{toolCall: call, text: err.Error(), isError: true, keep: true}
	}
	if !self.foreground() {
		release()
		return nil
	}
	return self.runClaimedCall(harnessKeyClaimContext(ctx, claim), self.run, call, release)
}

// Runs a turn's tool calls as the file header says, answering their results in call order. A pause keeps both
// the journaled prefix and any later calls that settled ahead of an unfinished one.
// Return errHarnessBackgrounded at an item boundary with the prompt's turn count intact.
func (self *harnessAgent) runTools(ctx context.Context, message *HarnessPiMessage, toolCalls []*HarnessPiToolCall,
	resume *harnessPause, turnCount int, settleMeter func() *HarnessTurnMeter) ([]*HarnessPiMessage, error) {
	var done []*HarnessPiMessage
	var announced []*harnessCallResult
	if resume != nil {
		done, announced = resume.results, resume.announced
	}
	if message.StopReason() == HarnessPiStopLength {
		return self.failTruncated(ctx, toolCalls, message.earlyReads, settleMeter)
	}
	settleEarlyReads(message.earlyReads, false)
	for _, read := range message.earlyReads {
		read.routeJob(nil, harnessEarlyAccepted)
	}
	turn, questionBatch := ctx.Value(harnessQuestionTurnKey{}).(harnessQuestionTurn)
	admission := message.toolAdmission
	if admission == nil {
		// a batch reopened from the record (harness_question_journal.go) has no live request: the agent's current
		// declarations, which its reopened context renders, admit what is left of it
		admission = newHarnessToolSetAdmission(self.toolSet, self.contextStrength())
	}
	ctx = context.WithValue(ctx, harnessTeacherPackKey{}, admission.taught)
	results := make([]*harnessCallResult, len(toolCalls))
	for index, toolCall := range toolCalls {
		if index < len(announced) && announced[index] != nil {
			results[index] = announced[index]
			continue
		}
		if recovered := turn.recovered; recovered != nil && recovered.CallId == toolCall.Id && toolCall.Name == HarnessToolAskPerson {
			// the recovered question was admitted before its record was written. It is read again, as it was then
			self.modelToolRefusal(ctx, admission, toolCall)
			continue
		}
		if results[index] = self.modelToolRefusal(ctx, admission, toolCall); results[index] == nil {
			results[index] = self.template.refuse(toolCall)
		}
	}
	meterFor := func(index int) func() *HarnessTurnMeter {
		if index == len(toolCalls)-1 {
			return settleMeter
		}
		return nil
	}
	var emitLock sync.Mutex
	emitEnd := func(result *harnessCallResult) {
		emitLock.Lock()
		defer emitLock.Unlock()
		self.emit(harnessUrCard(NewHarnessToolExecutionEndEvent(result.toolCall.Id, result.toolCall.Name, result.payload(), result.isError,
			result.durationMs), result.toolCall, result.commandTool))
	}
	early := message.earlyReads
	keys := self.batchKeys(ctx, toolCalls, results)
	// Only a parallel batch can have several starts outstanding.
	if len(announced) <= 1 && (questionBatch || self.batchTurnWide(toolCalls, results) || harnessAllExclusive(keys)) {
		pauseAt := func(i int, started []*harnessCallResult) error {
			message.earlyReads = nil
			err := self.pause(ctx, message, toolCalls[i:], done, turnCount, turn.recovered, started)
			if err != errHarnessBackgrounded {
				self.harness.questions.stopCall(ctx, turn, toolCalls[i], nil)
			}
			return err
		}
		for i, toolCall := range toolCalls {
			if i < len(early) {
				early[i].finished.Wait()
				result, err := self.persistResult(ctx, early[i].result, meterFor(i))
				if err != nil {
					return nil, err
				}
				done = append(done, result)
				continue
			}
			if questionBatch && ctx.Err() != nil {
				self.harness.questions.stopCall(ctx, turn, toolCall, nil)
				return nil, ctx.Err()
			}
			if !self.foreground() {
				return nil, pauseAt(i, announced)
			}
			if len(announced) == 0 {
				self.emit(self.toolStartEvent(ctx, toolCall))
			}
			announced = nil
			var resultMessage *HarnessPiMessage
			var err error
			tool, _, _ := self.toolSet.tool(toolCall.Name)
			if questionBatch && ctx.Err() != nil {
				self.harness.questions.stopCall(ctx, turn, toolCall, nil)
				return nil, ctx.Err()
			}
			result := results[i]
			if self.planning.required && toolCall.Name == AgentToolWorkItems && result == nil {
				result = &harnessCallResult{toolCall: toolCall, isError: true, text: errHarnessPlanning.Error(), keep: true}
			}
			if work, ok := tool.(*harnessWorkTool); ok && result == nil {
				resultMessage, err = self.runWorkCall(ctx, toolCall, work.settings, emitEnd, meterFor(i))
			} else {
				if result == nil {
					result = self.runSerialCall(ctx, toolCall, keys[i])
					if result == nil {
						return nil, pauseAt(i, []*harnessCallResult{nil})
					}
				}
				_, question := tool.(*harnessAskPersonTool)
				if question && ctx.Err() != nil {
					self.harness.questions.stopCall(ctx, turn, toolCall, result)
					return nil, ctx.Err()
				}
				emitEnd(result)
				if question && ctx.Err() != nil {
					self.harness.questions.stopCall(ctx, turn, toolCall, result)
					return nil, ctx.Err()
				}
				resultMessage, err = self.persistResult(ctx, result, meterFor(i))
				if question && ctx.Err() != nil {
					if err != nil {
						self.harness.questions.stopCall(ctx, turn, toolCall, result)
					}
					return nil, ctx.Err()
				}
				if err != nil {
					self.persistActs(ctx, []*harnessCallResult{result})
				}
			}
			if err != nil {
				return nil, err
			}
			done = append(done, resultMessage)
		}
		return done, nil
	}
	if !self.foreground() {
		for i, read := range early {
			read.finished.Wait()
			result, err := self.persistResult(ctx, read.result, meterFor(i))
			if err != nil {
				return nil, err
			}
			done = append(done, result)
		}
		message.earlyReads = nil
		if len(early) == len(toolCalls) {
			return done, nil
		}
		return nil, self.pause(ctx, message, toolCalls[len(early):], done, turnCount, nil, announced)
	}
	for _, toolCall := range toolCalls[max(len(early), len(announced)):] {
		self.emit(self.toolStartEvent(ctx, toolCall))
	}
	// §34.6's keys: each call waits only for the earlier calls whose keys conflict with its own, in call order
	// Once a call gives up its reservation to pause, a successor cannot
	// overtake it, even if the app comes back before this group joins.
	var suspended atomic.Bool
	var group sync.WaitGroup
	for i, toolCall := range toolCalls {
		if i < len(early) || i < len(announced) && announced[i] != nil {
			continue
		}
		claim := self.workspaceRef.keyQueue.reserveCall(self.id, keys[i], toolCall.Id)
		group.Go(func() {
			release := func() { self.workspaceRef.keyQueue.release(claim) }
			if err := claim.acquire(ctx, self); err != nil {
				release()
				results[i] = &harnessCallResult{toolCall: toolCall, text: err.Error(), isError: true, keep: true}
			} else if results[i] == nil {
				if suspended.Load() || !self.foreground() {
					suspended.Store(true)
					release()
					return
				}
				settle := self.workspaceRef.keyQueue.releaseShown(claim)
				defer settle()
				results[i] = self.runClaimedCall(harnessKeyClaimContext(ctx, claim), self.run, toolCall, settle)
			} else {
				release()
			}
			emitEnd(results[i])
		})
	}
	for i, read := range early {
		read.finished.Wait()
		results[i] = read.result
	}
	group.Wait()
	for i, result := range results {
		if result == nil {
			message.earlyReads = nil
			err := self.pause(ctx, message, toolCalls[i:], done, turnCount, nil, results[i:])
			if err != errHarnessBackgrounded {
				self.persistActs(ctx, results[i:])
			}
			return nil, err
		}
		resultMessage, err := self.persistResult(ctx, result, meterFor(i))
		if err != nil {
			self.persistActs(ctx, results[i:])
			return nil, err
		}
		done = append(done, resultMessage)
	}
	return done, nil
}

// Journals a settled call's result, before its message's events, its details left out of the journal where they are
// not to be kept, and emits its message_start and message_end with them.
func (self *harnessAgent) persistResult(ctx context.Context, result *harnessCallResult, settleMeter func() *HarnessTurnMeter) (*HarnessPiMessage, error) {
	shown, err := self.journalToolResult(ctx, result, settleMeter)
	if err != nil {
		return nil, err
	}
	seq := self.emitToolResult(shown)
	if result.keep {
		self.emitCalendarProposals(result.calendarProposals, seq)
	}
	return shown, nil
}

// The turn has ended before these results were written. Those of calls that did something outward are written all the same, so that the
// model knows of it when the session goes on. One that can't be written stays open (harness_act_mark.go).
func (self *harnessAgent) persistActs(ctx context.Context, results []*harnessCallResult) {
	if ctx.Err() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.harness.settings.ActResultTimeout)
	defer cancel()
	for _, result := range results {
		if result == nil || result.isReceipt || !self.run.openActs.isUnrecorded(result.toolCall.Id) {
			continue
		}
		if _, err := self.persistResult(ctx, result, nil); err != nil {
			self.harness.log.Warningf("[harness]what a stopped turn did could not be written: %v", err)
		}
	}
}

// Writes the ordinary result entry before work state or result messages become visible.
func (self *harnessAgent) journalToolResult(ctx context.Context, result *harnessCallResult, settleMeter func() *HarnessTurnMeter) (*HarnessPiMessage, error) {
	if result.isError {
		self.noteRefusedChange(result)
	} else if result.writtenPath != "" {
		self.written.wroteHeld(result.writtenPath)
		if held, err := harnessWorkspacePath(result.writtenPath); err == nil {
			self.run.runCounts().wrote(harnessWrittenChange{held: held})
		}
		self.runMemory(self.run.runId).wroteHeld(result.writtenPath, self.workspace)
	}
	changes, isKnown := self.written.changes()
	self.progress.observe(result, changes, self.harness.settings.ProgressHistoryCount)
	repeat := self.amplifier.repeats.note(result, self.shownTurn(), changes, isKnown, self.harness.settings.ProgressHistoryCount).refusedAgain(result)
	var meter *HarnessTurnMeter
	if settleMeter != nil {
		meter = settleMeter()
		self.tellChanged(ctx, meter)
	}
	timestampMs := self.harness.clock.Now().UnixMilli()
	// a result past the model's cap keeps its whole text, and the member names the view the turn sends
	// (harness_tool_result.go)
	cut := self.resultCapOf(ctx, result)
	if cut != nil {
		// the check of a model call reads the view alone, which would show a value's beginning where it is cut
		if checked := self.run.checkedText(result.text); checked != result.text {
			result.text = checked
			cut = self.resultCapOf(ctx, result)
		}
	}
	messageOf := func(withDetails bool) *HarnessPiMessage {
		message := result.message(timestampMs, withDetails)
		message.readResult = result.readResult
		if repeat != nil {
			message.object.set(harnessRepeatMember, repeat)
		}
		if meter != nil {
			message.object.set(harnessTurnMeterMember, meter)
		}
		if cut != nil {
			message.object.set(harnessResultCapMember, cut)
		}
		if result.refused != "" {
			message.object.set(harnessRefusedCallMember, result.refused)
		}
		if result.commandTool != "" {
			message.object.set("commandTool", result.commandTool)
		}
		return message
	}
	shown := messageOf(true)
	tool := &HarnessJournalTool{files: result.files, Name: result.toolCall.Name, BuiltIn: result.builtIn, KeepFalse: !result.keep, SearchStub: result.searchStub}
	if result.commandTool != "" {
		tool.Name = result.commandTool
	}
	if tool.BuiltIn && tool.Name == WebSearchToolName {
		tool.billingAgentId = self.run.billedAgentId()
	}
	// The synchronous writer consumes this result once. Discard the
	// reference even if the journal refused the node.
	result.files = nil
	entry, err := self.journalMessageOf(ctx, shown, result.untrusted, "tool "+result.toolCall.Name, tool)
	if result.detailsPastCap(err) {
		entry, err = self.journalMessageOf(ctx, messageOf(false), result.untrusted, "tool "+result.toolCall.Name, tool)
	}
	tool.files.discard()
	if err != nil {
		return nil, err
	}
	self.recordOutcome(result)
	self.observeItemArrivals(tool.Name, result, time.UnixMilli(timestampMs))
	self.noteContextEditAuthority(entry.Id(), result.authority)
	if !result.keep {
		note := shown.Field(harnessCallReadMember)
		shown = NewHarnessPiToolResultMessage(result.toolCall.Id, result.toolCall.Name,
			[]*HarnessPiBlock{NewHarnessPiTextBlock(result.text)}, result.details, result.isError, timestampMs)
		if note != nil {
			shown.object.set(harnessCallReadMember, note)
		}
		if repeat != nil {
			shown.object.set(harnessRepeatMember, repeat)
		}
		shown.readResult = result.readResult
		shown.entryId, shown.entryUntrusted = entry.Id(), result.untrusted
		if meter != nil {
			shown.object.set(harnessTurnMeterMember, meter)
		}
	}
	return shown, nil
}

// Emits a journaled call's result messages and returns the original stamp of message_end.
func (self *harnessAgent) emitToolResult(shown *HarnessPiMessage) uint64 {
	self.emit(NewHarnessMessageStartEvent(shown))
	seq, err := self.harness.publishEvent(self.id, NewHarnessMessageEndEvent(shown), nil)
	if err != nil {
		self.harness.log.Warningf("[harness]an event did not emit: %v", err)
	}
	return seq
}

// Fails every tool call of a response cut by length, as Pi does: none runs.
func (self *harnessAgent) failTruncated(ctx context.Context, toolCalls []*HarnessPiToolCall, early []*harnessEarlyRead, settleMeter func() *HarnessTurnMeter) ([]*HarnessPiMessage, error) {
	settleEarlyReads(early, true)
	defer func() {
		// where the journal fails, the reads after the one it failed at are let go all the same
		for _, read := range early {
			read.routeJob(nil, harnessEarlyCut)
		}
	}()
	messages := []*HarnessPiMessage{}
	for i, toolCall := range toolCalls {
		if i < len(early) {
			if err := early[i].keepAside(ctx, self); err != nil {
				return nil, err
			}
		} else {
			self.emit(self.toolStartEvent(ctx, toolCall))
		}
		result := &harnessCallResult{toolCall: toolCall, keep: true, isError: true,
			text: "The response hit the output token limit. Shorten or split the tool call and try again."}
		if i >= len(early) {
			self.emit(NewHarnessToolExecutionEndEvent(toolCall.Id, toolCall.Name, result.payload(), true, nil))
		}
		var meter func() *HarnessTurnMeter
		if i == len(toolCalls)-1 {
			meter = settleMeter
		}
		message, err := self.persistResult(ctx, result, meter)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	return messages, nil
}

// Keeps the prompt's turn count and any unfinished tool calls together for Resume.
func (self *harnessAgent) pause(ctx context.Context, message *HarnessPiMessage, remaining []*HarnessPiToolCall, done []*HarnessPiMessage, turnCount int,
	recoveredQuestion *harnessQuestionRecord, announced []*harnessCallResult) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, questionBatch := ctx.Value(harnessQuestionTurnKey{}).(harnessQuestionTurn); questionBatch {
		// Abort and parking a question's batch share a lock. A parked
		// batch has no active run until Resume claims it again.
		if self.cancelRun != nil {
			self.cancelRun()
			self.cancelRun = nil
		}
	}
	if self.paused != nil && self.paused.foreground != nil {
		close(self.paused.foreground)
	}
	foreground := make(chan struct{})
	self.paused = &harnessPause{foreground: foreground, turnCount: turnCount, message: message,
		remaining: remaining, results: done, recoveredQuestion: recoveredQuestion, announced: announced}
	if batch, ok := ctx.Value(harnessReviewBatchKey{}).(harnessReviewBatch); ok {
		self.paused.reviewer = self.reviewer
		self.paused.reviewed = harnessReviewBatch{}
		for i, call := range remaining {
			if i < len(announced) && announced[i] != nil {
				continue
			}
			if binding := batch[call.Id]; binding != nil {
				self.paused.reviewed[call.Id] = binding
			}
		}
	}
	self.parkedWorkers.Go(func() {
		wait := &HarnessWait{Row: "K-13", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsRun,
			On: "the app to return to the foreground", RunId: self.run.Id(), AgentId: self.id}
		if err := self.harness.Wait(self.lifeCtx, wait, foreground, nil); err != nil && self.lifeCtx.Err() == nil {
			self.harness.log.Warningf("[harness]the foreground wait did not register: %v", err)
		}
	})
	return errHarnessBackgrounded
}
