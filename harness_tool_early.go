//go:build !ios_extension && !sidecar_http

// Read-only prefixes of a streamed response can run before its final token. Each read
// has a durable call on a side branch so a discarded response never exposes its text.
package sidecar

import (
	"context"
	"fmt"
	"slices"
	"sync"
)

// The call's record is written before the worker starts. Its result belongs to the
// final response unless that response was cut short.
type harnessEarlyRead struct {
	stateLock sync.Mutex
	decision  uint8
	job       *harnessJob
	routed    bool
	entryId   string
	// ends the read while it is no job
	cancel   context.CancelFunc
	finished sync.WaitGroup
	result   *harnessCallResult
	// whether the response stands or was cut, and what a read that waits for that reads (awaitResponse)
	settled bool
	cut     bool
	known   chan struct{}
}

// The response's own entry stands, or the response was cut.
func (self *harnessEarlyRead) settle(cut bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settled {
		return
	}
	self.settled, self.cut = true, cut
	if self.known != nil {
		close(self.known)
	}
}

// Settles every read of one response before any is waited for: a read may wait behind another that waits here for the
// response.
func settleEarlyReads(reads []*harnessEarlyRead, cut bool) {
	for _, read := range reads {
		read.settle(cut)
	}
}

// Whether the response stands. One that was cut is an error, and one still coming is neither.
func (self *harnessEarlyRead) stands() (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.cut {
		return false, fmt.Errorf("%w: its response was cut", ErrConnectionPrivateContainer)
	}
	return self.settled, nil
}

// Waits until the response stands, for a read that must ask its person first. A cut response discards the read, so
// nobody is asked for it and the agent does not wait for them.
func (self *harnessEarlyRead) awaitResponse(ctx context.Context, call *HarnessCall) error {
	known := func() <-chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.settled {
			return nil
		}
		if self.known == nil {
			self.known = make(chan struct{})
		}
		return self.known
	}()
	if known != nil {
		wait := &HarnessWait{Row: "K-20", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the model's response to end",
			RunId: call.run.runId, AgentId: call.AgentId(), CallId: call.ToolCallId()}
		if err := call.run.harness.Wait(ctx, wait, known, nil); err != nil {
			return err
		}
	}
	_, err := self.stands()
	return err
}

// Advance in response order, even when several calls' argument chunks interleave.
// A write, an unknown effect, or a refusal closes the prefix permanently.
func (self *harnessStream) startReadyReads(ctx context.Context, admission *harnessToolAdmission) {
	agent := self.agent
	if agent.deadlineSnapshot(agent.harness.clock.Now()).Phase == "stop" {
		self.prefixClosed = true
	}
	for !self.prefixClosed && self.nextRead < len(self.blocks) {
		block := self.blocks[self.nextRead]
		if block.kind != HarnessPiBlockToolCall {
			self.nextRead++
			continue
		}
		if !block.closed {
			return
		}
		self.nextRead++
		call := NewHarnessPiToolCallBlock(block.toolCall).ToolCall()
		tool, _, ok := agent.toolSet.tool(call.Name)
		if !ok || call.Name == harnessToolUr || harnessToolTurnWide(tool) || agent.modelToolRefusal(ctx, admission, call) != nil || !agent.foreground() {
			self.prefixClosed = true
			return
		}
		args, _, err := harnessJobArguments(call)
		if err != nil {
			self.prefixClosed = true
			return
		}
		keys := agent.callKeys(tool, args)
		if slices.ContainsFunc(keys, func(key HarnessToolKey) bool { return key.Writes }) {
			self.prefixClosed = true
			return
		}
		tier, err := harnessCallTier(agent.newLoopCall(agent.run, call), tool, args)
		if err != nil || tier != HarnessToolTierRead || ctx.Err() != nil {
			self.prefixClosed = true
			return
		}
		now := agent.harness.clock.Now()
		message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{
			Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(call)}, Api: HarnessPiApi, Provider: self.provider, Model: self.model,
			StopReason: HarnessPiStopPending, TimestampMs: now.UnixMilli(),
		})
		leaf := func() string {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			return agent.leafNodeId
		}()
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), leaf, now, message)
		marks, err := agent.run.Marks()
		if err != nil || agent.harness.journal.Journal(ctx, &HarnessJournalNode{RunId: agent.run.Id(), AgentId: agent.id,
			Entry: entry, Marks: marks, Tainted: agent.run.Tainted()}) != nil {
			// The completed assistant can still journal and admit this call normally.
			self.prefixClosed = true
			return
		}
		ctx, cancel := context.WithCancel(ctx)
		read := &harnessEarlyRead{entryId: entry.Id(), cancel: cancel}
		self.earlyReads = append(self.earlyReads, read)
		claim := agent.workspaceRef.keyQueue.reserveCall(agent.id, keys, call.Id)
		agent.emit(NewHarnessToolExecutionStartEvent(call.Id, call.Name, call.Arguments))
		read.finished.Go(func() {
			defer cancel()
			if err := claim.acquire(ctx, agent); err != nil {
				agent.workspaceRef.keyQueue.release(claim)
				read.result = &harnessCallResult{toolCall: call, text: err.Error(), isError: true, keep: true}
			} else {
				readCtx := context.WithValue(ctx, harnessReadOnlyKey{}, true)
				settle := agent.workspaceRef.keyQueue.releaseShown(claim)
				defer settle()
				read.result = agent.runClaimedCall(context.WithValue(readCtx, harnessEarlyJobKey{}, read), agent.run, call, settle)
			}
			result := read.result
			agent.emit(NewHarnessToolExecutionEndEvent(call.Id, call.Name, result.payload(), result.isError, result.durationMs))
		})
	}
}

// A changing run tier cannot turn a speculative read into an effect.
type harnessReadOnlyKey struct{}

// Lets go of the reads of a response whose calls no batch runs, and records each beside its speculative call. One that
// became a job is let go too: an agent that would wait for its message never rests.
func (self *harnessAgent) dropEarlyReads(ctx context.Context, reads []*harnessEarlyRead) {
	settleEarlyReads(reads, true)
	for _, read := range reads {
		if err := read.keepAside(context.WithoutCancel(ctx), self); err != nil {
			self.harness.log.Warningf("[harness]a discarded read could not be recorded: %v", err)
		}
	}
}

// Preserve the actual result beside the speculative call, off the context path. The caller settled every read of the
// response first (settleEarlyReads).
func (self *harnessEarlyRead) keepAside(ctx context.Context, agent *harnessAgent) error {
	self.finished.Wait()
	defer self.routeJob(nil, harnessEarlyCut)
	return self.journalAside(ctx, agent, self.result)
}

// Journal a speculative answer as a sibling off the active context path.
func (self *harnessEarlyRead) journalAside(ctx context.Context, agent *harnessAgent, result *harnessCallResult) error {
	// This sibling is the only journal owner of the successful execution.
	files := result.files
	result.files = nil
	defer files.discard()
	now := agent.harness.clock.Now()
	marks, err := agent.run.Marks()
	if err != nil {
		return err
	}
	journal := func(withDetails bool) error {
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), self.entryId, now, result.message(now.UnixMilli(), withDetails))
		return agent.harness.journal.Journal(ctx, &HarnessJournalNode{
			names: agent.workspaceNames(), session: agent.name,
			RunId: agent.run.Id(), AgentId: agent.id, Entry: entry, Tainted: agent.run.Tainted(), Marks: marks,
			Untrusted: result.untrusted, Sender: "tool " + result.toolCall.Name,
			Tool: &HarnessJournalTool{files: files, Name: result.toolCall.Name, BuiltIn: result.builtIn, KeepFalse: !result.keep, SearchStub: result.searchStub},
		})
	}
	err = journal(true)
	if result.detailsPastCap(err) {
		err = journal(false)
	}
	return err
}

// After the first unstarted call, each complete call awaits the same response
// boundary. Track it independently so the stream can keep taking arguments.
func (self *harnessStream) waitForResponseEnd(ctx context.Context) {
	if !self.prefixClosed {
		return
	}
	skipped := 0
	for _, block := range self.blocks {
		if block.kind != HarnessPiBlockToolCall {
			continue
		}
		if skipped < len(self.earlyReads) {
			skipped++
			continue
		}
		if !block.closed || block.deferred {
			continue
		}
		block.deferred = true
		if self.responseEnd == nil {
			self.responseEnd = make(chan struct{})
		}
		agent := self.agent
		wait := &HarnessWait{Row: "K-20", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
			On: "the model's response to end", RunId: agent.run.Id(), AgentId: agent.id, CallId: block.toolCall.Id}
		self.waitingCalls.Go(func() {
			if err := agent.harness.Wait(ctx, wait, self.responseEnd, nil); err != nil && ctx.Err() == nil {
				agent.harness.log.Warningf("[harness]the response wait did not register: %v", err)
			}
		})
	}
}

// Carry the response boundary only to this early call's worker.
type harnessEarlyJobKey struct{}

const (
	harnessEarlyAccepted uint8 = 1
	harnessEarlyCut      uint8 = 2
)

// Neither side waits for the other. Whichever arrives last routes the one
// completion. A truncated response can never wake its agent with this job.
func (self *harnessEarlyRead) routeJob(job *harnessJob, decision uint8) {
	self.stateLock.Lock()
	if job != nil {
		self.job = job
	}
	if decision != 0 {
		self.decision = decision
	}
	if self.job == nil || self.decision == 0 || self.routed {
		self.stateLock.Unlock()
		return
	}
	self.routed = true
	job = self.job
	cut := self.decision == harnessEarlyCut
	self.stateLock.Unlock()
	if !cut {
		job.deliverCompletion()
		return
	}
	jobs := &job.agent.jobs
	jobs.stateLock.Lock()
	delete(jobs.idJobs, job.id)
	jobs.changedWithLock()
	jobs.stateLock.Unlock()
	defer job.agent.workEnded()
	if err := self.journalAside(context.Background(), job.agent, job.result); err != nil {
		job.agent.harness.log.Warningf("[harness]discarded job result was not recorded: %v", err)
	}
}
