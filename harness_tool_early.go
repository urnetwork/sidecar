//go:build !ios_extension && !sidecar_http

// Read-only prefixes of a streamed response can run before its final token. Each read
// has a durable call on a side branch so a discarded response never exposes its text.
package sidecar

import (
	"context"
	"slices"
	"sync"
)

// The call's record is written before the worker starts. Its result belongs to the
// final response unless that response was cut short.
type harnessEarlyRead struct {
	entryId  string
	finished sync.WaitGroup
	result   *harnessCallResult
}

// Advance in response order, even when several calls' argument chunks interleave.
// A write, an unknown effect, or a refusal closes the prefix permanently.
func (self *harnessStream) startReadyReads(ctx context.Context, admission *harnessToolAdmission) {
	agent := self.agent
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
		if !ok || harnessToolTurnWide(tool) || agent.modelToolRefusal(ctx, admission, call) != nil || !agent.foreground() {
			self.prefixClosed = true
			return
		}
		keys := harnessCallKeys(tool, call.Arguments)
		if slices.ContainsFunc(keys, func(key HarnessToolKey) bool { return key.Writes }) {
			self.prefixClosed = true
			return
		}
		tier, err := harnessCallTier(agent.newLoopCall(agent.run, call), tool, call.Arguments)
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
		read := &harnessEarlyRead{entryId: entry.Id()}
		self.earlyReads = append(self.earlyReads, read)
		claim := agent.keyQueue.reserve(keys, call.Id)
		agent.emit(NewHarnessToolExecutionStartEvent(call.Id, call.Name, call.Arguments))
		read.finished.Go(func() {
			defer agent.keyQueue.release(claim)
			if err := claim.acquire(ctx, agent); err != nil {
				read.result = &harnessCallResult{toolCall: call, text: err.Error(), isError: true, keep: true}
			} else {
				read.result = agent.runCall(context.WithValue(ctx, harnessReadOnlyKey{}, true), agent.run, call)
			}
			result := read.result
			agent.emit(NewHarnessToolExecutionEndEvent(call.Id, call.Name, result.payload(), result.isError, result.durationMs))
		})
	}
}

// A changing run tier cannot turn a speculative read into an effect.
type harnessReadOnlyKey struct{}

// Preserve the actual result beside the speculative call, off the context path.
func (self *harnessEarlyRead) keepAside(ctx context.Context, agent *harnessAgent) error {
	self.finished.Wait()
	result := self.result
	now := agent.harness.clock.Now()
	marks, err := agent.run.Marks()
	if err != nil {
		return err
	}
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), self.entryId, now, result.message(now.UnixMilli(), true))
	// This sibling is the only journal owner of the successful execution.
	files := result.files
	result.files = nil
	defer files.discard()
	return agent.harness.journal.Journal(ctx, &HarnessJournalNode{
		names: agent.workspaceNames(),
		RunId: agent.run.Id(), AgentId: agent.id, Entry: entry, Tainted: agent.run.Tainted(), Marks: marks,
		Untrusted: result.untrusted, Sender: "tool " + result.toolCall.Name,
		Tool: &HarnessJournalTool{files: files, Name: result.toolCall.Name, BuiltIn: result.builtIn, KeepFalse: !result.keep, SearchStub: result.searchStub},
	})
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
