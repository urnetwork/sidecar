//go:build !ios_extension && !sidecar_http

// Compaction (DESIGN-COMPUTE §7.4's Compaction row, §24.4; DESIGN-SECOND-PASS.md entry 25 §50.4 rules 5 and 7,
// D-CACHE-6, D-CACHE-22): the context compacts when its tokens pass the model's window less the reserve, the lesser of
// HarnessSettings.CompactionReserveTokenCount and CompactionReserveFraction of the window, or when a provider refuses a
// request as too large; it keeps the newest messages up to the lesser of CompactionKeepTokenCount and
// CompactionKeepFraction of the window, never splitting a call from its result, so a 32k-token model compacts at
// 24,576 tokens and keeps 8,192.
//
// The summary comes from a fork of the agent's own request: the instruction to summarize is journaled as a
// custom_message node hanging from the leaf, off the context's path, and the call renders from it, so it sends the
// same head, body and tail as the agent's next call would, its tools and system included, with the instruction as its
// one new message, and the record's model_call names a context that rebuilds exactly. Its only fresh tokens are the
// instruction's.
//
// The summary is then appended after the last summary on a branch of the record, and no earlier summary is edited
// (harness_prefix.go): the head, the opening and every earlier summary stay byte for byte as the provider's cache holds
// them, and the kept tail follows. Once the summaries pass CompactionSummaryMergeFraction of the working budget, the
// summary call folds them into one, which takes their place. Where no branch can be planned, Pi's compaction entry
// joins the path at the leaf with the summary, the first kept entry's id and the tokens before, as before; the
// messages it replaced stay in the tree, and the opening is written again after it. Tokens are estimated as Pi does,
// bytes over HarnessSettings.TokenEstimateByteCount.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The instruction a compaction call ends with.
const harnessCompactionInstruction = "Summarize the conversation above for your own later use: the task, what was " +
	"done and found, the decisions made, the files and records touched, and what remains. Keep identifiers exact. " +
	"Write only the summary, and call no tool."

// What the instruction adds where summaries lead the context and stay, and where they are folded into the new one.
const (
	harnessCompactionAppendInstruction = "The summaries above stay as they are: cover only what came after the last of them."
	harnessCompactionMergeInstruction  = "Fold the summaries above into this one, which takes their place."
)

// The instruction of a compaction with summaryCount summaries leading the context, merged where merge, and the
// caller's extra instruction appended where given.
func harnessCompactionInstructionFor(summaryCount int, merge bool, extra string) string {
	instruction := harnessCompactionInstruction
	switch {
	case 0 < summaryCount && merge:
		instruction += " " + harnessCompactionMergeInstruction
	case 0 < summaryCount:
		instruction += " " + harnessCompactionAppendInstruction
	}
	if extra != "" {
		instruction += "\n\n" + extra
	}
	return instruction
}

// The customType of the node holding a compaction call's instruction.
const harnessCompactionCustomType = "ur-harness-compaction"

// Identifies the detached summary request, its salt patch or its usage.
func harnessIsCompactionBranch(entry *HarnessPiEntry, parent func() *HarnessPiEntry) bool {
	isRequest := func(entry *HarnessPiEntry) bool {
		return entry != nil && entry.Type() == HarnessPiEntryCustomMessage && entry.object.str("customType") == harnessCompactionCustomType
	}
	return isRequest(entry) || (sessionHarnessIsSystem(entry) && isRequest(parent())) ||
		(entry.Type() == HarnessPiEntryUsage && (entry.object.str("kind") == harnessCompactionUsageKind || entry.object.str("kind") == "mentor"))
}

var (
	// No message can be compacted: the context is all kept.
	ErrHarnessNothingToCompact = errors.New("nothing to compact")
	// A stop came before the summary was in place, so it is not taken.
	errHarnessCompactionStopped = errors.New("the summary was stopped, and the conversation stays as it was")
)

// One compaction that a person asked for (harnessAgent.Compact), which every further press joins while it works.
type harnessPressedCompaction struct {
	done chan struct{}
	// Published by closing done.
	err error
}

// Whether nodes are a summary and what led it, with nothing said since: a person's next press would pay for a summary
// of the summary.
func harnessNothingSinceSummary(nodes []*harnessContextNode) bool {
	summarized := false
	for _, node := range nodes {
		switch {
		case node.entry.Type() == HarnessPiEntryCompaction, harnessIsCustomMessageOf(node.entry, harnessCompactionSummaryCustomType):
			summarized = true
		case !harnessIsCustomMessageOf(node.entry, harnessOpeningCustomType):
			return false
		}
	}
	return summarized
}

// The whole answer that the record keeps of a summary call that asked instruction of the conversation at leaf, "" for
// none. A stop or a failed write kept it out of the conversation, and asked for again it would be paid for again. Only a
// receipted call's answer is recorded (advisoryFrom).
func (self *harnessAgent) summaryMade(leaf string, instruction string) string {
	journal := self.receiptJournal()
	if journal == nil {
		return ""
	}
	return journal.answerAside(self.run.Id(), leaf, instruction)
}

// The lesser of count and fraction of window, a non-positive side counting as none.
func harnessWindowShare(window int64, count int64, fraction float64) int64 {
	byFraction := int64(float64(window) * fraction)
	switch {
	case count <= 0 && fraction <= 0:
		return 0
	case count <= 0:
		return byFraction
	case fraction <= 0:
		return count
	}
	return min(count, byFraction)
}

// The tokens past which a window's context compacts, and what a compaction keeps.
func harnessCompactionThresholds(settings *HarnessSettings, window int64) (int64, int64) {
	reserve := harnessWindowShare(window, settings.CompactionReserveTokenCount, settings.CompactionReserveFraction)
	keep := harnessWindowShare(window, settings.CompactionKeepTokenCount, settings.CompactionKeepFraction)
	return window - reserve, keep
}

// A measured working budget replaces the threshold. Never keep a tail
// larger than the new target when the bench picked a smaller context.
func harnessWorkingBudget(settings *HarnessSettings, entry *InferCatalogEntry) (int64, int64) {
	threshold, keep := harnessCompactionThresholds(settings, entry.ContextWindow)
	if budget := entry.Amplifiers.WorkingBudget; budget > 0 {
		return budget, min(keep, harnessWindowShare(budget, settings.CompactionKeepTokenCount, settings.CompactionKeepFraction))
	}
	return threshold, keep
}

// The tokens the context takes now: the system message's and every node's after it.
func (self *harnessAgent) contextTokens() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	total := int64(0)
	for _, node := range self.contextNodes {
		total += node.tokens
	}
	return total
}

// Compacts the context where it passes its model's threshold.
func (self *harnessAgent) compactIfDue(ctx context.Context) error {
	resolution, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil || resolution.Entry.ContextWindow <= 0 {
		return nil
	}
	threshold, _ := harnessWorkingBudget(self.harness.settings, resolution.Entry)
	tokens := self.contextTokens()
	if threshold > 0 {
		if tokens < threshold-threshold/5 {
			self.cancelAhead()
			return nil
		}
		if self.aheadStands(resolution) {
			return self.compactAhead(ctx, resolution, threshold, false)
		}
		if saved, clear := self.planOlderResults(threshold); clear != nil {
			if tokens <= threshold {
				// At the early line, meaningful savings buy another turn.
				if saved > 0 {
					self.cancelAhead()
					return nil
				}
			} else {
				if err := clear(ctx); err != nil {
					return err
				}
				tokens = self.contextTokens()
				if tokens <= threshold {
					self.cancelAhead()
					return nil
				}
			}
		}
		if resolution.Entry.Amplifiers.Compaction == "clear" {
			self.cancelAhead()
			return nil
		}
		return self.compactAhead(ctx, resolution, threshold, false)
	}
	if tokens <= threshold {
		return nil
	}
	err = self.compactWithSelection(ctx, HarnessCompactionThreshold, "", resolution)
	if errors.Is(err, ErrHarnessNothingToCompact) {
		return nil
	}
	if err == nil {
		self.noteCacheBreak(InferCacheBreakCompaction)
	}
	return err
}

// The index of the first node a compaction keeps: the newest nodes whose tokens fit keep, the newest alone where it
// passes keep, then back past every tool result to the message holding its call, so a call is never split from its
// result. 0 where nothing before it can be replaced.
func harnessCompactionCut(nodes []*harnessContextNode, keep int64) int {
	kept := int64(0)
	cut := len(nodes)
	for 0 < cut && kept+nodes[cut-1].tokens <= keep {
		cut -= 1
		kept += nodes[cut].tokens
	}
	if cut == len(nodes) && 0 < keep && 0 < cut {
		// the newest message alone passes what is kept: it is kept whole
		cut -= 1
	}
	// The end of the slice keeps no node, so it cannot split a tool exchange.
	for 0 < cut && cut < len(nodes) {
		message := nodes[cut].entry.Message()
		if message == nil || message.Role() != HarnessPiRoleToolResult {
			break
		}
		cut -= 1
	}
	return cut
}

// Compacts the context now, as the file header says, for reason, an extra instruction appended where given.
func (self *harnessAgent) compact(ctx context.Context, reason string, instructions string) error {
	resolution, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil {
		return err
	}
	if reason == HarnessCompactionManual {
		// the person asks for it
		self.lostSummary = nil
	} else if self.lostSummary != nil {
		return self.lostSummary
	}
	if reason == HarnessCompactionOverflow && self.ahead != nil {
		threshold, _ := harnessWorkingBudget(self.harness.settings, resolution.Entry)
		if err := self.compactAhead(ctx, resolution, threshold, true); !errors.Is(err, ErrHarnessNothingToCompact) {
			return err
		}
	}
	self.cancelAhead()
	if err := self.compactWithSelection(ctx, reason, instructions, resolution); err != nil {
		return err
	}
	self.noteCacheBreak(InferCacheBreakCompaction)
	return nil
}

// Threshold compaction keeps the selection that supplied its window through admission of the summary.
func (self *harnessAgent) compactWithSelection(ctx context.Context, reason string, instructions string, resolution *InferCatalogResolution) error {
	threshold, keep := harnessWorkingBudget(self.harness.settings, resolution.Entry)
	if reason == HarnessCompactionManual {
		keep = 0
	}
	nodes, leaf, system := func() ([]*harnessContextNode, string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return append([]*harnessContextNode{}, self.contextNodes...), self.leafNodeId, self.systemNodeId
	}()
	// the working budget is §7.4's threshold until the bench sets one (§31.6, §31.8)
	lead := harnessCompactionLeadOf(self.harness.settings, nodes, threshold)
	cut := harnessCompactionCut(nodes, keep)
	if cut <= lead.pinned || reason == HarnessCompactionManual && harnessNothingSinceSummary(nodes) {
		return ErrHarnessNothingToCompact
	}
	tokensBefore := self.contextTokens()
	self.emit(NewHarnessCompactionStartEvent(reason))
	// a compaction that cannot branch replaces the summaries too, so its summary folds them in
	branchable := self.planCompactionBranch(nodes, lead, cut, leaf, system, "") == nil
	instruction := harnessCompactionInstructionFor(lead.summaryCount, lead.merge || !branchable, instructions)
	summary := self.summaryMade(leaf, instruction)
	var err error
	if summary == "" {
		if summary, err = self.summarize(ctx, instruction, resolution); err != nil {
			self.lostSummary = inferMaybeChargedOf(err)
		}
	}
	if ctx.Err() != nil {
		// also where the answer came whole beside the stop
		err = errHarnessCompactionStopped
	}
	if err != nil {
		self.emit(NewHarnessCompactionEndEvent(reason, nil, ctx.Err() != nil, false, err.Error()))
		return err
	}
	summary += self.recordedWorkSection(nodes[lead.pinned:cut]) + self.boundedIntentSections(threshold)
	// a stop from here on comes too late: half put in, the summary would stand without the instructions that lead it
	return self.installSummary(context.WithoutCancel(ctx), reason, nodes, lead, cut, summary, leaf, system, branchable, tokensBefore)
}

// Commit on the owning turn after appending the current bounded intent.
func (self *harnessAgent) installSummary(ctx context.Context, reason string, nodes []*harnessContextNode, lead *harnessCompactionLead,
	cut int, summary string, leaf string, system string, branchable bool, tokensBefore int64) error {
	var err error
	firstKept, entryId := "", ""
	if branchable {
		firstKept, entryId, err = self.compactByBranch(ctx, nodes, lead, cut, summary, leaf, system)
		if err != nil && !errors.Is(err, errHarnessCompactionNoBranch) {
			self.emit(NewHarnessCompactionEndEvent(reason, nil, false, false, err.Error()))
			return err
		}
		branchable = err == nil
	}
	if !branchable {
		firstKept, entryId, err = self.compactByEntry(ctx, nodes, cut, summary, tokensBefore)
		if err != nil {
			self.emit(NewHarnessCompactionEndEvent(reason, nil, false, false, err.Error()))
			return err
		}
	}
	self.amplifier.rotation.compactions++
	tokensAfter := self.contextTokens()
	self.emit(NewHarnessCompactionEndEvent(reason, &HarnessCompactionResult{Summary: summary, FirstKeptEntryId: firstKept,
		TokensBefore: tokensBefore, EstimatedTokensAfter: tokensAfter, EntryId: entryId}, false, false, ""))
	return nil
}

// Pi's compaction entry at the leaf (the file header's last paragraph): the context gives way to the summary up to
// nodes[cut], and the openings it replaced are written again after it. Answers the first kept entry's id, the entry's
// own where nothing is kept, and the entry's id.
func (self *harnessAgent) compactByEntry(ctx context.Context, nodes []*harnessContextNode, cut int, summary string, tokensBefore int64) (firstKept string, entryId string, err error) {
	if cut < len(nodes) {
		firstKept = nodes[cut].entry.Id()
	}
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	entryId = NewHarnessPiEntryId()
	if firstKept == "" {
		// a retain-none compaction names itself, as Pi's does
		firstKept = entryId
	}
	entry := NewHarnessPiCompactionEntry(entryId, leaf, self.harness.clock.Now(), summary, firstKept, tokensBefore)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		return "", "", err
	}
	summaryNode := &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept := append([]*harnessContextNode{summaryNode}, nodes[cut:]...)
		// a node journaled since the copy stays
		kept = append(kept, self.contextNodes[len(nodes):]...)
		self.contextNodes = kept
	}()
	for _, text := range harnessOpeningTexts(nodes[:cut]) {
		if err := self.journalOpeningText(ctx, text); err != nil {
			return "", "", err
		}
	}
	return firstKept, entryId, nil
}

// Summarizes the agent's context under selection, the model's selection its call is admitted under, with instruction
// as one new message: a fork of the agent's own request (the file header). The instruction hangs from the leaf in a
// branch of its own, and the call renders with the system in force, the tools and the params the agent's next call
// would take.
func (self *harnessAgent) summarize(ctx context.Context, instruction string, selection *InferCatalogResolution) (string, error) {
	return self.advisoryCall(ctx, instruction, selection, harnessAdvisorySummary)
}

// A detached, journaled call on the run budget. A mentor gets no tool
// declarations and a conversation of its own under the run's root.
func (self *harnessAgent) advisoryCall(ctx context.Context, instruction string, selection *InferCatalogResolution, mode harnessAdvisoryMode) (string, error) {
	return self.modelAside(ctx, instruction, selection, mode, nil)
}

// One separately journaled model call. A trial may evaluate copied files only through its
// private dispatcher. It never gives an improver a tool or calls the ordinary executor.
func (self *harnessAgent) modelAside(ctx context.Context, instruction string, selection *InferCatalogResolution, mode harnessAdvisoryMode, trial *harnessRefineTrial) (string, error) {
	leaf, systemNodeId := func() (string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId, self.systemNodeId
	}()
	return self.advisoryFrom(ctx, instruction, selection, mode, leaf, systemNodeId, trial, nil)
}

// Keep the summary on its original journal fork even as the foreground advances.
func (self *harnessAgent) advisoryFrom(ctx context.Context, instruction string, selection *InferCatalogResolution, mode harnessAdvisoryMode, leaf string, systemNodeId string, trial *harnessRefineTrial,
	beside *inferCacheLead) (string, error) {
	mentor := mode == harnessAdvisoryMentor || mode == harnessAdvisoryDelivery
	if trial != nil || mode == harnessAdvisoryDelivery || mode == harnessAdvisoryJudge {
		leaf = systemNodeId
	}
	request := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(),
		harnessCompactionCustomType, instruction, false)
	marks, err := self.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	if trial != nil && marks&HarnessMarkPrivate != 0 {
		return "", ErrHarnessApprovalRefused
	}
	journal := func(ctx context.Context, entry *HarnessPiEntry) error {
		return self.appendNode(ctx, &HarnessJournalNode{RunId: self.run.Id(), AgentId: self.id, Entry: entry,
			Tainted: trial != nil || self.run.Tainted(), Marks: marks})
	}
	if err := journal(ctx, request); err != nil {
		return "", fmt.Errorf("the compaction's context did not journal: %w", err)
	}
	inputNodeId := request.Id()
	model := selection.Name
	agentId := self.id
	var budget *InferBudgetRef
	if self.spec.Budget != nil {
		budget = &InferBudgetRef{Kind: InferBudgetHarness, Id: self.spec.Budget.Id}
	}
	// the params the agent's own call renders with (harness_turn.go's prepareTurnCall), so the fork's bytes are its
	args := &HarnessRenderArgs{RunId: self.run.Id(), InputNodeId: inputNodeId,
		SystemNodeId: systemNodeId, Model: model, AgentId: &agentId, Budget: budget, NoTools: mode != harnessAdvisorySummary}
	var rendered *InferRequest
	var receipt *harnessTurnReceipt
	// where no call has a receipt, a summary's request goes as it is recorded, so its call is recorded too
	// (harness_record.go)
	var recorder *harnessRecorder
	var recorded *protocol.CallContext
	var vault Id
	if native, ok := self.harness.journal.(*harnessSessionJournal); ok && mode == harnessAdvisorySummary && native.recorder != nil &&
		native.recorder.harness.Load() == self.harness && self.receiptJournal() == nil {
		recorder = native.recorder
		rendered, recorded, vault, err = native.renderSummary(args)
	} else {
		rendered, receipt, err = self.renderReceipted(ctx, args, true)
	}
	if err != nil {
		return "", err
	}
	if trial != nil {
		// a trial keeps its own receipt, and may offer tools of its own
		receipt = nil
	}
	var observed *inferDispatchedCall
	if receipt != nil {
		observed = &receipt.dispatched
	}
	rendered.Model = model
	rendered.Budget = budget
	// on the agent's own affinity, so the fork goes where the agent's calls went and reads their prefix
	// (harness_cache_affinity.go, D-CACHE-22)
	self.bindRequest(rendered)
	self.deferLoadedTools(rendered, selection)
	if beside != nil {
		rendered.cacheFollows, rendered.cacheWait = beside, self.waitForCache
		if router := self.harness.turnRouter(); router != nil {
			key := harnessTiming(selection.Entry, self.harness.hedgePromptTokens(ctx, selection.Entry, rendered))
			key.effort = selection.Effort
			rendered.cacheFirstTokenP95 = router.tokenTimes.delay(key, selection.Entry, self.harness.settings)
		}
	}
	activity := "compacting context"
	usageKind := harnessCompactionUsageKind
	if mode != harnessAdvisorySummary {
		rendered.Tools = nil
		rendered.allowedTools = nil
		rendered.ToolChoice = "none"
		rendered.affinity.Conversation = model
		activity = "consulting the mentor"
		usageKind = "mentor"
		if !mentor {
			usageKind = "judge"
			activity = "checking the result"
		}
	}
	if trial != nil {
		activity, usageKind = "refining the program run", "protocol"
		if mode == harnessAdvisoryProbe {
			activity, usageKind = "trying a copy of the program", "probe"
			rendered.Tools = trial.tools
			if len(rendered.Tools) > 0 {
				rendered.ToolChoice = "auto"
			}
		}
	}
	if trial != nil && !self.refinementTimeAvailable() {
		return "", errHarnessRefineDelivery
	}
	var engine *harnessHostLease
	if beside == nil {
		if ctx, engine, err = self.engineLease(ctx, selection); err != nil {
			return "", err
		}
		defer engine.completed(false)
	} else if self.workRank().later {
		// it can wait for the very call it is prepared beside, so it takes its place at the engine and no lease
		ctx = withInferLaterCall(ctx)
	}
	// the run's budget admits the call's worst case, under the selection it is sent with, before anything is sent
	// (harness_run_budget.go)
	hold, refused := self.admitRunBudget(selection)
	if refused != nil {
		return "", refused
	}
	text := strings.Builder{}
	var failure *InferError
	var usage *InferUsage
	var attestation *protocol.AttestationResult
	var requestId Id
	started, startedAt := false, self.harness.clock.Now()
	asked := ctx
	if mentor {
		var end func()
		asked, end = self.consultScope(ctx)
		defer end()
	}
	receive := engine.observing(func(event *InferEvent) {
		if event.requestId != (Id{}) {
			requestId = event.requestId
		}
		switch event.Kind {
		case InferEventStart:
			started = true
			if receipt != nil {
				receipt.startedAt = self.harness.clock.Now()
			}
		case InferEventAttestation:
			attestation = event.Attest
		case InferEventEnd:
			if receipt != nil {
				receipt.ended = true
			}
		case InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
			if trial != nil {
				started = true
				trial.called = true
				if event.Kind == InferEventToolCallEnd && event.ToolCall != nil {
					trial.calls = append(trial.calls, *event.ToolCall)
				}
			}
		case InferEventText:
			started = true
			text.WriteString(event.Text)
		case InferEventUsage:
			usage = event.Usage
		case InferEventError:
			failure = event.Error
		}
	})
	// a run at a seller it chose keeps its cache there, so its summary goes there too
	picked, seller := selection, self.keptSeller(ctx, rendered, selection)
	if seller != nil {
		var held bool
		if hold, held = self.holdAtSeller(seller, hold); !held {
			seller.leave()
			seller = nil
			if hold, refused = self.admitRunBudget(picked); refused != nil {
				return "", refused
			}
		}
	}
	if seller != nil {
		selection, model = seller.selection, seller.selection.Name
		rendered.alternate = seller.alternate()
	}
	err = self.inferWithObservedWork(asked, rendered, selection, activity, mode.waitRow(), receive, observed)
	// an error in place of a stream is the router's own refusal, before anything was sent
	if seller != nil && asked.Err() == nil && !started && usage == nil {
		switch {
		case err != nil || harnessSellerCannot(failure):
			seller.leave()
			selection, model, failure = picked, picked.Name, nil
			rendered.alternate = nil
			// what the seller said of the call it refused is not the next one's
			attestation, requestId = nil, Id{}
			err = self.inferWithObservedWork(asked, rendered, selection, activity, mode.waitRow(), receive, observed)
		case harnessSellerLost(failure):
			seller.leave()
		}
	}
	if failure == nil && usage != nil && usage.outputCut {
		// half a summary would stand for the work it replaces, and half a review for a whole one
		failure = newInferError(InferErrorEngineFailed, "the answer reached its output limit")
	}
	if err != nil {
		hold.release()
	} else {
		hold.end(usage, failure, started)
	}
	if recorder != nil && (started || usage != nil) {
		recorder.recordSummaryCall(ctx, self.run.Id(), agentId, &InferModelCallArgs{Call: &InferCall{Entry: selection.Entry, Name: model},
			Usage: usage, Attestation: attestation, ownRequestId: requestId, StartedAt: startedAt}, recorded, vault)
	}
	if trial != nil {
		self.stateLock.Lock()
		self.meter.refined = true
		if usage == nil {
			self.meter.incomplete = true
		}
		self.stateLock.Unlock()
	}
	if usage != nil {
		total := self.countUsage(usage, false)
		if mentor {
			self.stateLock.Lock()
			self.mentor.chargeNanoUsd += usage.ChargeNanoUsd
			self.stateLock.Unlock()
		}
		if mode != harnessAdvisorySummary {
			var meter *HarnessTurnMeter
			if mode == harnessAdvisoryDelivery {
				// no tool turn follows to show the last consult on the meter's mentor line
				meter = self.settleMeter(ctx, self.lastResponse, self.lastTurn)
			}
			self.emitResponseUsage(model, &harnessResponseUsage{Call: usage, RunNanoUsd: total, Billing: harnessMeterBilling(selection.Entry)}, meter)
		}
		ent := NewHarnessPiUsageEntry(NewHarnessPiEntryId(), inputNodeId, self.harness.clock.Now(),
			usageKind, "", model, harnessPiUsageOf(usage))
		ent.object.set(harnessResponseUsageMember, usage)
		// a stopped call's context has ended, and what it cost is kept all the same, as its answer is below
		if journalErr := journal(context.WithoutCancel(ctx), ent); journalErr != nil {
			if trial != nil {
				return "", journalErr
			}
			self.harness.log.Warningf("[harness]a compaction's usage did not journal: %v", journalErr)
		}
	}
	if receipt != nil && (started || usage != nil) {
		// the answer is kept whole beside the path, and the call is signed with it as any call of the run is (§6.8)
		receipt.usage, receipt.attestation, receipt.requestId = usage, attestation, requestId
		answered := err == nil && failure == nil && text.Len() != 0
		receipt.cut = !answered
		if answered {
			answer := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), inputNodeId, self.harness.clock.Now(),
				harnessCompactionCustomType, text.String(), false)
			if journalErr := journal(context.WithValue(context.WithoutCancel(ctx), harnessTurnAppendKey{}, receipt), answer); journalErr != nil {
				answered = false
				self.harness.log.Warningf("[harness]a consult's answer did not journal: %v", journalErr)
			}
		}
		receipt.journal.recorder.closeTurnReceipt(receipt, answered)
	}
	if mentor {
		limited := failure
		if limited != nil || errors.As(err, &limited) {
			if limited.Code == InferErrorPlanLimit {
				self.mentorLimited(limited, mode == harnessAdvisoryDelivery)
			}
		}
	}
	if err != nil {
		return "", err
	}
	if failure != nil {
		return "", failure
	}
	if trial != nil {
		if err := trial.finish(self, text.String()); err != nil {
			return "", err
		}
		receipt := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), inputNodeId, self.harness.clock.Now(), "ur-program-refine", trial.receipt, false)
		if err := journal(ctx, receipt); err != nil {
			return "", err
		}
		return text.String(), nil
	}
	if text.Len() == 0 {
		return "", errors.New("the advisory call returned no answer")
	}
	return text.String(), nil
}

// Clear a batch only when enough old, ordinary, retained results can be
// replaced by record pointers. Journal evidence protects approval and human
// responses. Never clear the last exchange or an already substituted result.
func (self *harnessAgent) planOlderResults(threshold int64) (int64, func(context.Context) error) {
	journal, ok := self.harness.journal.(harnessContextEditJournal)
	if !ok {
		return 0, nil
	}
	point := self.turnPoint()
	nodes, err := journal.branchPath(self.run.Id(), point.leaf)
	if err != nil {
		return 0, nil
	}
	path, byId := self.contextEditPath(nodes)
	settings := self.harness.settings
	args := &harnessContextEditArgs{Op: "drop", clearing: true}
	var current string
	var saved int64
	count := 0
	for i := len(path) - 1; i >= 0; i-- {
		node := path[i]
		if node.entry.Type() == HarnessPiEntryCompaction {
			break
		}
		message := node.entry.Message()
		if message == nil {
			continue
		}
		if message.Role() == HarnessPiRoleAssistant && current == "" {
			current = node.entry.Id()
		}
		if message.Role() != HarnessPiRoleToolResult {
			continue
		}
		count++
		if current == "" || count <= settings.ClearingKeepCount || node.authority != harnessContextEditOrdinary || node.tool == nil || node.tool.KeepFalse || sessionMailTool(message.ToolName()) {
			continue
		}
		text := message.Text()
		if message.IsError() && len(text) < settings.ClearingErrorByteCount {
			continue
		}
		size := len(text)
		if cap := harnessResultCapRead(message); cap != nil {
			size = min(size, cap.HeadByteCount+cap.TailByteCount)
		}
		stub := fmt.Sprintf("[%s result, %d bytes. Use result_read with id %q]", message.ToolName(), len(text), node.entry.Id())
		if size <= len(stub) {
			continue
		}
		saved += harnessEstimateTokens(settings, size-len(stub))
		args.Ids = append(args.Ids, node.entry.Id())
	}
	if len(args.Ids) == 0 || float64(saved) < float64(threshold)*settings.ClearingMinimumFraction {
		return 0, nil
	}
	pending := &harnessContextEditPending{turnId: current, args: args}
	return saved, func(ctx context.Context) error {
		return self.commitContextEdit(ctx, journal, pending, path, byId, point.leaf, point.system)
	}
}

// Predict and apply from one checked set of candidates on the same branch.
func (self *harnessAgent) clearOlderResults(ctx context.Context, threshold int64) error {
	_, clear := self.planOlderResults(threshold)
	if clear == nil {
		return nil
	}
	return clear(ctx)
}
