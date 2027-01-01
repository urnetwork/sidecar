//go:build !ios_extension && !sidecar_http

// The prefix contract on the Harness's side (DESIGN-SECOND-PASS.md entry 25, §50.4; D-CACHE-4 to D-CACHE-6, D-CACHE-22,
// Q-CACHE-3, Q-CACHE-13). A request is a head, a body and a tail, and each request starts with the bytes of the one
// before it up to its last planned break.
//
//	head     the system text, the salt's line first (D-ATTEST-4, Q-CACHE-17), then the prompt for the model's strength,
//	         the skill and the skills the tools come with, and the person's standing instructions, then the tools in
//	         their fixed order: the same bytes for every agent of a run on one model and profile (harness_strength_prompt.go)
//	opening  the agent's own instructions, a custom_message of type ur-harness-opening journaled right after the run's
//	         first model_change, so they open its first message and never the head (Q-CACHE-3); a compaction keeps it
//	body     the conversation, each message written once: the person's words, the model's turns, tool results ending
//	         in the meter, reminders, and the compaction summaries
//	summary  a compaction appends its summary after the last one and never edits one: the summary is a custom_message
//	         of type ur-harness-compaction-summary on a branch of the record, which hangs where the replaced context
//	         began, copies the opening's and the earlier summaries' place, then the summary, then the kept tail; once
//	         the summaries pass HarnessSettings.CompactionSummaryMergeFraction of the working budget, the next
//	         compaction merges them into one, a planned break of its own
//	branch   the branch is a context_edit branch whose start's op is compact (harness_context_edit.go): its start names
//	         the leaf it leaves and its own last entry, so a reopen whose branch did not reach the journal whole goes
//	         back to the leaf it left, and its copies are no new usage, turn or work report. The original entries stay
//	         as they were, so the record and every rebuild of an earlier call read them; harness-3 renders the branch
//	         as it renders any path, so no renderer changes and an earlier release rebuilds the calls alike
//	fallback where no branch can be planned (a journal that cannot branch, a path that already holds a Pi compaction
//	         entry, a kept result whose native form cannot be copied, a context that began in a continued run), the
//	         compaction takes Pi's compaction entry as before, a planned break that rewrites the cache, and the opening
//	         is written again after it so the agent keeps its instructions
//
// The summary call itself is a fork of the agent's own request (harness_compact.go): the same head, body and tail, on
// the same path through the router, with the compaction instruction as one new message.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The customType of the node that opens an agent's first message with its own instructions.
const harnessOpeningCustomType = "ur-harness-opening"

// The customTypes of the notes the Harness writes of its own beside a run's messages, each distinct from a person's
// words, tool output and a compaction's instruction.
const (
	// The date, the device and the run's open work before a prompt (harness_situation_prompt.go).
	harnessSituationCustomType = "ur-harness-situation"
	// The plan steps ready to take (harness_work_steps.go).
	harnessGraphReminderCustomType = "ur-work-ready"
	// To read independent things together (harness_batch_reminder.go).
	harnessBatchReminderCustomType = "ur-batch-reads"
	// The time left (harness_deadline_clock.go).
	harnessDeadlineCustomType = "ur-deadline"
	// A steer of the amplifier (harness_amplifier.go).
	harnessGuardCustomType = "ur-harness-guard"
)

// The customType of a compaction's summary on its branch.
const harnessCompactionSummaryCustomType = "ur-harness-compaction-summary"

// The op a compaction's branch start names.
const harnessContextEditOpCompact = "compact"

// A compaction branch could not be planned: the compaction falls back to Pi's compaction entry.
var errHarnessCompactionNoBranch = errors.New("the compaction cannot branch")

// Whether entry is a custom_message of customType.
func harnessIsCustomMessageOf(entry *HarnessPiEntry, customType string) bool {
	return entry != nil && entry.Type() == HarnessPiEntryCustomMessage && entry.object.str("customType") == customType
}

// Journals the spec's instructions as the opening of the agent's first message (the file header's opening row), and
// puts it in the context; nothing for a spec without them, or for a continuation whose context, taken over from the
// run it continues, already holds an opening of the same text.
func (self *harnessAgent) journalOpening(ctx context.Context, continued bool) error {
	if self.spec.Instructions == "" {
		return nil
	}
	if continued && slices.Contains(harnessOpeningTexts(func() []*harnessContextNode {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.contextNodes)
	}()), self.spec.Instructions) {
		return nil
	}
	return self.journalOpeningText(ctx, self.spec.Instructions)
}

// Journals text as an opening at the leaf and puts it in the context.
func (self *harnessAgent) journalOpeningText(ctx context.Context, text string) error {
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	entry := NewHarnessPiCustomMessageEntry(self.entryIds.next(), leaf, self.harness.clock.Now(), harnessOpeningCustomType, text, false)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
	return nil
}

// How a compaction treats what leads the context: the nodes it keeps where they are, and whether it merges the
// summaries.
type harnessCompactionLead struct {
	// the leading context nodes the compaction keeps: openings, and the summaries unless it merges
	pinned int
	// the summaries it replaces with one
	merge bool
	// the summaries already appended
	summaryCount int
}

// The lead of nodes, the context as it stands, under workingBudget (the file header's summary row): the openings and
// the summaries that lead the context, the summaries merged once they pass the merge fraction of the budget.
func harnessCompactionLeadOf(settings *HarnessSettings, nodes []*harnessContextNode, workingBudget int64) *harnessCompactionLead {
	lead := &harnessCompactionLead{}
	openings, summaryTokens := 0, int64(0)
	for _, node := range nodes {
		if harnessIsCustomMessageOf(node.entry, harnessOpeningCustomType) {
			if lead.summaryCount == 0 {
				openings += 1
			}
		} else if harnessIsCustomMessageOf(node.entry, harnessCompactionSummaryCustomType) {
			lead.summaryCount += 1
			summaryTokens += node.tokens
		} else {
			break
		}
		lead.pinned += 1
	}
	lead.merge = 0 < lead.summaryCount && float64(workingBudget)*max(settings.CompactionSummaryMergeFraction, 0) < float64(summaryTokens)
	if lead.merge {
		// the merged summary takes the summaries' place, after the openings that led them
		lead.pinned = openings
	}
	return lead
}

// Whether entry renders nothing a compaction replaces but carries the run's state: a system message, a model or
// thinking level change. A compaction's branch copies these from the context it replaces, so the system in force and
// the run's model stay what they were.
func harnessCompactionCarries(entry *HarnessPiEntry) bool {
	switch entry.Type() {
	case HarnessPiEntryModelChange, HarnessPiEntryThinkingLevelChange:
		return true
	case HarnessPiEntryMessage:
		return sessionHarnessIsSystem(entry)
	}
	return false
}

// Plans a compaction's branch over path, the run's journal path from its root to the leaf with each node's native form
// (harnessAgent.contextEditPath): the context from firstReplaced up to firstKept ("" for none kept) gives way to
// summary, after the leading summaries' place, which the branch copies. No original node is changed and nothing is
// journaled. errHarnessCompactionNoBranch where the path does not take one (the file header's fallback row).
func planHarnessCompactionBranch(path []*harnessContextEditNode, systemId string, firstReplaced string, firstKept string, summary string,
	tainted bool, marks HarnessMark, now time.Time, nextId func() string) (*harnessContextEditBranch, error) {
	if len(path) == 0 || nextId == nil || firstReplaced == "" {
		return nil, errHarnessCompactionNoBranch
	}
	seen := map[string]bool{}
	parentId := ""
	replacedAt, keptAt, firstStartAt := -1, len(path), -1
	for i, node := range path {
		if node == nil || node.entry == nil || node.entry.Id() == "" || seen[node.entry.Id()] {
			return nil, errHarnessCompactionNoBranch
		}
		if previous, held := node.entry.ParentId(); (i > 0 && (!held || previous != parentId)) || (i == 0 && held) {
			return nil, errHarnessCompactionNoBranch
		}
		switch id := node.entry.Id(); {
		case node.entry.Type() == HarnessPiEntryCompaction:
			// Pi's compaction entry renders its summary first, ahead of anything a branch would keep
			return nil, errHarnessCompactionNoBranch
		case id == firstReplaced:
			replacedAt = i
		case id == firstKept:
			keptAt = i
		}
		if _, isStart := harnessContextEditStartOf(node.entry); isStart && firstStartAt < 0 {
			firstStartAt = i
		}
		seen[node.entry.Id()], parentId = true, node.entry.Id()
	}
	if replacedAt < 1 || keptAt <= replacedAt || (firstKept != "" && keptAt == len(path)) {
		return nil, errHarnessCompactionNoBranch
	}
	// The branch hangs before the first earlier branch start that would otherwise stay on the path with its last entry
	// cut off: from there to the replaced context, the leading summaries are copied as they are and the starts left out,
	// so the new start is the only one past where it hangs.
	hangAt := replacedAt
	if 0 <= firstStartAt && firstStartAt < replacedAt {
		hangAt = firstStartAt
	}
	newId := func() (string, error) {
		id := nextId()
		if _, err := hex.DecodeString(id); err != nil || len(id) != 8 || seen[id] {
			return "", errHarnessCompactionNoBranch
		}
		seen[id] = true
		return id, nil
	}
	startId, err := newId()
	if err != nil {
		return nil, err
	}
	branch := &harnessContextEditBranch{previousLeafId: path[len(path)-1].entry.Id(), previousSystemId: systemId,
		newSystemId: systemId, tainted: tainted, marks: marks}
	branch.entries = append(branch.entries, &harnessContextEditNode{})
	copies := map[string]string{}
	parentId = startId
	appendCopy := func(original *harnessContextEditNode) error {
		id, err := newId()
		if err != nil {
			return err
		}
		next := *original
		if message := original.entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			// a result's retention is its original admission's, which only its native form carries (as context_edit's)
			if !harnessContextResultMatches(original.tool, message) || sessionMailTool(original.tool.Name) ||
				(original.tool.Name == WebSearchToolName && original.tool.KeepFalse && len(original.tool.SearchStub) == 0) {
				return errHarnessCompactionNoBranch
			}
			tool := *original.tool
			tool.SearchStub = bytes.Clone(original.tool.SearchStub)
			next.tool = &tool
		}
		next.entry = original.entry.Clone()
		next.entry.object.set("id", id)
		next.entry.object.set("parentId", parentId)
		next.copyOf = original.entry.Id()
		copies[original.entry.Id()] = id
		if original.entry.Id() == systemId {
			branch.newSystemId = id
		}
		branch.entries = append(branch.entries, &next)
		parentId = id
		return nil
	}
	// the leading summaries' place, an earlier start left out
	for _, node := range path[hangAt:replacedAt] {
		if _, isStart := harnessContextEditStartOf(node.entry); isStart {
			continue
		}
		if err := appendCopy(node); err != nil {
			return nil, err
		}
	}
	summaryId, err := newId()
	if err != nil {
		return nil, err
	}
	summaryEntry := NewHarnessPiCustomMessageEntry(summaryId, parentId, now, harnessCompactionSummaryCustomType,
		sessionHarnessCompactionLead+summary, false)
	branch.entries = append(branch.entries, &harnessContextEditNode{entry: summaryEntry})
	parentId = summaryId
	targets := []string{}
	for _, node := range path[replacedAt:keptAt] {
		if harnessCompactionCarries(node.entry) {
			if err := appendCopy(node); err != nil {
				return nil, err
			}
			continue
		}
		if _, isStart := harnessContextEditStartOf(node.entry); !isStart {
			targets = append(targets, node.entry.Id())
		}
	}
	for _, node := range path[keptAt:] {
		if err := appendCopy(node); err != nil {
			return nil, err
		}
	}
	// a kept entry naming another kept entry by id (an earlier edit's start, a patch's last system entry) names its copy
	for _, node := range branch.entries[1:] {
		if node.entry.Type() != HarnessPiEntryCustom {
			continue
		}
		if earlier, ok := harnessContextEditStartOf(node.entry); ok {
			copied, held := copies[earlier.Tail]
			if !held {
				return nil, errHarnessCompactionNoBranch
			}
			earlier.Tail = copied
			data, err := json.Marshal(earlier)
			if err != nil {
				return nil, errHarnessCompactionNoBranch
			}
			node.entry.object.setRaw("data", data)
			continue
		}
		named := ""
		if json.Unmarshal(node.entry.Field("data"), &named) == nil {
			if copied, held := copies[named]; held {
				node.entry.object.set("data", copied)
			}
		}
	}
	data, err := json.Marshal(&harnessContextEditStart{From: branch.previousLeafId, Tail: parentId, Op: harnessContextEditOpCompact, Targets: targets})
	if err != nil {
		return nil, errHarnessCompactionNoBranch
	}
	startParent, _ := path[hangAt].entry.ParentId()
	branch.entries[0].entry = NewHarnessPiCustomEntry(startId, startParent, now, harnessContextEditCustomType, data)
	return branch, nil
}

// A compaction's branch as planned over the journal: the branch, the path's nodes by id and the journal that takes it.
type harnessCompactionPlan struct {
	journal harnessContextEditJournal
	branch  *harnessContextEditBranch
	byId    map[string]*HarnessJournalNode
}

// Plans a compaction's branch where the context from nodes[lead.pinned] up to nodes[cut] gives way to summary, the path
// ending at leaf and the system in force at system. errHarnessCompactionNoBranch where the journal or the path takes
// none; nothing is journaled.
func (self *harnessAgent) planCompaction(nodes []*harnessContextNode, lead *harnessCompactionLead, cut int, leaf string, system string,
	summary string) (*harnessCompactionPlan, error) {
	journal, ok := self.harness.journal.(harnessContextEditJournal)
	if !ok || cut <= lead.pinned || len(nodes) < cut {
		return nil, errHarnessCompactionNoBranch
	}
	journalNodes, err := journal.branchPath(self.run.Id(), leaf)
	if err != nil {
		return nil, errHarnessCompactionNoBranch
	}
	path, byId := self.contextEditPath(journalNodes)
	firstKept := ""
	if cut < len(nodes) {
		firstKept = nodes[cut].entry.Id()
	}
	marks, err := self.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	runId := self.run.Id()
	nextId := harnessContextEditIds(func(id string) bool {
		return journal.holdsKey(runId, id) || !self.entryIds.reserve(id)
	})
	branch, err := planHarnessCompactionBranch(path, system, nodes[lead.pinned].entry.Id(), firstKept, summary, self.run.Tainted(), marks,
		self.harness.clock.Now(), nextId)
	if err != nil {
		return nil, errHarnessCompactionNoBranch
	}
	if err := self.checkContextEditBranch(branch, byId); err != nil {
		return nil, errHarnessCompactionNoBranch
	}
	if err := branch.packTargets(self.harness.settings.ContextEditTargetCount); err != nil {
		return nil, errHarnessCompactionNoBranch
	}
	return &harnessCompactionPlan{journal: journal, branch: branch, byId: byId}, nil
}

// Whether a compaction's branch can be planned now, before its summary is asked for.
func (self *harnessAgent) planCompactionBranch(nodes []*harnessContextNode, lead *harnessCompactionLead, cut int, leaf string, system string,
	summary string) error {
	_, err := self.planCompaction(nodes, lead, cut, leaf, system, summary)
	return err
}

// Takes a compaction's branch (the file header's summary and branch rows): the context from nodes[lead.pinned] up to
// nodes[cut] gives way to summary. Answers the first kept entry's id, the summary's where nothing is kept, and the id of
// the branch's first entry, which the session shows the compaction by;
// errHarnessCompactionNoBranch where the journal or the path takes no branch, or the leaf moved, nothing journaled;
// another error where a branch's entry did not journal, the leaf left where it was.
func (self *harnessAgent) compactByBranch(ctx context.Context, nodes []*harnessContextNode, lead *harnessCompactionLead, cut int,
	summary string, leaf string, system string) (firstKept string, entryId string, err error) {
	plan, err := self.planCompaction(nodes, lead, cut, leaf, system, summary)
	if err != nil {
		return "", "", err
	}
	branch := plan.branch
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId != leaf || self.systemNodeId != system
	}() {
		return "", "", errHarnessCompactionNoBranch
	}
	runId := self.run.Id()
	for _, node := range branch.entries {
		journalNode := &HarnessJournalNode{RunId: runId, AgentId: self.id, Entry: node.entry, Tainted: branch.tainted, Marks: branch.marks,
			Untrusted: node.untrusted, Sender: node.sender, Tool: node.tool}
		if err := plan.journal.journalCopy(ctx, journalNode); err != nil {
			return "", "", fmt.Errorf("the compaction did not journal, so nothing is sent: %w", err)
		}
	}
	// the context the next request carries: what led it before the branch hangs, then the branch's context nodes, each
	// copy in its original's place
	byOriginal := map[string]*harnessContextNode{}
	for _, node := range nodes {
		byOriginal[node.entry.Id()] = node
	}
	onBranch := map[string]bool{}
	for _, node := range branch.entries {
		if node.copyOf != "" {
			onBranch[node.copyOf] = true
		}
	}
	kept := []*harnessContextNode{}
	for _, node := range nodes[:lead.pinned] {
		if !onBranch[node.entry.Id()] {
			kept = append(kept, node)
		}
	}
	for _, node := range branch.entries[1:] {
		if node.copyOf == "" {
			kept = append(kept, &harnessContextNode{entry: node.entry, tokens: self.entryTokens(node.entry)})
			if firstKept == "" && cut == len(nodes) {
				firstKept = node.entry.Id()
			}
			continue
		}
		if cut < len(nodes) && node.copyOf == nodes[cut].entry.Id() {
			firstKept = node.entry.Id()
		}
		like := byOriginal[node.copyOf]
		if like == nil {
			// a system message, a model change or a custom entry: no context node
			continue
		}
		kept = append(kept, &harnessContextNode{entry: node.entry, tokens: self.entryTokens(node.entry),
			needsCacheSaltPatch: like.needsCacheSaltPatch, needsStrengthPatch: like.needsStrengthPatch, needsToolsLoadPatch: like.needsToolsLoadPatch})
	}
	tail := branch.entries[len(branch.entries)-1].entry.Id()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leafNodeId = tail
	self.systemNodeId = branch.newSystemId
	self.contextNodes = kept
	for _, node := range branch.entries {
		if node.copyOf != "" && node.authority != harnessContextEditUnknown {
			if self.contextEdit.authority == nil {
				self.contextEdit.authority = map[string]harnessContextEditAuthority{}
			}
			self.contextEdit.authority[node.entry.Id()] = node.authority
		}
	}
	return firstKept, branch.entries[0].entry.Id(), nil
}

// The openings among nodes, in order: what a fallback compaction writes again after Pi's compaction entry.
func harnessOpeningTexts(nodes []*harnessContextNode) []string {
	texts := []string{}
	for _, node := range nodes {
		if harnessIsCustomMessageOf(node.entry, harnessOpeningCustomType) {
			text := ""
			json.Unmarshal(node.entry.Field("content"), &text)
			if text != "" && !slices.Contains(texts, text) {
				texts = append(texts, text)
			}
		}
	}
	return texts
}
