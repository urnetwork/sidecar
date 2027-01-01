//go:build !ios_extension && !sidecar_http

// context_edit(op, ids?, summary?) on a weak agent's loop (HARNESS-MODES's runtime contracts, DESIGN-COMPUTE §7.4's
// Modes, §7.5, §24.4, Q-HARN-30). The tool is weak-only and W: a strong set never declares it (HarnessToolSpec.WeakOnly),
// and a call from an agent that is not weak is refused.
//
//	drop       replaces earlier tool results in the model's view with a one-line stub naming the tool and the size
//	shorten    keeps a result's first and last lines
//	summarize  replaces finished turns with the agent's summary, fenced as the agent's own text
//
// The system prompt, the skill, the person's messages and answers to ask_person, an approval's outcome, a call without
// its result and the current turn are never targets; one protected or unknown id refuses the whole call. Whether a
// result records an approval or the person's answer comes from what its call did as the loop observed it
// (harnessCallResult.authority): only an R or W call other than ask_person that presented nothing to the gate is
// ordinary, and anything else, a result from before a reopen included, is protected.
//
// A call is checked whole when it runs, against the turn as it will settle, and the edit is taken once the turn's
// results are journaled: the planner (harness_context_projection.go) plans a new Pi branch from the leaf, whose start
// entry names the leaf it leaves and its own last entry, then copies the path from the first edited turn on, edited,
// with fresh ids; the branch is checked again, journaled entry by entry through the session journal as the run's
// writer, a copy telling the recorder of no new prompt or tool call (harness_record.go's journalCopy), and only then
// does the agent's leaf move to it, so the next request renders from the edited view. The original entries stay as
// they were, so history, `ur harness show` and a rebuild of every earlier call read them, and the run's taint and
// private mark are the run's, which no edit changes. A branch whose last entry did not reach the journal is not
// taken: reopen goes back to the leaf its start names. Compaction (harness_compact.go) stays the backstop at its
// threshold, and a provider's window refusal still compacts.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// The model's instructions for context_edit, fixed by the build.
const harnessContextEditDescription = "Trim your own context. op drop replaces earlier tool results with a one-line " +
	"stub naming the tool and its size; shorten keeps a result's first and last lines; summarize replaces finished " +
	"turns with your summary. ids name results by their tool call ids, and turns by the id of one of their calls; " +
	"summarize with no ids takes your last finished turn. The edit applies from your next request and the full record " +
	"keeps what it replaces. The system prompt, the skill, the person's messages, approvals' outcomes and this turn " +
	"cannot be edited, and one id that cannot be edited refuses the whole call."

var (
	// A context_edit call that is not a weak agent's own.
	errHarnessContextEditCaller = errors.New("context_edit runs only in a weak agent's own call")
	// A context_edit call whose arguments are not an op with ids or a summary within the Harness's limits.
	errHarnessContextEditArgs = errors.New("context_edit takes op, then ids or a summary, within the Harness's limits")
	// A run whose journal cannot branch its context.
	errHarnessContextEditUnwired = errors.New("this run's journal cannot branch its context, so nothing is edited")
	// A second context_edit call in one turn.
	errHarnessContextEditPending = errors.New("one context_edit applies per turn, and this turn has one")
)

// The journal a context_edit branches through: the session journal (harness_record.go).
type harnessContextEditJournal interface {
	// The nodes of the path from key to its root, root first, as journaled.
	branchPath(runId Id, key string) ([]*HarnessJournalNode, error)
	// Journals a branch's node, durable when it returns, telling the recorder of no new prompt or tool call.
	journalCopy(ctx context.Context, node *HarnessJournalNode) error
	// Whether the run holds a node keyed key on any of its branches.
	holdsKey(runId Id, key string) bool
}

// An accepted edit waiting for its turn's results: the turn's assistant entry, the call and its arguments.
type harnessContextEditPending struct {
	turnId string
	callId string
	args   *harnessContextEditArgs
}

// What context_edit holds for one agent, under the agent's stateLock.
type harnessContextEditState struct {
	// the edit the current turn accepted, nil for none
	pending *harnessContextEditPending
	// the native evidence of the run's tool results this agent journaled, by entry id; an entry not here is unknown
	authority map[string]harnessContextEditAuthority
}

// Registers context_edit for both profiles, declared only by weak agents.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     harnessToolContextEdit,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		WeakOnly: true,
		New:      newHarnessContextEditTool,
	})
}

// The context_edit tool of one Harness.
type harnessContextEditTool struct {
	harness *Harness
	schema  []byte
}

// The tool for harness, its schema taking the Harness's limits.
func newHarnessContextEditTool(harness *Harness) (HarnessTool, error) {
	if harness == nil || harness.settings == nil {
		return nil, ErrHarnessToolOff
	}
	settings := harness.settings
	schema := fmt.Appendf(nil, `{"type":"object","properties":{"op":{"type":"string","enum":["drop","shorten","summarize"]},`+
		`"ids":{"type":"array","maxItems":%d,"items":{"type":"string","minLength":1,"maxLength":%d}},`+
		`"summary":{"type":"string","maxLength":%d}},"required":["op"],"additionalProperties":false}`,
		max(settings.ContextEditIdCount, 0), max(settings.ContextEditIdByteCount, 0), max(settings.ContextEditSummaryByteCount, 0))
	return &harnessContextEditTool{harness: harness, schema: schema}, nil
}

// The tool's registered name.
func (self *harnessContextEditTool) Name() string { return harnessToolContextEdit }

// The model's instructions for editing its context.
func (self *harnessContextEditTool) Description() string { return harnessContextEditDescription }

// The argument schema under the Harness's limits.
func (self *harnessContextEditTool) Schema() []byte { return self.schema }

// Sequential, so the turn's results before the call are journaled when it checks the edit against them.
func (self *harnessContextEditTool) Mode() string { return HarnessToolSequential }

// W: an edit changes what the agent's next request carries.
func (self *harnessContextEditTool) Tier() string { return HarnessToolTierWrite }

// Checks the edit whole against the turn as it will settle and accepts it for the turn's end, or refuses it.
func (self *harnessContextEditTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil, errHarnessContextEditCaller
	}
	agent, ok := self.harness.agentOf(call.AgentId())
	if !ok || agent.isClosed() || agent.run != call.Run() || agent.profile != call.Profile() || !agent.weakHarness() {
		return nil, errHarnessContextEditCaller
	}
	parsed, err := harnessContextEditArgsOf(self.harness.settings, args)
	if err != nil {
		return nil, err
	}
	if err := agent.acceptContextEdit(callId, parsed); err != nil {
		if errors.Is(err, errHarnessContextEditRefused) {
			return nil, fmt.Errorf("%w: an id is protected, unfinished, ambiguous or not in your context, so nothing changed", err)
		}
		return nil, err
	}
	targets := "your last finished turn"
	if 0 < len(parsed.Ids) {
		targets = strings.Join(parsed.Ids, ", ")
	}
	text := fmt.Sprintf("Accepted %s of %s. From your next request your context shows the edit, and the full record "+
		"keeps what it replaces. If this turn's results cannot be carried onto the edited context, it stays as it is.",
		parsed.Op, targets)
	return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}, nil
}

// The arguments args gives, as the schema bounds them: drop and shorten name one to ContextEditIdCount ids,
// summarize names up to that many with a summary of at most ContextEditSummaryByteCount bytes, each id one to
// ContextEditIdByteCount bytes of UTF-8, and nothing else.
func harnessContextEditArgsOf(settings *HarnessSettings, raw []byte) (*harnessContextEditArgs, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value json.RawMessage
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: %v", errHarnessContextEditArgs, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: more after the arguments", errHarnessContextEditArgs)
	}
	args, err := parseHarnessContextEditArgs(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHarnessContextEditArgs, err)
	}
	switch args.Op {
	case "drop", "shorten":
		if len(args.Ids) == 0 || args.Summary != "" {
			return nil, fmt.Errorf("%w: %s takes ids and no summary", errHarnessContextEditArgs, args.Op)
		}
	case "summarize":
		if strings.TrimSpace(args.Summary) == "" || settings.ContextEditSummaryByteCount < len(args.Summary) ||
			!utf8.ValidString(args.Summary) {
			return nil, fmt.Errorf("%w: a summary of %d bytes, of 1 to %d", errHarnessContextEditArgs, len(args.Summary),
				settings.ContextEditSummaryByteCount)
		}
	default:
		return nil, fmt.Errorf("%w: op %q", errHarnessContextEditArgs, args.Op)
	}
	if settings.ContextEditIdCount < len(args.Ids) {
		return nil, fmt.Errorf("%w: %d ids, of at most %d", errHarnessContextEditArgs, len(args.Ids), settings.ContextEditIdCount)
	}
	for _, id := range args.Ids {
		if id == "" || settings.ContextEditIdByteCount < len(id) || !utf8.ValidString(id) {
			return nil, fmt.Errorf("%w: an id of %d bytes, of 1 to %d", errHarnessContextEditArgs, len(id), settings.ContextEditIdByteCount)
		}
	}
	return args, nil
}

// The evidence call gives of whether its result records an approval or the person's words: an approval where it
// presented an action to the gate, the person's for ask_person, whose result is the person's answer, ordinary for any
// other R or W call that did not, unknown where its tier never resolved.
func harnessContextEditAuthorityOf(call *HarnessCall) harnessContextEditAuthority {
	switch {
	case call == nil:
		return harnessContextEditUnknown
	case call.gated.Load():
		return harnessContextEditApproval
	case call.toolName == HarnessToolAskPerson:
		return harnessContextEditPerson
	case call.tier == HarnessToolTierRead || call.tier == HarnessToolTierWrite:
		return harnessContextEditOrdinary
	}
	return harnessContextEditUnknown
}

// Fresh entry ids for one branch: none that taken holds, and none issued twice, so the planner never refuses a branch
// for an id it was given.
func harnessContextEditIds(taken func(id string) bool) func() string {
	issued := map[string]bool{}
	return func() string {
		for {
			if id := NewHarnessPiEntryId(); !issued[id] && !taken(id) {
				issued[id] = true
				return id
			}
		}
	}
}

// Keeps the evidence of the tool result journaled as entryId.
func (self *harnessAgent) noteContextEditAuthority(entryId string, authority harnessContextEditAuthority) {
	if authority == harnessContextEditUnknown {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.contextEdit.authority == nil {
		self.contextEdit.authority = map[string]harnessContextEditAuthority{}
	}
	self.contextEdit.authority[entryId] = authority
}

// The planner's path of nodes: each with its trust, its tool and the evidence this agent holds. A node another run
// journaled, or whose native authorship the reader could not establish, is no target, and the second index answers
// the nodes by entry id for the branch's checks.
func (self *harnessAgent) contextEditPath(nodes []*HarnessJournalNode) ([]*harnessContextEditNode, map[string]*HarnessJournalNode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path := make([]*harnessContextEditNode, 0, len(nodes))
	byId := map[string]*HarnessJournalNode{}
	for _, node := range nodes {
		if node == nil || node.Entry == nil {
			continue
		}
		byId[node.Entry.Id()] = node
		editNode := &harnessContextEditNode{entry: node.Entry, untrusted: node.Untrusted, sender: node.Sender}
		if node.RunId == self.run.Id() && !node.untrustedAccounting {
			editNode.authority = self.contextEdit.authority[node.Entry.Id()]
			if node.Tool != nil {
				tool := *node.Tool
				tool.SearchStub = bytes.Clone(node.Tool.SearchStub)
				editNode.tool = &tool
			}
		}
		path = append(path, editNode)
	}
	return path, byId
}

// Checks the edit of a call in this turn whole, against the turn's results as they will settle, and keeps it for the
// turn's end. The results the batch has not journaled yet are planned as the tools the calls name, which is what the
// real ones are checked as again when the edit is taken.
func (self *harnessAgent) acceptContextEdit(callId string, args *harnessContextEditArgs) error {
	journal, ok := self.harness.journal.(harnessContextEditJournal)
	if !ok {
		return errHarnessContextEditUnwired
	}
	leaf, system, toolSet := func() (string, string, *harnessToolSet) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId, self.systemNodeId, self.toolSet
	}()
	nodes, err := journal.branchPath(self.run.Id(), leaf)
	if err != nil {
		return fmt.Errorf("%w: %w", errHarnessContextEditUnwired, err)
	}
	path, _ := self.contextEditPath(nodes)
	turn := -1
	for i := len(path) - 1; 0 <= i; i-- {
		if message := path[i].entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant {
			turn = i
			break
		}
	}
	if turn < 0 {
		return errHarnessContextEditRefused
	}
	calls := path[turn].entry.Message().ToolCalls()
	settled := len(path) - turn - 1
	if !slices.ContainsFunc(calls, func(call *HarnessPiToolCall) bool {
		return call != nil && call.Id == callId && call.Name == harnessToolContextEdit
	}) || len(calls) < settled {
		return errHarnessContextEditRefused
	}
	turnId := path[turn].entry.Id()
	seen := map[string]bool{}
	for _, node := range path {
		seen[node.entry.Id()] = true
	}
	now := self.harness.clock.Now()
	parentId := path[len(path)-1].entry.Id()
	for _, toolCall := range calls[settled:] {
		id := NewHarnessPiEntryId()
		for seen[id] {
			id = NewHarnessPiEntryId()
		}
		seen[id] = true
		_, spec, held := toolSet.tool(toolCall.Name)
		message := NewHarnessPiToolResultMessage(toolCall.Id, toolCall.Name, []*HarnessPiBlock{NewHarnessPiTextBlock("")}, nil,
			false, now.UnixMilli())
		path = append(path, &harnessContextEditNode{entry: NewHarnessPiMessageEntry(id, parentId, now, message),
			tool: &HarnessJournalTool{Name: toolCall.Name, BuiltIn: held && spec.BuiltIn}})
		parentId = id
	}
	marks, err := self.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	if _, err := planHarnessContextEdit(path, system, turnId, args, self.run.Tainted(), marks,
		self.harness.settings.ContextEditSummaryByteCount, now, harnessContextEditIds(func(id string) bool { return seen[id] })); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if pending := self.contextEdit.pending; pending != nil && pending.turnId == turnId {
		return errHarnessContextEditPending
	}
	if self.leafNodeId != leaf || self.systemNodeId != system {
		return errHarnessToolLoadSnapshot
	}
	// an edit a turn that ended early left behind is replaced, never applied to a later turn
	self.contextEdit.pending = &harnessContextEditPending{turnId: turnId, callId: callId, args: args}
	return nil
}

// Takes the edit the turn accepted, once its results are journaled, as the file header says. An edit that no longer
// holds is not taken, logged, and the context stays as it is; an error only where a branch's entry did not journal,
// which ends the run with the leaf where it was.
func (self *harnessAgent) applyContextEdit(ctx context.Context) error {
	pending, leaf, system := func() (*harnessContextEditPending, string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		pending := self.contextEdit.pending
		self.contextEdit.pending = nil
		return pending, self.leafNodeId, self.systemNodeId
	}()
	if pending == nil {
		return nil
	}
	journal, ok := self.harness.journal.(harnessContextEditJournal)
	if !ok || !self.weakHarness() {
		self.harness.log.Warningf("[harness]a context edit was not taken: %v", errHarnessContextEditCaller)
		return nil
	}
	nodes, err := journal.branchPath(self.run.Id(), leaf)
	if err != nil {
		self.harness.log.Warningf("[harness]a context edit was not taken: %v", err)
		return nil
	}
	path, byId := self.contextEditPath(nodes)
	return self.commitContextEdit(ctx, journal, pending, path, byId, leaf, system)
}

// Automatic clearing and a model's context edit use the same branch validation,
// retention rules, journal copies and final leaf check.
func (self *harnessAgent) commitContextEdit(ctx context.Context, journal harnessContextEditJournal, pending *harnessContextEditPending, path []*harnessContextEditNode, byId map[string]*HarnessJournalNode, leaf, system string) error {
	marks, err := self.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	tainted := self.run.Tainted()
	runId := self.run.Id()
	// a copy's id is new to the whole run, the branches off the path included, not just to the path
	nextId := harnessContextEditIds(func(id string) bool {
		return journal.holdsKey(runId, id) || !self.entryIds.reserve(id)
	})
	branch, err := planHarnessContextEdit(path, system, pending.turnId, pending.args, tainted, marks,
		self.harness.settings.ContextEditSummaryByteCount, self.harness.clock.Now(), nextId)
	if err == nil {
		err = self.checkContextEditBranch(branch, byId)
	}
	if err == nil {
		err = branch.packTargets(self.harness.settings.ContextEditTargetCount)
	}
	if err != nil {
		self.harness.log.Warningf("[harness]a context edit was not taken: %v", err)
		return nil
	}
	tail := branch.entries[len(branch.entries)-1].entry.Id()
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId != leaf || self.systemNodeId != system
	}() {
		self.harness.log.Warningf("[harness]a context edit was not taken: %v", errHarnessToolLoadSnapshot)
		return nil
	}
	for _, node := range branch.entries {
		journalNode := &HarnessJournalNode{RunId: self.run.Id(), AgentId: self.id, Entry: node.entry, Tainted: tainted, Marks: marks,
			Untrusted: node.untrusted, Sender: node.sender, Tool: node.tool}
		if err := journal.journalCopy(ctx, journalNode); err != nil {
			return fmt.Errorf("the context edit did not journal, so nothing is sent: %w", err)
		}
	}
	contextNodes := self.contextEditNodes(branch)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leafNodeId = tail
	self.systemNodeId = branch.newSystemId
	self.contextNodes = contextNodes
	self.noteCacheBreakWithLock(InferCacheBreakClearing)
	for _, node := range branch.entries {
		if node.copyOf != "" && node.authority != harnessContextEditUnknown {
			if self.contextEdit.authority == nil {
				self.contextEdit.authority = map[string]harnessContextEditAuthority{}
			}
			self.contextEdit.authority[node.entry.Id()] = node.authority
		}
	}
	return nil
}

// Checks a planned branch before any of it journals: its start hangs from a node of this run that the reader holds as
// native, every entry it copies is such a node holding its text, and it keeps the run's taint and marks.
func (self *harnessAgent) checkContextEditBranch(branch *harnessContextEditBranch, byId map[string]*HarnessJournalNode) error {
	if branch == nil || len(branch.entries) < 2 {
		return errHarnessContextEditRefused
	}
	start, ok := harnessContextEditStartOf(branch.entries[0].entry)
	parentId, parented := branch.entries[0].entry.ParentId()
	parent := byId[parentId]
	if !ok || !parented || parent == nil || parent.RunId != self.run.Id() || parent.untrustedAccounting ||
		start.Tail != branch.entries[len(branch.entries)-1].entry.Id() || start.From != branch.previousLeafId {
		return errHarnessContextEditRefused
	}
	if branch.tainted != self.run.Tainted() {
		return errHarnessContextEditRefused
	}
	for _, node := range branch.entries[1:] {
		if node.copyOf == "" {
			continue
		}
		original := byId[node.copyOf]
		if original == nil || original.RunId != self.run.Id() || original.untrustedAccounting || original.released {
			return errHarnessContextEditRefused
		}
	}
	return nil
}

// The context the next request carries once branch is taken: the nodes before its first copied entry, then its
// messages, the Harness's own notes among them and its summaries, each copy keeping its original's place before the
// run's patches.
func (self *harnessAgent) contextEditNodes(branch *harnessContextEditBranch) []*harnessContextNode {
	replaced := map[string]bool{}
	for _, node := range branch.entries {
		if node.copyOf != "" {
			replaced[node.copyOf] = true
		}
	}
	for _, target := range func() []string {
		start, _ := harnessContextEditStartOf(branch.entries[0].entry)
		return start.targets()
	}() {
		replaced[target] = true
	}
	current := func() []*harnessContextNode {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.contextNodes)
	}()
	at := slices.IndexFunc(current, func(node *harnessContextNode) bool { return replaced[node.entry.Id()] })
	if at < 0 {
		at = len(current)
	}
	byOriginal := map[string]*harnessContextNode{}
	for _, node := range current[at:] {
		byOriginal[node.entry.Id()] = node
	}
	nodes := slices.Clone(current[:at])
	var first *harnessContextNode
	if at < len(current) {
		first = current[at]
	}
	for _, node := range branch.entries[1:] {
		entry := node.entry
		message := entry.Message()
		like := byOriginal[node.copyOf]
		if message != nil && message.Role() == HarnessPiRoleSystem {
			continue
		}
		if entry.Type() != HarnessPiEntryBranchSummary && message == nil && like == nil {
			// a model change or a custom entry: no context node, where a reminder or a deadline's line is one
			continue
		}
		next := &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)}
		if like == nil {
			like = first
		}
		if like != nil {
			next.needsCacheSaltPatch, next.needsStrengthPatch, next.needsToolsLoadPatch = like.needsCacheSaltPatch, like.needsStrengthPatch,
				like.needsToolsLoadPatch
		}
		nodes = append(nodes, next)
	}
	return nodes
}

// The path to key through keyNodes, root first, as reopen reads it: ending where a parent this run did not journal
// begins, a continuation's root.
func harnessJournalPathTo(keyNodes map[string]*HarnessJournalNode, key string) []*HarnessJournalNode {
	path := []*HarnessJournalNode{}
	seen := map[string]bool{}
	for key != "" && !seen[key] {
		node, ok := keyNodes[key]
		if !ok {
			break
		}
		seen[key] = true
		path = append(path, node)
		key, _ = node.Entry.ParentId()
	}
	slices.Reverse(path)
	return path
}

// The path a reopened run takes: path, or where a context_edit branch on it did not reach the journal whole, the path to
// the leaf its start names, which held before it.
func harnessCompleteContextEditPath(path []*HarnessJournalNode, keyNodes map[string]*HarnessJournalNode) []*HarnessJournalNode {
	for range len(keyNodes) + 1 {
		from, complete := "", true
		for i, node := range path {
			start, ok := harnessContextEditStartOf(node.Entry)
			if !ok || node.untrustedAccounting {
				// only the run's own writer starts a branch
				continue
			}
			if start.Tail == "" || !slices.ContainsFunc(path[i+1:], func(later *HarnessJournalNode) bool {
				return later.Entry.Id() == start.Tail
			}) {
				from, complete = start.From, false
				break
			}
		}
		if complete {
			return path
		}
		path = harnessJournalPathTo(keyNodes, from)
	}
	return nil
}

// The entry ids of nodes that a context_edit branch copied: on a whole branch, the entries from its start to its last,
// and on one whose last did not journal, everything under its start. A copy is no new usage, turn or work report.
func harnessContextEditCopies(nodes []*HarnessJournalNode) map[string]bool {
	keyNodes := map[string]*HarnessJournalNode{}
	children := map[string][]string{}
	for _, node := range nodes {
		if node == nil || node.Entry == nil {
			continue
		}
		keyNodes[node.Entry.Id()] = node
		if parentId, ok := node.Entry.ParentId(); ok {
			children[parentId] = append(children[parentId], node.Entry.Id())
		}
	}
	copies := map[string]bool{}
	for id, node := range keyNodes {
		start, ok := harnessContextEditStartOf(node.Entry)
		if !ok || node.untrustedAccounting {
			continue
		}
		if _, whole := keyNodes[start.Tail]; whole && start.Tail != "" {
			// the chain from its last entry up to its start, and nothing where the last does not hang from the start
			chain := []string{}
			seen := map[string]bool{}
			for key := start.Tail; key != "" && !seen[key]; {
				if key == id {
					for _, copied := range chain {
						copies[copied] = true
					}
					break
				}
				seen[key] = true
				copied, held := keyNodes[key]
				if !held {
					break
				}
				chain = append(chain, key)
				key, _ = copied.Entry.ParentId()
			}
			continue
		}
		pending := slices.Clone(children[id])
		for 0 < len(pending) {
			key := pending[0]
			pending = pending[1:]
			if copies[key] {
				continue
			}
			copies[key] = true
			pending = append(pending, children[key]...)
		}
	}
	return copies
}

// nodes without the entries context_edit branches copied.
func harnessWithoutContextEditCopies(nodes []*HarnessJournalNode) []*HarnessJournalNode {
	copies := harnessContextEditCopies(nodes)
	if len(copies) == 0 {
		return nodes
	}
	return slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
		return node != nil && node.Entry != nil && copies[node.Entry.Id()]
	})
}
