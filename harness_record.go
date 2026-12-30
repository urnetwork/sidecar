//go:build !ios_extension && !sidecar_http

// Recording a Harness run (DESIGN-COMPUTE §7.7, §24.4-§24.6, §6.8, §21.6, D-HARN-3, R-HARN-8, R-CTXH-1, IC-19;
// HARN-M11-08): a Harness run is recorded natively in sidecar (DESIGN §16.7 and Appendix D).
//
//	journal   harnessSessionJournal is the Harness's HarnessContextJournal over CTXH's SessionJournal and the harness-3
//	          renderer: each node the loop journals becomes a session_entry of its run (SessionNodeOfHarness), its tool
//	          result kept in the form its tool's registration gives (§24.9: a built-in's keep: false a stub, web
//	          search's among them, whose stub is SRCH's), durable before Journal returns; each request is harness-3's
//	          render of the run's path from the input node to its root, as the loop journaled it, so what is sent is
//	          what the record rebuilds wherever no redaction or stub marks a node, and the call's CallContext names
//	          its input and system nodes, harness-3, the params and the request_sha256 of the path as recorded
//	recorder  harnessRecorder writes the run's own entries beside them, observing the Harness's events in their
//	          order: a stage-1 context at the run's first prompt (harness ur, its version, the agent's label,
//	          the model, the title) and a stage-2 at each model change, carrying the run's prompts that none before it
//	          holds (RECORD.md section 4.3); each tool call a tool_call with empty input and output, its header's content a ContentRef to the
//	          session entry that holds its result and details, the action id joining them (RecordToolActionId); each
//	          model call a model_call (InferModelCall, §6.8) with its CallContext, written only after its context's
//	          nodes and its response's node are journaled; at each idle a coverage entry, source harness, and a cost
//	          entry. Prompts and titles are redacted before they seal (DESIGN §16.7); a lost record write is the run's
//	          gap, never silence
//
// On a Sidecar both are wired as Harness sources (RegisterHarnessSources), each reading the network's journal, record
// and spool at use, so a Harness built before enrollment records once the network holds them. An enclave's runs are
// its sponsor's and go to their vault as any of their devices' do, with no code here.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The name recorded in native context and coverage entries.
const harnessRecordHarness = HarnessRunHarnessName

var (
	// A node the session journal cannot take: its continuation's parent, or the journal itself, is not there.
	ErrHarnessJournalUnwired = errors.New("the session journal is not available, so nothing is journaled or sent")
)

// The session journal as the Harness's journal writes through it: *SessionJournal, or a test's.
type harnessSessionStore interface {
	Journal(ctx context.Context, run *SessionRun, nodes ...*SessionNode) ([]*SessionJournaled, error)
	Node(runId Id, key string) (Id, [sha256.Size]byte, bool)
	restoreRecordedWorkNode(runId Id, key string, recorded *sessionRecordedNode) error
	TurnEnd(ctx context.Context, runId Id) error
	checkItem(runId Id, node *SessionNode) error
}

var _ harnessSessionStore = (*SessionJournal)(nil)

// One node as the journal holds it in memory: the loop's node, and what the session journal made of it.
type harnessSessionNode struct {
	node      *HarnessJournalNode
	journaled *SessionJournaled
	native    *SessionJournal
	// its place on its path, the root's 1, 0 before a render finds it; under the journal's lock
	depth int
	// its place in a context, nil before its first render (harness_record_render.go)
	shape atomic.Pointer[harnessNodeShape]
	// the hash of its text, where the text was released to the session (harness_record_release.go), nil where it is held
	textSha256 *[sha256.Size]byte
	// The vault a continuation read and verified the node in when it took it (session_continue.go), zero for a node no
	// continuation took.
	continuedLogId Id
}

// One run's nodes, by key, and its last call's context.
type harnessSessionRun struct {
	keyNodes map[string]*harnessSessionNode
	// the nodes of other runs its path goes on into, where it continues one (harness_run_forget.go)
	inherited map[string]*harnessSessionNode
	// journaled here and not closed since
	open bool
	// continuations now starting from its adopted nodes
	adoptionCount int
	call          *protocol.CallContext
	// the last call's render, under its own lock, and whether a node it holds was replaced since
	render   harnessRunRender
	replaced bool
	release  harnessTextRelease
}

// The Harness's context journal over CTXH's session journal and harness-3.
type harnessSessionJournal struct {
	store    func() (harnessSessionStore, error)
	renderer SessionRenderer
	// told of each node once it is journaled, nil for none
	recorder *harnessRecorder
	// reads released text back, nil for none, which releases none
	reader harnessNodeReader

	stateLock sync.Mutex
	runs      map[Id]*harnessSessionRun
}

var _ HarnessContextJournal = (*harnessSessionJournal)(nil)

// A journal over the store store answers at use, rendering with harness-3.
func newHarnessSessionJournal(store func() (harnessSessionStore, error)) *harnessSessionJournal {
	renderer, err := SessionRendererOf(SessionRendererHarness3)
	if err != nil {
		// every build holds harness-3
		panic(err)
	}
	return &harnessSessionJournal{store: store, renderer: renderer, runs: map[Id]*harnessSessionRun{}}
}

// The tool result a node holds, as the session journal keeps it: its tool's name, whether it is built in and whether
// its details said keep: false.
func harnessSessionToolOf(node *HarnessJournalNode) *SessionToolResult {
	if node.Tool == nil {
		return nil
	}
	return &SessionToolResult{Name: node.Tool.Name, BuiltIn: node.Tool.BuiltIn, KeepFalse: node.Tool.KeepFalse,
		SearchStub: node.Tool.SearchStub, MailReference: HarnessMailReference(node)}
}

// The run and session node of a loop's node: SessionNodeOfHarness, or for a continuation's root, the other run's node
// it continues as the session journal keyed it.
func (self *harnessSessionJournal) sessionNodeOf(store harnessSessionStore, node *HarnessJournalNode) (*SessionRun, *SessionNode, error) {
	tool := harnessSessionToolOf(node)
	if node.ParentRunId == nil {
		return SessionNodeOfHarness(node, tool)
	}
	parentKey, ok := node.Entry.ParentId()
	if !ok {
		return nil, nil, fmt.Errorf("%w: a continuation's root names no node", ErrSessionNodeRefused)
	}
	var parentNodeId Id
	var chain [sha256.Size]byte
	if held, ok := self.heldNode(*node.ParentRunId, parentKey); ok {
		// an open run's, or one whose path a continuation took in (session_continue.go)
		parentNodeId, chain = held.journaled.NodeId, held.journaled.ChainSha256
	} else if parentNodeId, chain, ok = store.Node(*node.ParentRunId, parentKey); !ok {
		return nil, nil, fmt.Errorf("%w: the continued run's node is not journaled here", ErrSessionNodeRefused)
	}
	// the root is the continuation's own: its parent named by the other run's node, never by its key in this run
	root := &HarnessJournalNode{names: node.names, session: node.session, RunId: node.RunId, AgentId: node.AgentId, Entry: harnessSessionRootEntry(node.Entry), Tainted: node.Tainted,
		Marks: node.Marks, Untrusted: node.Untrusted, Sender: node.Sender, Tool: node.Tool,
		ProgramId: node.ProgramId, scheduleId: node.scheduleId}
	run, sessionNode, err := SessionNodeOfHarness(root, tool)
	if err != nil {
		return nil, nil, err
	}
	parentRunId := *node.ParentRunId
	sessionNode.ParentKey = ""
	sessionNode.ParentRunId = &parentRunId
	sessionNode.ParentNodeId = &parentNodeId
	sessionNode.ParentChainSha256 = chain[:]
	return run, sessionNode, nil
}

// Copies an entry as a session root, leaving the original parent link intact.
func harnessSessionRootEntry(entry *HarnessPiEntry) *HarnessPiEntry {
	root := entry.Clone()
	root.object.remove("parentId")
	return root
}

// Checks runId's proposed system item's redacted format without consuming the run budget or writing anything.
func (self *harnessSessionJournal) checkSystemItem(runId Id, entry *HarnessPiEntry, continued bool) error {
	store, err := self.store()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessJournalUnwired, err)
	}
	if continued {
		entry = harnessSessionRootEntry(entry)
	}
	item, err := entry.Json()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
	}
	return store.checkItem(runId, &SessionNode{Item: item})
}

// Journals node through the session journal, durable when it returns, and tells the recorder.
func (self *harnessSessionJournal) Journal(ctx context.Context, node *HarnessJournalNode) error {
	return self.journal(ctx, node, true)
}

// Journals a context_edit branch's node as Journal does, but as a copy (harness_context_edit.go): the recorder is not
// told, since a copied prompt, response or tool result is no new prompt, call or tool execution, and no call's receipt
// takes it. The copy is the run's own session entry, signed as any other, and the entry it copies stays as it was.
func (self *harnessSessionJournal) journalCopy(ctx context.Context, node *HarnessJournalNode) error {
	return self.journal(context.WithValue(ctx, harnessTurnAppendKey{}, (*harnessTurnReceipt)(nil)), node, false)
}

// The nodes of the path from key to its root, root first, as this journal holds them, a released one without its text.
func (self *harnessSessionJournal) branchPath(runId Id, key string) ([]*HarnessJournalNode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path, err := self.pathWithLock(runId, key)
	if err != nil {
		return nil, err
	}
	nodes := make([]*HarnessJournalNode, 0, len(path))
	for _, node := range path {
		nodes = append(nodes, node.node)
	}
	return nodes, nil
}

// The answer journaled beside the run's path to the request that asked instruction from leaf, "" for none
// (harness_compact.go's advisoryFrom, which journals only a whole answer).
func (self *harnessSessionJournal) answerAside(runId Id, leaf string, instruction string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, ok := self.runs[runId]
	if !ok {
		return ""
	}
	for _, node := range run.keyNodes {
		answer := node.node.Entry
		requestKey, _ := answer.ParentId()
		asked, held := run.keyNodes[requestKey]
		if !held || !harnessIsCustomMessageOf(answer, harnessCompactionCustomType) || !harnessIsCustomMessageOf(asked.node.Entry, harnessCompactionCustomType) {
			continue
		}
		if parentKey, _ := asked.node.Entry.ParentId(); parentKey == leaf && asked.node.Entry.object.str("content") == instruction {
			return answer.object.str("content")
		}
	}
	return ""
}

// Whether the run holds a node keyed key, on any of its branches.
func (self *harnessSessionJournal) holdsKey(runId Id, key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, ok := self.runs[runId]
	if !ok {
		return false
	}
	_, held := run.keyNodes[key]
	return held
}

// Journals node, telling the recorder only where record.
func (self *harnessSessionJournal) journal(ctx context.Context, node *HarnessJournalNode, record bool) error {
	if node == nil || node.Entry == nil {
		return fmt.Errorf("%w: no entry", ErrSessionNodeRefused)
	}
	var receipt *harnessTurnReceipt
	if offered, _ := ctx.Value(harnessTurnAppendKey{}).(*harnessTurnReceipt); offered != nil {
		// A callback or a retained request context cannot use this invocation's receipt.
		ctx = context.WithValue(ctx, harnessTurnAppendKey{}, (*harnessTurnReceipt)(nil))
		if offered.journal == self && offered.appendClaim.CompareAndSwap(false, true) {
			receipt = offered
		}
	}
	store, err := self.store()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessJournalUnwired, err)
	}
	run, sessionNode, err := self.sessionNodeOf(store, node)
	if err != nil {
		return err
	}
	journaled, err := self.journalNode(ctx, store, run, node, sessionNode, record)
	if err != nil {
		return err
	}
	if len(journaled) != 1 {
		return fmt.Errorf("%w: the journal answered %d nodes for one", ErrSessionNodeRefused, len(journaled))
	}
	native, _ := store.(*SessionJournal)
	committedModelChange := func() *HarnessPiEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		sessionRun := self.runWithLock(node.RunId)
		sessionRun.open = true
		if node.ParentRunId != nil {
			self.inheritWithLock(sessionRun, node)
		}
		held := &harnessSessionNode{node: node, journaled: journaled[0], native: native}
		sessionRun.keyNodes[node.Entry.Id()] = held
		sessionRun.release.added = append(sessionRun.release.added, held)
		if self.recorder != nil && record {
			return harnessModelChangeAfterAppend(sessionRun, node.Entry)
		}
		return nil
	}()
	if receipt != nil {
		receipt.takeAppend(self, native, node, sessionNode, journaled[0])
	}
	if self.recorder != nil && record {
		self.recorder.journaled(node, journaled[0], committedModelChange)
	}
	return nil
}

// Journals the node, a tool's result in one append with its tool_call where the recorder writes to the same record. The
// entries the run queued before it go first, so the tool_call passes none of them.
func (self *harnessSessionJournal) journalNode(ctx context.Context, store harnessSessionStore, run *SessionRun, node *HarnessJournalNode, sessionNode *SessionNode, record bool) ([]*SessionJournaled, error) {
	native, ok := store.(*SessionJournal)
	if ok && self.recorder != nil && record && self.recorder.writesTo(native) {
		if toolCall := self.recorder.toolCallOf(node); toolCall != nil {
			if err := self.recorder.wait(ctx, node.RunId); err != nil {
				return nil, err
			}
			return native.JournalWith(ctx, run, toolCall, sessionNode)
		}
	}
	return store.Journal(ctx, run, sessionNode)
}

// A model change takes effect at its entry, or at the named tail of its system patch chain for a strength transition.
func harnessModelChangeAfterAppend(run *harnessSessionRun, entry *HarnessPiEntry) *HarnessPiEntry {
	if entry.Type() != HarnessPiEntryModelChange && !sessionHarnessIsSystem(entry) {
		return nil
	}
	parentOf := func(entry *HarnessPiEntry) *HarnessPiEntry {
		key, _ := entry.ParentId()
		if parent, ok := run.keyNodes[key]; ok {
			return parent.node.Entry
		}
		return nil
	}
	if entry.Type() == HarnessPiEntryModelChange {
		if _, transition := harnessStrengthTransitionTail(parentOf(entry)); transition {
			return nil
		}
		return entry
	}
	parent := parentOf(entry)
	for parent != nil && sessionHarnessIsSystem(parent) {
		parent = parentOf(parent)
	}
	if parent != nil && parent.Type() == HarnessPiEntryModelChange {
		if tailId, transition := harnessStrengthTransitionTail(parentOf(parent)); transition && tailId == entry.Id() {
			return parent
		}
	}
	return nil
}

// The node of key on the run's paths: its own, or one of a run it continues.
func (self *harnessSessionJournal) nodeWithLock(runId Id, key string) (*harnessSessionNode, bool) {
	sessionRun, ok := self.runs[runId]
	if !ok {
		return nil, false
	}
	if node, ok := sessionRun.keyNodes[key]; ok {
		return node, true
	}
	node, ok := sessionRun.inherited[key]
	return node, ok
}

// The path from the input node to its root, root first, as this journal holds it.
func (self *harnessSessionJournal) pathWithLock(runId Id, inputKey string) ([]*harnessSessionNode, error) {
	path := []*harnessSessionNode{}
	seen := map[string]bool{}
	for key := inputKey; key != ""; {
		if seen[key] {
			return nil, fmt.Errorf("%w: the session tree loops", ErrSessionRenderRefused)
		}
		seen[key] = true
		node, ok := self.nodeWithLock(runId, key)
		if !ok {
			return nil, fmt.Errorf("%w: node %s is not journaled here", ErrSessionRenderRefused, key)
		}
		path = append(path, node)
		key, _ = node.node.Entry.ParentId()
	}
	slices.Reverse(path)
	return path, nil
}

// Whether a held continuation parent sits on a path whose strength transition did not complete.
func (self *harnessSessionJournal) hasInterruptedStrengthTransition(runId Id, inputKey string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run := self.runs[runId]; run == nil || run.keyNodes[inputKey] == nil {
		return false
	}
	path, err := self.pathWithLock(runId, inputKey)
	if err != nil {
		return false
	}
	nodes := make([]*HarnessJournalNode, 0, len(path))
	for _, node := range path {
		nodes = append(nodes, node.node)
	}
	return len(harnessCompleteStrengthPath(nodes)) < len(nodes)
}

// A path's nodes as a render takes them, one of harnessRenderNode for each.
func harnessRenderNodes(path []*harnessSessionNode, recorded bool) ([]*SessionRenderNode, error) {
	nodes := make([]*SessionRenderNode, 0, len(path))
	for _, node := range path {
		renderNode, err := harnessRenderNode(node, recorded)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, renderNode)
	}
	return nodes, nil
}

// A node as a render takes it: live, the entry as the loop journaled it, with its trust, for the request sent; or as
// recorded, the journal's item and parts, for the request's hash, a mail tool's result as its reference, which names
// the hash of the text the model read in the text's place, as a rebuild reads it (§24.9; QD-1631).
func harnessRenderNode(node *harnessSessionNode, recorded bool) (*SessionRenderNode, error) {
	if node.textSha256 != nil {
		return nil, fmt.Errorf("%w: node %s", errHarnessTextAway, node.node.Entry.Id())
	}
	renderNode := &SessionRenderNode{NodeId: node.journaled.NodeId, Type: SessionNodeTypeOfPi(node.node.Entry.Type())}
	if node.node.fileEdit != nil {
		renderNode.Type = SessionNodeFileEdit
	}
	if recorded {
		renderNode.Item = node.journaled.Item
		renderNode.Parts = node.journaled.Parts
		return renderNode, nil
	}
	item, err := SessionHarnessEntryWithTrust(node.node.Entry, node.node.Untrusted, node.node.Sender).Json()
	if err != nil {
		return nil, err
	}
	renderNode.Item = item
	return renderNode, nil
}

// The call's params as CallContext.params holds them: its model, maxima, run, agent and budget, RFC 8785.
func harnessRenderParams(args *HarnessRenderArgs, untrustedResults []Id) ([]byte, error) {
	params := map[string]any{"model": args.Model, "run_id": args.RunId}
	if 0 < args.MaxOutput {
		params["max_output"] = args.MaxOutput
	}
	if args.AgentId != nil {
		params["agent_id"] = *args.AgentId
	}
	if args.Budget != nil {
		params["budget"] = args.Budget
	}
	if len(untrustedResults) != 0 {
		params[sessionHarnessUntrustedToolResultsParam] = untrustedResults
	}
	if args.NoTools {
		params["tool_choice"] = "none"
	}
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	return CanonicalJson(encoded)
}

// The request for a call: harness-3's render of the run's path as the loop journaled it, with the call's params; and
// the call's context, kept for its model_call: its nodes, harness-3, the params and the hash of the path as recorded.
func (self *harnessSessionJournal) Render(ctx context.Context, args *HarnessRenderArgs) (*InferRequest, error) {
	return self.renderTurn(ctx, args, nil)
}

// Renders the original request and optionally retains its native receipt scope from that same view.
func (self *harnessSessionJournal) renderTurn(ctx context.Context, args *HarnessRenderArgs, receipt *harnessTurnReceipt) (*InferRequest, error) {
	if self.recorder != nil {
		// the entries beside the call's context, recorded before it is sent (IC-19)
		if err := self.recorder.wait(ctx, args.RunId); err != nil {
			return nil, err
		}
	}
	request, recorded, err := self.render(ctx, args, receipt)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if sessionRun, ok := self.runs[args.RunId]; ok {
		sessionRun.call = recorded
	}
	return request, nil
}

// Owns the logical request JSON and recorded context of one native render.
type harnessRenderSnapshot struct {
	requestJson []byte
	recorded    *protocol.CallContext
}

// A detached copy of the live request's JSON.
func (self *harnessRenderSnapshot) requestBytes() []byte {
	return slices.Clone(self.requestJson)
}

// A detached copy of the recorded context, including its byte slices.
func (self *harnessRenderSnapshot) recordedContext() *protocol.CallContext {
	return proto.Clone(self.recorded).(*protocol.CallContext)
}

// Captures the native render and recorded context independently of the run's last-call cache.
func (self *harnessSessionJournal) renderSnapshot(args *HarnessRenderArgs) (*harnessRenderSnapshot, error) {
	request, recorded, err := self.render(context.Background(), args, nil)
	if err != nil {
		return nil, err
	}
	requestJson, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	return &harnessRenderSnapshot{requestJson: requestJson, recorded: recorded}, nil
}

// Renders a compaction's summary request beside the run's turns, with the context its model_call records and the vault
// holding the node it ends at, zero where that node is not sealed yet. The run's last rendered call stays its turn's.
func (self *harnessSessionJournal) renderSummary(args *HarnessRenderArgs) (*InferRequest, *protocol.CallContext, Id, error) {
	if self.recorder != nil {
		// as a turn's (renderTurn)
		if err := self.recorder.wait(context.Background(), args.RunId); err != nil {
			return nil, nil, Id{}, err
		}
	}
	request, recorded, err := self.render(context.Background(), args, nil)
	if err != nil {
		return nil, nil, Id{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault := Id{}
	if input, ok := self.nodeWithLock(args.RunId, args.InputNodeId); ok && harnessSealedSessionEntry(input.journaled.Entry) {
		vault = input.journaled.Entry.LogId
	}
	return request, recorded, vault, nil
}

// Renders the live request and its recorded context from the whole path, twice: harness_record_render.go's requests, for
// a renderer it does not go on from and as its tests' reference.
func (self *harnessSessionJournal) renderWhole(path []*harnessSessionNode, system *harnessSessionNode, args *HarnessRenderArgs,
	receipt *harnessTurnReceipt) (*InferRequest, *protocol.CallContext, error) {
	var err error
	systemNodeId := system.journaled.NodeId
	renderer := self.renderer
	// the path's nodes as sent, one per path node, for the receipt's check of each against its recorded form
	var liveNodes []*SessionRenderNode
	render := func(recorded bool) (*SessionRenderInput, error) {
		nodes, err := harnessRenderNodes(path, recorded)
		if err != nil {
			return nil, err
		}
		if !recorded {
			liveNodes = nodes
		}
		byId := map[Id]*SessionRenderNode{}
		for _, node := range nodes {
			byId[node.NodeId] = node
		}
		return renderer.Context(nodes, &systemNodeId, func(nodeId Id) (*SessionRenderNode, bool) {
			node, ok := byId[nodeId]
			return node, ok
		})
	}
	live, err := render(false)
	if err != nil {
		return nil, nil, err
	}
	// Pin the writer trust decision only for tool results in the rendered
	// context, independently of the verifier's later trust state.
	var untrustedResults []Id
	untrustedNodes := map[Id]bool{}
	for _, node := range path {
		if node.node.untrustedAccounting {
			if message := node.node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
				untrustedNodes[node.journaled.NodeId] = true
			}
		}
	}
	for _, node := range live.Nodes {
		if untrustedNodes[node.NodeId] {
			untrustedResults = append(untrustedResults, node.NodeId)
		}
	}
	params, err := harnessRenderParams(args, untrustedResults)
	if err != nil {
		return nil, nil, err
	}
	live.Params = params
	request, err := SessionRenderRequest(renderer, live)
	if err != nil {
		return nil, nil, err
	}
	recorded, err := render(true)
	if err != nil {
		return nil, nil, err
	}
	recorded.Params = params
	hash, err := SessionRequestSha256(renderer, recorded)
	if err != nil {
		return nil, nil, err
	}
	exact := !slices.ContainsFunc(path, func(node *harnessSessionNode) bool { return harnessNodeInexact(node.journaled) })
	input := path[len(path)-1]
	call := &protocol.CallContext{
		InputNodeId:   input.journaled.NodeId.Bytes(),
		SystemNodeId:  systemNodeId.Bytes(),
		RequestSha256: hash[:],
		Exact:         exact,
		Renderer:      renderer.Id(),
		Params:        params,
	}
	if receipt != nil {
		receipt.takeRender(path, liveNodes, request, call)
	}
	return request, call, nil
}

// Carries one call's original append observation through the ordinary journal path.
type harnessTurnAppendKey struct{}

// One native model call's private receipt, assembled on its original render, dispatch and append path.
type harnessTurnReceipt struct {
	journal *harnessSessionJournal
	runId   Id
	agentId Id
	// a summary's, a consult's or a judge's call, whose answer is kept beside the run's path
	advisory bool
	// the call ended before its answer, as a turn's does that fails or is stopped, and a step review's when the run
	// ends: the output it names, if any, is what had come by then
	cut         bool
	dispatched  inferDispatchedCall
	usage       *InferUsage
	attestation *protocol.AttestationResult
	startedAt   time.Time
	ended       bool
	store       *SessionJournal
	writer      *recordWriter
	// the path's one vault, zero while all of the path waits in the spool
	vault      Id
	inputKey   string
	inputWaits bool
	inputChain [sha256.Size]byte
	// the request as rendered to be sent, which the dispatch is held to; context's request_sha256 is the recorded
	// form's, each part by its reference (§24.5), so it differs from this wherever the path holds a part
	sentSha256  [sha256.Size]byte
	context     *protocol.CallContext
	appendClaim atomic.Bool
	output      *RecordEntryRef
	// the answer waits in the spool, and output is nil
	outputWaits bool
	outputEntry *HarnessPiEntry
	outputKey   string
	consumed    bool
	// a remote call's own request id once its provider answered, which names a call cut before its usage (§6.8)
	requestId Id
}

// Reports whether the native writer returned a sealed reference.
func harnessSealedSessionEntry(entry *RecordEntryRef) bool {
	return entry != nil && !entry.Spooled && entry.Seq != 0 && entry.LogId != (Id{}) && entry.EntryId != (Id{}) &&
		entry.Leaf != ([sha256.Size]byte{}) && entry.Commitment != ([sha256.Size]byte{})
}

// Whether this device's journal wrote the node and its entry went to the spool. It is sealed from there in its place, before
// what is written after it, and into the vault that its run's entries go to then.
func harnessSpooledSessionEntry(journaled *SessionJournaled) bool {
	return journaled.isSpooled && journaled.Entry == nil
}

// Whether a marker, a stub or mail kept by reference stands in the recorded item where the request sent held something
// else.
func harnessNodeMarked(journaled *SessionJournaled) bool {
	return 0 < journaled.Redactions || 0 < journaled.Stubs || journaled.Form == SessionItemMailReference
}

// Whether a marked node's recorded item holds the reference of each of its parts, and every part is kept.
func harnessMarkedNodeHeld(journaled *SessionJournaled) bool {
	return sessionPartRefsCheck(journaled.Item, journaled.Parts) == nil &&
		!slices.ContainsFunc(journaled.Parts, func(part *protocol.SessionPart) bool { return part.GetOmitted() })
}

// Retains the render only when its entire path is the run's own, by its writer in one vault, below the nodes a
// continuation took from the same vault (§24.7), and each node's recorded item is its live item, so the request
// sent (live, one node per path node) is the one the recorded context's request_sha256 names with each part by its
// reference (§24.5, §24.6). A part omitted past a storage cap counts where its hash and size are those of the text sent,
// and the context says that it is not exact (§24.10). A redacted or stubbed node, or mail by reference, differs from its live item by what the
// record keeps out, and the context that names it says that it is not exact. A node is the writer's either as this
// native journal sealed it, or, in a reopened run (§24.7's resume), as the writer's own observed entry read back
// verified from the same vault, or, of a chat that began without a network, as this journal left it in the spool, where it
// has no vault yet; the input is always one this journal wrote. A continued run's nodes may be any writer's the reader
// trusts: a rebuild crosses into them.
func (self *harnessTurnReceipt) takeRender(path []*harnessSessionNode, live []*SessionRenderNode, request *InferRequest, call *protocol.CallContext) {
	input := path[len(path)-1]
	if len(live) != len(path) || input.native == nil {
		return
	}
	vault := Id{}
	isVault := func(logId Id) bool {
		if vault == (Id{}) {
			vault = logId
		}
		return logId != (Id{}) && logId == vault
	}
	// the run's own nodes, which its first one links to the node before it where the run continues another
	own := slices.IndexFunc(path, func(held *harnessSessionNode) bool { return held.node.RunId == self.runId })
	if own < 0 {
		return
	}
	if linked := path[own].node.ParentRunId; own == 0 && linked != nil || 0 < own && (linked == nil || *linked != path[own-1].node.RunId) {
		return
	}
	for i, held := range path {
		if i < own {
			if !isVault(held.continuedLogId) || held.node.untrustedAccounting {
				return
			}
		} else if held.node.RunId != self.runId || own < i && held.node.ParentRunId != nil {
			return
		} else if held.native != nil {
			if held.native != input.native || held.node.AgentId != self.agentId || !harnessSpooledSessionEntry(held.journaled) &&
				(!harnessSealedSessionEntry(held.journaled.Entry) || !isVault(held.journaled.Entry.LogId)) {
				return
			}
		} else if !held.readBackOwn() || !isVault(held.node.archivedLogId) {
			// reopened: recorded is set only for the writer's own observed entry (harnessNodesFromSessionView)
			return
		}
		if harnessNodeMarked(held.journaled) {
			if call.GetExact() || !harnessMarkedNodeHeld(held.journaled) {
				return
			}
			continue
		}
		liveItem := live[i].Item
		if 0 < i && path[i-1].node.RunId != held.node.RunId {
			// a continuation's root is recorded without its parent's key, another run's, which its link names instead
			// (sessionNodeOf)
			entry, err := sessionHarnessEntryOf(liveItem)
			if err != nil {
				return
			}
			if liveItem, err = harnessSessionRootEntry(entry).Json(); err != nil {
				return
			}
		}
		// a same_as node holds its item's references without its parts, so it fails here and the call is a gap
		item, err := CanonicalJson(liveItem)
		if err != nil || !sessionItemMatches(item, held.journaled.Item, held.journaled.Parts) {
			return
		}
	}
	self.takeOwned(input, vault, call, func() ([sha256.Size]byte, error) { return SessionRequestSha256Of(request) })
}

// Retains the call whose path, up to input, is this run's whole in vault or on its way there, and the hash of its request
// as sent.
func (self *harnessTurnReceipt) takeOwned(input *harnessSessionNode, vault Id, call *protocol.CallContext,
	sentSha256 func() ([sha256.Size]byte, error)) {
	inputWaits := harnessSpooledSessionEntry(input.journaled)
	if input.native == nil || !inputWaits && (!harnessSealedSessionEntry(input.journaled.Entry) || input.journaled.Entry.LogId != vault) {
		return
	}
	record, ok := input.native.record.(*SidecarRecord)
	if !ok || record == nil || record.writer == nil {
		return
	}
	sent, err := sentSha256()
	if err != nil {
		return
	}
	self.store, self.writer, self.vault = input.native, record.writer, vault
	self.inputKey, self.inputChain, self.inputWaits = input.node.Entry.Id(), input.journaled.ChainSha256, inputWaits
	self.sentSha256 = sent
	self.context = proto.CloneOf(call)
}

// Whether the request dispatched is the one rendered: byte for byte, or, over a context that says it is not exact, with
// the markers alone that the live check put in it on its way out (§37.8).
func (self *harnessTurnReceipt) dispatchedAsRendered() bool {
	if self.context == nil || !self.dispatched.requestHashed {
		return false
	}
	return self.dispatched.requestSha256 == self.sentSha256 ||
		!self.context.GetExact() && self.dispatched.masked && self.dispatched.renderedSha256 == self.sentSha256
}

// Whether entry is the kind of node this call's answer is journaled as.
func (self *harnessTurnReceipt) writes(entry *HarnessPiEntry) bool {
	if self.advisory {
		return entry.Type() == HarnessPiEntryCustomMessage && entry.object.str("customType") == harnessCompactionCustomType
	}
	message := entry.Message()
	return message != nil && message.Role() == HarnessPiRoleAssistant
}

// Accepts only the original append of the answer, signed or on its way to it in the spool, extending the submitted logical request's input: the request
// dispatched is the one rendered, and the output is recorded whole, a large part kept in blobs (never omitted) and
// checked against the item as the Harness wrote it, but where the record keeps a value of it out as a marker. A cut
// call's answer is what had come of it, whose stop reason says so.
func (self *harnessTurnReceipt) takeAppend(journal *harnessSessionJournal, store *SessionJournal, node *HarnessJournalNode, sessionNode *SessionNode, output *SessionJournaled) {
	if self.journal != journal || self.store == nil || self.store != store || self.context == nil || !self.ended && !self.cut ||
		node.RunId != self.runId || node.AgentId != self.agentId || sessionNode.ParentKey != self.inputKey ||
		!self.dispatchedAsRendered() ||
		output == nil || output.Key != node.Entry.Id() || output.NodeId == (Id{}) || output.Stubs != 0 || output.SameAs != nil {
		return
	}
	outputWaits := harnessSpooledSessionEntry(output)
	if !outputWaits && (!harnessSealedSessionEntry(output.Entry) || self.vault != (Id{}) && output.Entry.LogId != self.vault) {
		return
	}
	if !self.writes(node.Entry) {
		return
	}
	item, err := CanonicalJson(sessionNode.Item)
	whole := sessionItemWhole(item, output.Item, output.Parts)
	if 0 < output.Redactions {
		whole = harnessMarkedNodeHeld(output)
	}
	if err != nil || !whole || sessionItemSha256(output.Item) != output.ItemSha256 ||
		sessionChainSha256(self.inputChain[:], output.ItemSha256[:]) != output.ChainSha256 {
		return
	}
	if self.outputWaits = outputWaits; !outputWaits {
		ref := *output.Entry
		self.output = &ref
	}
	self.outputEntry, self.outputKey = node.Entry, output.Key
	self.context.OutputNodeIds = [][]byte{output.NodeId.Bytes()}
}

// The context of the run's last rendered call, its output not yet named, nil for none.
func (self *harnessSessionJournal) callContext(runId Id) *protocol.CallContext {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sessionRun, ok := self.runs[runId]
	if !ok || sessionRun.call == nil {
		return nil
	}
	return &protocol.CallContext{
		InputNodeId: sessionRun.call.InputNodeId, SystemNodeId: sessionRun.call.SystemNodeId,
		RequestSha256: sessionRun.call.RequestSha256, Exact: sessionRun.call.Exact, Renderer: sessionRun.call.Renderer,
		Params: sessionRun.call.Params,
	}
}

// Lets the turn's session entries leave in the run's push.
func (self *harnessSessionJournal) TurnEnd(ctx context.Context, runId Id) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	return store.TurnEnd(ctx, runId)
}

// What a recorder writes through.
type harnessRecorderArgs struct {
	// The network's record writer, read at use.
	Writer func() (RecordWriter, error)
	// The network's capture redactor (DESIGN §16.7), read at use.
	Redactor func() (*Redactor, error)
	// The run files whose gaps a coverage entry names.
	Runs HarnessRunStore
	// The Harness version a context and a coverage entry name.
	Version string
	Clock   Clock
	Log     Logger
	// The cost entry's settings; nil takes the defaults.
	Cost *RecordCostSettings
	// The catalog a model_call's entry is read from, at the call.
	Catalog func(ctx context.Context) (*InferCatalog, error)
	// The person's redaction list, read at use, whose values a coverage entry counts. Nil, and an answer of nil, count
	// none.
	List func() *RedactionList
}

// One run as the recorder follows it: its state is its queue's writes' alone, but for what stands under the recorder's
// lock.
type harnessRecordRun struct {
	queue *harnessRecordQueue
	// each tool call's start, by its id, under the recorder's stateLock
	toolStarted map[string]time.Time

	agentId Id
	// see harnessAgent.helperOf
	helperOf Id
	// a stage-1 context written
	started bool
	// a prompt is being worked on
	running bool
	model   string
	// its first prompts, as context entries hold them, and how many of them one holds already
	prompts        []string
	promptsWritten int
	// the run's entries' chain positions, for its coverage
	firstSeq uint64
	lastSeq  uint64
	// the call in flight: its start, its response's node and attestation
	callStarted    time.Time
	responseNodeId *Id
	attestation    *protocol.AttestationResult
	cost           *RecordRunCost
}

// A run with nothing recorded, its queue of at most entryCount entries.
func newHarnessRecordRun(agentId Id, entryCount int) *harnessRecordRun {
	return &harnessRecordRun{queue: newHarnessRecordQueue(entryCount), agentId: agentId, toolStarted: map[string]time.Time{},
		cost: &RecordRunCost{}}
}

// ContextBody.helper_of_run_id: empty for an agent that leads its session.
func (self *harnessRecordRun) helperOfRunId() []byte {
	if self.helperOf == (Id{}) {
		return nil
	}
	return self.helperOf.Bytes()
}

// The model's name as a context entry holds it: a catalog's name (InferSettings.NameMaxByteCount) can be longer, and the
// record would refuse the entry whole.
func (self *harnessRecordRun) contextModel() string {
	return harnessRecordCut(self.model, DefaultRecordBodySettings().ModelByteCount)
}

// Keeps the run's first byteCount of prompts, none empty: a context entry holds no more of them (RECORD.md section 6.4),
// and the record would refuse one with more whole, its model change with it. cut is the recorder's.
func (self *harnessRecordRun) addPrompt(prompt string, byteCount int, cut func(text string, byteCount int) string) {
	for _, held := range self.prompts {
		byteCount -= len(held)
	}
	if cut := cut(prompt, max(0, byteCount)); cut != "" {
		self.prompts = append(self.prompts, cut)
	}
}

// The Harness's recorder of its runs' own entries (the file header's recorder row).
type harnessRecorder struct {
	args    *harnessRecorderArgs
	journal *harnessSessionJournal

	// agents' names and models, read from the Harness at use; nil before it binds
	harness atomic.Pointer[Harness]

	stateLock sync.Mutex
	runs      map[Id]*harnessRecordRun
}

// A recorder over args, its calls' contexts from journal.
func newHarnessRecorder(args *harnessRecorderArgs, journal *harnessSessionJournal) *harnessRecorder {
	if args.Clock == nil {
		args.Clock = clockOrReal(nil)
	}
	if args.Log == nil {
		args.Log = NewNoopLogger()
	}
	if args.Cost == nil {
		args.Cost = DefaultRecordCostSettings()
	}
	recorder := &harnessRecorder{args: args, journal: journal, runs: map[Id]*harnessRecordRun{}}
	journal.recorder = recorder
	return recorder
}

// Binds the recorder to the Harness whose events it observes.
func (self *harnessRecorder) bind(harness *Harness) {
	self.harness.Store(harness)
}

// The run of runId, made at its first sight.
func (self *harnessRecorder) runWithLock(runId Id, agentId Id) *harnessRecordRun {
	run, ok := self.runs[runId]
	if !ok {
		run = newHarnessRecordRun(agentId, self.queueEntryCount())
		self.runs[runId] = run
	}
	return run
}

// text redacted by the capture's rules before it seals, its new values asked in runId's card (DESIGN-COMPUTE §37.7);
// where the redactor cannot be read, a marker in its place.
func (self *harnessRecorder) redact(runId Id, place, text string) string {
	if self.args.Redactor == nil {
		return text
	}
	redactor, err := self.args.Redactor()
	if err != nil || redactor == nil {
		return "[redacted: the redactor was not available]"
	}
	redacted, _ := redactor.RedactAt(&RedactWhere{RunId: &runId, Place: place}, []byte(text))
	return string(redacted)
}

// Where a prompt's new value was first met, for its card. A format value.
const harnessRecordRedactPlacePrompt = "prompt"

// Writes one entry of the run, keeping its chain positions; a write that fails is the run's gap. Whether it was written.
func (self *harnessRecorder) append(ctx context.Context, runId Id, run *harnessRecordRun, draft *RecordDraft) bool {
	return self.appendWith(ctx, runId, run, draft, func(draft *RecordDraft) ([]*RecordEntryRef, error) {
		if self.args.Writer == nil {
			return nil, nil
		}
		writer, err := self.args.Writer()
		if err != nil {
			return nil, err
		}
		return writer.Append(draft)
	})
}

// Writes through the supplied append path with the ordinary run metadata and coverage accounting.
func (self *harnessRecorder) appendWith(ctx context.Context, runId Id, run *harnessRecordRun, draft *RecordDraft,
	appendDraft func(*RecordDraft) ([]*RecordEntryRef, error)) bool {
	harnessStampDraft(draft, runId, run.agentId)
	refs, err := appendDraft(draft)
	if err == nil {
		for _, ref := range refs {
			if ref.Spooled || ref.Seq == 0 {
				continue
			}
			if run.firstSeq == 0 || ref.Seq < run.firstSeq {
				run.firstSeq = ref.Seq
			}
			run.lastSeq = max(run.lastSeq, ref.Seq)
		}
		return true
	}
	self.args.Log.Warningf("[harness]a run's %s entry did not record: %v", draft.Kind, err)
	if self.args.Runs != nil {
		if runs, ok := self.args.Runs.(interface {
			AddGap(ctx context.Context, runId Id, code string) error
		}); ok {
			runs.AddGap(ctx, runId, RecordCoverageGapMissedEvent)
		}
	}
	return false
}

// Names the run and, where the draft names none, its agent.
func harnessStampDraft(draft *RecordDraft, runId Id, agentId Id) {
	draft.Source = RecordSourceObserved
	draft.RunId = &runId
	if draft.AgentId == nil {
		draft.AgentId = &agentId
	}
}

// The agent's registered name, the model its next call runs on and whose helper it is (harnessAgent.helperOf), each
// empty where the Harness does not hold it.
func (self *harnessRecorder) agentOf(agentId Id) (string, string, Id) {
	harness := self.harness.Load()
	if harness == nil {
		return "", "", Id{}
	}
	agent, ok := harness.agentOf(agentId)
	if !ok {
		return "", "", Id{}
	}
	return agent.Name(), HarnessAgentModel(agent), agent.helperOf
}

// A context entry of the run at stage: its harness, version, the agent's label, the model, and the title or the prompts.
// agentModel is the model of an agent whose run has journaled none.
func (self *harnessRecorder) writeContext(ctx context.Context, runId Id, run *harnessRecordRun, stage uint32, label string, agentModel string) {
	if run.model == "" {
		run.model = agentModel
	}
	body := &protocol.ContextBody{Stage: stage, Harness: harnessRecordHarness, HarnessVersion: self.args.Version,
		AgentLabel: label, Model: run.contextModel(), HelperOfRunId: run.helperOfRunId()}
	if stage == 1 && 0 < len(run.prompts) {
		body.Title = self.cut(run.prompts[0], 120)
	}
	if stage == 2 {
		// each prompt once: the run's card joins what its context entries hold, and has room for 2 KiB of it. A prompt
		// waits here for the run's next context entry, and the person may have redacted a value of it since
		byteCount := DefaultRecordBodySettings().ContextPromptByteCount
		for _, prompt := range run.prompts[run.promptsWritten:] {
			if prompt = self.cut(self.redact(runId, harnessRecordRedactPlacePrompt, prompt), byteCount); prompt != "" {
				body.Prompts = append(body.Prompts, prompt)
				byteCount -= len(prompt)
			}
		}
	}
	if self.append(ctx, runId, run, &RecordDraft{Kind: RecordKindContext, Body: body}) && stage == 2 {
		run.promptsWritten = len(run.prompts)
	}
}

// text, redacted already, cut to at most byteCount bytes, before a value that would stand there in part.
func (self *harnessRecorder) cut(text string, byteCount int) string {
	cut := harnessRecordCut(text, byteCount)
	if len(cut) == len(text) || self.args.Redactor == nil {
		return cut
	}
	redactor, err := self.args.Redactor()
	if err != nil || redactor == nil {
		return ""
	}
	return cut[:redactor.WholeEnd([]byte(text), len(cut))]
}

// Has a run that a prompt goes on with counted in the day's inventory, which each day starts empty (record_inventory.go).
func (self *harnessRecorder) noteRun(runId Id, run *harnessRecordRun, label string) {
	if self.args.Writer == nil {
		return
	}
	writer, err := self.args.Writer()
	if err != nil {
		return
	}
	noter, ok := writer.(interface{ noteRun(draft *RecordDraft) })
	if !ok {
		return
	}
	draft := &RecordDraft{Kind: RecordKindContext, Body: &protocol.ContextBody{Stage: 2, Harness: harnessRecordHarness,
		HarnessVersion: self.args.Version, AgentLabel: label, Model: run.contextModel()}}
	harnessStampDraft(draft, runId, run.agentId)
	noter.noteRun(draft)
}

// text cut to at most byteCount bytes, on a rune boundary.
func harnessRecordCut(text string, byteCount int) string {
	if len(text) <= byteCount {
		return text
	}
	cut := text[:byteCount]
	for 0 < len(cut) && !harnessUtf8Boundary(text, len(cut)) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// Whether at is a rune boundary of text.
func harnessUtf8Boundary(text string, at int) bool {
	return at == len(text) || text[at]&0xC0 != 0x80
}

// What the journal tells the recorder of each node once it is journaled: a user's prompt, a committed model change, a
// response, or a tool result whose tool_call names the session entry that holds it. Called on the run's own path, it
// waits only while the run's queue is full.
func (self *harnessRecorder) journaled(node *HarnessJournalNode, journaled *SessionJournaled, committedModelChange *HarnessPiEntry) {
	ctx := context.Background()
	runId := node.RunId
	role := HarnessPiRole("")
	var message *HarnessPiMessage
	if node.Entry.Type() == HarnessPiEntryMessage {
		message = node.Entry.Message()
		role = message.Role()
	}
	switch role {
	case HarnessPiRoleUser, HarnessPiRoleAssistant, HarnessPiRoleToolResult:
	default:
		if committedModelChange == nil {
			return
		}
	}
	if committedModelChange != nil {
		model := committedModelChange.object.str("modelId")
		label, agentModel, helperOf := self.agentOf(node.AgentId)
		self.enqueue(runId, node.AgentId, func(run *harnessRecordRun) {
			previous := run.model
			run.model, run.helperOf = model, helperOf
			if previous != "" && previous != model {
				self.writeContext(ctx, runId, run, 2, label, agentModel)
			}
		})
	}
	switch role {
	case HarnessPiRoleUser:
		label, agentModel, helperOf := self.agentOf(node.AgentId)
		self.enqueue(runId, node.AgentId, func(run *harnessRecordRun) {
			run.addPrompt(self.redact(runId, harnessRecordRedactPlacePrompt, message.Text()), DefaultRecordBodySettings().ContextPromptByteCount, self.cut)
			if !run.started {
				run.started, run.helperOf = true, helperOf
				self.writeContext(ctx, runId, run, 1, label, agentModel)
				return
			}
			self.noteRun(runId, run, label)
		})
	case HarnessPiRoleAssistant:
		// the response's node, journaled before its message_end
		nodeId := journaled.NodeId
		self.enqueue(runId, node.AgentId, func(run *harnessRecordRun) { run.responseNodeId = &nodeId })
	case HarnessPiRoleToolResult:
		if journaled.hasCompanion {
			// it went in with its node, and only counts here
			self.enqueue(runId, node.AgentId, func(run *harnessRecordRun) {
				self.appendWith(ctx, runId, run, &RecordDraft{Kind: RecordKindToolCall}, func(*RecordDraft) ([]*RecordEntryRef, error) {
					return journaled.companion, journaled.companionErr
				})
			})
			return
		}
		draft := self.toolCallDraft(node, message)
		if journaled.Entry != nil && !journaled.Entry.Spooled {
			draft.Content = []*RecordContentRef{{LogId: journaled.Entry.LogId, EntryId: journaled.Entry.EntryId, Commitment: journaled.Entry.Commitment}}
		}
		self.enqueue(runId, node.AgentId, func(run *harnessRecordRun) { self.append(ctx, runId, run, draft) })
	}
}

// Whether the recorder writes through the journal's own writer, so one append can take both their entries.
func (self *harnessRecorder) writesTo(journal *SessionJournal) bool {
	native, ok := journal.record.Writer().(*recordWriter)
	if !ok || self.args.Writer == nil {
		return false
	}
	writer, err := self.args.Writer()
	own, isNative := writer.(*recordWriter)
	return err == nil && isNative && own == native
}

// What builds a tool result's tool_call as its node is journaled, nil for any other node.
func (self *harnessRecorder) toolCallOf(node *HarnessJournalNode) func() *RecordDraft {
	if node.Entry.Type() != HarnessPiEntryMessage || node.Entry.Message().Role() != HarnessPiRoleToolResult {
		return nil
	}
	return func() *RecordDraft {
		draft := self.toolCallDraft(node, node.Entry.Message())
		harnessStampDraft(draft, node.RunId, node.AgentId)
		return draft
	}
}

// When a tool call of the run started, taken once.
func (self *harnessRecorder) takeToolStarted(runId Id, agentId Id, toolCallId string) (time.Time, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runWithLock(runId, agentId)
	started, ok := run.toolStarted[toolCallId]
	delete(run.toolStarted, toolCallId)
	return started, ok
}

// A tool call's tool_call entry: empty input and output, its content, which the caller adds, the session entry holding
// its result and details, and the action id joining them.
func (self *harnessRecorder) toolCallDraft(node *HarnessJournalNode, message *HarnessPiMessage) *RecordDraft {
	toolCallId := message.ToolCallId()
	now := self.args.Clock.Now()
	body := &protocol.ToolCallBody{ToolName: message.ToolName(), ToolUseId: toolCallId, EndedMillis: now.UnixMilli()}
	body.Links, body.Paths = self.fileActivity(node, node.AgentId, toolCallId, now)
	if started, ok := self.takeToolStarted(node.RunId, node.AgentId, toolCallId); ok {
		body.StartedMillis = harnessRecordStartedMillis(started, now, now.Sub(started))
	}
	draft := &RecordDraft{Kind: RecordKindToolCall, Body: body}
	if body.ToolName == WebSearchToolName && node.Tool != nil && node.Tool.billingAgentId != nil &&
		*node.Tool.billingAgentId != (Id{}) {
		draft.AgentId = node.Tool.billingAgentId
	}
	if actionId, err := RecordToolActionId(node.RunId, toolCallId); err == nil {
		draft.ActionId = actionId[:]
	}
	return draft
}

// When a call that ended at ended began, for its record. The two times are the wall clock's, which its keeper sets back
// by some milliseconds now and then, and a call that became a job at 30 s was recorded as one of 29.975 s: elapsed, which
// the machine counted, then moves the start back too, so that the record gives a call no less time than it took. A wall
// clock that went on further than elapsed says of a machine that slept, and its times stand.
func harnessRecordStartedMillis(started time.Time, ended time.Time, elapsed time.Duration) int64 {
	return min(started.UnixMilli(), ended.Add(-elapsed).UnixMilli())
}

// One of the Harness's events, in its loop's order: what the recorder reads of calls, tools and idles. The caller holds
// the agent's own emit lock, so the event is told only once what it follows is recorded, and no other agent waits.
func (self *harnessRecorder) observe(agentId Id, event *HarnessEvent, receipt *harnessTurnReceipt) {
	switch event.Type {
	case HarnessEventToolExecutionStart, HarnessEventMessageStart, HarnessEventAttestation, HarnessEventMessageEnd,
		HarnessEventTurnEnd, HarnessEventAgentEnd, HarnessEventAgentStart, HarnessEventAgentSettled, HarnessEventFile, HarnessEventHumanInput:
	default:
		return
	}
	harness := self.harness.Load()
	if harness == nil {
		return
	}
	agent, ok := harness.Agent(agentId)
	if !ok {
		return
	}
	runId := agent.Run().Id()
	ctx := context.Background()
	now := self.args.Clock.Now()
	switch event.Type {
	case HarnessEventToolExecutionStart:
		toolCallId := ""
		event.Decode("toolCallId", &toolCallId)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.runWithLock(runId, agentId).toolStarted[toolCallId] = now
		}()
	case HarnessEventMessageStart:
		if receipt != nil {
			if receipt.journal != self.journal || receipt.runId != runId || receipt.agentId != agentId {
				return
			}
			if receipt.startedAt.IsZero() {
				receipt.startedAt = now
			}
		} else if message := event.Message(); message == nil || message.Role() != HarnessPiRoleAssistant {
			return
		}
		self.enqueue(runId, agentId, func(run *harnessRecordRun) {
			run.callStarted, run.attestation, run.responseNodeId = now, nil, nil
		})
		return
	case HarnessEventAttestation:
		if raw := event.Field("result"); raw != nil {
			self.enqueue(runId, agentId, func(run *harnessRecordRun) {
				result := &protocol.AttestationResult{}
				if err := protojson.Unmarshal(raw, result); err == nil {
					run.attestation = result
				}
			})
		}
		return
	case HarnessEventMessageEnd:
		if receipt != nil {
			self.enqueue(runId, agentId, func(run *harnessRecordRun) {
				self.writeTurnReceipt(ctx, runId, run, receipt, now, true)
			})
			break
		}
		message := event.Message()
		if message == nil || message.Role() != HarnessPiRoleAssistant {
			return
		}
		localModelCall, requestId := event.localModelCall, event.callRequestId
		var call *protocol.CallContext
		if self.journal != nil {
			call = self.journal.callContext(runId)
		}
		self.enqueue(runId, agentId, func(run *harnessRecordRun) {
			self.writeModelCall(ctx, runId, run, message, call, localModelCall, requestId, now)
		})
	case HarnessEventAgentStart:
		self.enqueue(runId, agentId, func(run *harnessRecordRun) { run.running = true })
		return
	case HarnessEventAgentSettled:
		self.enqueue(runId, agentId, func(run *harnessRecordRun) {
			run.running = false
			self.writeIdle(ctx, runId, run)
		})
	case HarnessEventFile:
		file := event.File()
		if file == nil {
			return
		}
		self.enqueue(runId, agentId, func(run *harnessRecordRun) { self.countFile(ctx, runId, run, file.Action) })
	case HarnessEventHumanInput:
		input := event.HumanInput()
		if input == nil {
			return
		}
		self.enqueue(runId, agentId, func(run *harnessRecordRun) { self.countHumanInput(ctx, runId, run, input) })
	}
	self.wait(ctx, runId)
}

// A finished call's model_call: InferModelCall's body of the call as its message names it, with its context, the
// response's node its output, and the id that the call was sent under (§6.8). A call the record cannot hold is the run's
// gap.
func (self *harnessRecorder) writeModelCall(ctx context.Context, runId Id, run *harnessRecordRun, message *HarnessPiMessage,
	call *protocol.CallContext, localModelCall bool, requestId Id, now time.Time) {
	model := message.Model()
	var entry *InferCatalogEntry
	if self.args.Catalog != nil {
		if localModelCall {
			entry = &InferCatalogEntry{Provider: computeLocalProvider, Kind: InferCatalogKindLocal}
		} else if catalog, err := self.args.Catalog(ctx); err == nil {
			if resolution, err := catalog.Resolve(model, ""); err == nil {
				entry = resolution.Entry
			}
		}
	}
	if entry == nil {
		self.modelCallGap(ctx, runId, fmt.Errorf("%w: the catalog names no %s", ErrInferModelCallInvalid, model))
		return
	}
	var usage *InferUsage
	if response := harnessResponseUsageOf(message); response != nil {
		usage = response.Call
	}
	args := &InferModelCallArgs{Call: &InferCall{Entry: entry, Name: model}, Usage: usage, Attestation: run.attestation,
		ownRequestId: requestId, StartedAt: run.callStarted}
	if !run.callStarted.IsZero() {
		args.Duration = now.Sub(run.callStarted)
	}
	body, err := InferModelCall(args)
	if err != nil {
		self.modelCallGap(ctx, runId, err)
		return
	}
	if call != nil && run.responseNodeId != nil {
		call.OutputNodeIds = [][]byte{run.responseNodeId.Bytes()}
	}
	body.Context = call
	run.cost.AddCall(body, self.args.Cost)
	self.append(ctx, runId, run, &RecordDraft{Kind: RecordKindModelCall, Body: body})
}

// A compaction's summary call, which ends no turn and has no message of its own: its model_call's context is the path
// its instruction closes, exactly what the summary replaces (§24.4), and names no output, since the summary joins the
// record only when the compaction installs it. Its cost is the run's, and it is written beside its context, in vault
// where that is known.
func (self *harnessRecorder) recordSummaryCall(ctx context.Context, runId Id, agentId Id, args *InferModelCallArgs, call *protocol.CallContext, vault Id) {
	// the entry is written after the compaction may have ended
	ctx = context.WithoutCancel(ctx)
	args.Duration = self.args.Clock.Now().Sub(args.StartedAt)
	self.enqueue(runId, agentId, func(run *harnessRecordRun) {
		body, err := InferModelCall(args)
		if err != nil {
			self.modelCallGap(ctx, runId, err)
			return
		}
		body.Context = call
		run.cost.AddCall(body, self.args.Cost)
		draft := &RecordDraft{Kind: RecordKindModelCall, Body: body}
		if vault == (Id{}) || self.args.Writer == nil {
			self.append(ctx, runId, run, draft)
			return
		}
		self.appendWith(ctx, runId, run, draft, func(draft *RecordDraft) ([]*RecordEntryRef, error) {
			writer, err := self.args.Writer()
			if err != nil {
				return nil, err
			}
			if native, ok := writer.(*recordWriter); ok {
				return native.appendModelCallInVault(draft, vault)
			}
			return writer.Append(draft)
		})
	})
}

// Counts a model-call recording gap without changing the invocation's outcome.
func (self *harnessRecorder) modelCallGap(ctx context.Context, runId Id, err error) {
	self.args.Log.Warningf("[harness]a model call did not record: %v", err)
	if runs, ok := self.args.Runs.(interface {
		AddGap(ctx context.Context, runId Id, code string) error
	}); ok {
		runs.AddGap(ctx, runId, RecordCoverageGapMissedEvent)
	}
}

// Closes a checked dispatch that cannot produce its ordinary assistant message_end. The receipt is the recorder's from
// here on.
func (self *harnessRecorder) abandonTurnReceipt(receipt *harnessTurnReceipt) {
	self.closeTurnReceipt(receipt, false)
}

// Closes a call no message_end follows, answered where its answer is journaled. The receipt is the recorder's from here
// on.
func (self *harnessRecorder) closeTurnReceipt(receipt *harnessTurnReceipt, answered bool) {
	now := self.args.Clock.Now()
	self.enqueue(receipt.runId, receipt.agentId, func(run *harnessRecordRun) {
		self.writeTurnReceipt(context.Background(), receipt.runId, run, receipt, now, answered)
	})
}

// Charges the actual call once and writes its original output association only into the assistant's signed vault, or
// behind an assistant that waits in the spool. A cut call is signed with the context it was sent and what is kept of its
// answer, or no output, so nothing of the run is missing.
func (self *harnessRecorder) writeTurnReceipt(ctx context.Context, runId Id, run *harnessRecordRun,
	receipt *harnessTurnReceipt, now time.Time, messageEnded bool) {
	if receipt.consumed || receipt.journal != self.journal || receipt.runId != runId || receipt.agentId != run.agentId {
		return
	}
	receipt.consumed = true
	selected := &receipt.dispatched
	if selected.entry == nil {
		self.modelCallGap(ctx, runId, fmt.Errorf("%w: the dispatch has no original selection", ErrInferModelCallInvalid))
		return
	}
	usage := receipt.usage
	args := &InferModelCallArgs{Call: &InferCall{Entry: selected.entry, Name: selected.name, anySeller: selected.anySeller}, Usage: usage,
		Attestation: receipt.attestation, ownRequestId: receipt.requestId, StartedAt: receipt.startedAt}
	if !receipt.startedAt.IsZero() {
		args.Duration = now.Sub(receipt.startedAt)
	}
	body, err := InferModelCall(args)
	if err != nil {
		if usage != nil {
			// Usage survives a missing receipt or attestation; this body is used only for the cost aggregate.
			cost := &protocol.ModelCallBody{Model: selected.name, InputTokens: usage.InputTokens,
				OutputTokens: usage.OutputTokens, CacheReadTokens: usage.CachedTokens, CacheWriteTokens: usage.CacheWriteTokens}
			if selected.entry.Kind == InferCatalogKindPlan {
				cost.Route = RecordModelCallRoutePlan
			} else if selected.entry.Kind == InferCatalogKindKey {
				cost.Route = RecordModelCallRouteKey
			} else if selected.entry.Kind != InferCatalogKindLocal {
				cost.ReportedMicroUsd = inferMicroUsd(usage.ChargeNanoUsd)
			}
			run.cost.AddCall(cost, self.args.Cost)
		}
		self.modelCallGap(ctx, runId, err)
		return
	}
	if messageEnded || usage != nil || receipt.cut {
		run.cost.AddCall(body, self.args.Cost)
	}
	vault, waits := Id{}, false
	if isCut := receipt.cut && receipt.dispatchedAsRendered(); messageEnded || isCut {
		switch {
		case receipt.output != nil:
			vault = receipt.output.LogId
		case receipt.outputWaits:
			waits = true
		case isCut:
			vault, waits = receipt.vault, receipt.inputWaits
		}
	}
	if vault == (Id{}) && !waits || self.args.Writer == nil {
		self.modelCallGap(ctx, runId, fmt.Errorf("%w: the original assistant append is unavailable", ErrInferModelCallInvalid))
		return
	}
	body.Context = receipt.context
	self.appendWith(ctx, runId, run, &RecordDraft{Kind: RecordKindModelCall, Body: body}, func(draft *RecordDraft) ([]*RecordEntryRef, error) {
		writer, err := self.args.Writer()
		if err != nil {
			return nil, err
		}
		native, ok := writer.(*recordWriter)
		if !ok || native != receipt.writer {
			return nil, fmt.Errorf("%w: the original assistant's writer is no longer active", ErrInferModelCallInvalid)
		}
		if waits {
			// The spool keeps the order, so it is sealed after its answer, by the same route.
			return native.Append(draft)
		}
		return native.appendModelCallInVault(draft, vault)
	})
}

// At an idle: the run's coverage, source harness, and its cost.
func (self *harnessRecorder) writeIdle(ctx context.Context, runId Id, run *harnessRecordRun) {
	gaps := self.writeCoverage(ctx, runId, run)
	if body, ok := run.cost.Body(gaps); ok {
		draft := RecordRunCostDraft(runId, body)
		self.append(ctx, runId, run, draft)
	}
}

// The run's coverage, answering the gaps it names. One of the run's queued writes.
func (self *harnessRecorder) writeCoverage(ctx context.Context, runId Id, run *harnessRecordRun) []string {
	gaps := []string{}
	var files *protocol.FileCounts
	var private *protocol.PrivateCounts
	if self.args.Runs != nil {
		if file, err := self.args.Runs.Get(runId); err == nil && file != nil {
			list := self.list()
			if harness := self.harness.Load(); harness != nil {
				harness.answers.follow(list, func(list *RedactionList) func() { return list.onAnswered(self.answered) })
			}
			files, private = file.Files.Coverage(), newRunPrivateCounts(file, list).Coverage()
			for _, gap := range file.Gaps {
				if _, _, ok := RecordCoverageGapParse(gap); ok {
					gaps = append(gaps, gap)
				}
			}
		}
	}
	firstSeq, lastSeq := run.firstSeq, run.lastSeq
	self.append(ctx, runId, run, &RecordDraft{Kind: RecordKindCoverage, Body: &protocol.Coverage{
		RunId: runId.Bytes(), Harness: harnessRecordHarness, Version: self.args.Version,
		Sources: []string{RecordCoverageSourceHarness}, Gaps: gaps, Files: files, Private: private, RulesVersion: ScrubRulesVersion, FirstSeq: firstSeq, LastSeq: lastSeq,
	}})
	return gaps
}

// Takes a reopened run's nodes back, as the record held them (harness_reopen.go): each one's id and chain as the session
// journal's sealed state keyed them, its item as read, so the run's next call renders from them.
func (self *harnessSessionJournal) Reopened(ctx context.Context, runId Id, nodes []*HarnessJournalNode) error {
	store, err := self.store()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessJournalUnwired, err)
	}
	keyNodes := map[string]*harnessSessionNode{}
	checkQuestionStop, _ := ctx.Value(harnessQuestionReopenKey{}).(harnessQuestionReopenCheck)
	for _, node := range nodes {
		key := node.Entry.Id()
		nodeId, chain, ok := store.Node(runId, key)
		if !ok {
			if checkQuestionStop != nil && harnessQuestionStoppedEntry(node.Entry) && !slices.ContainsFunc(nodes, func(candidate *HarnessJournalNode) bool {
				parent, _ := candidate.Entry.ParentId()
				return parent == key
			}) && checkQuestionStop(node) {
				// A detached question stop is checked in the signed record,
				// even when its separate session index did not write.
				continue
			}
			if node.recorded == nil {
				return fmt.Errorf("%w: a node of the run is not in the journal's state", ErrHarnessReopenUnread)
			}
			if err := store.restoreRecordedWorkNode(runId, key, node.recorded); err != nil {
				return fmt.Errorf("%w: a recorded work node's index did not restore: %w", ErrHarnessReopenUnread, err)
			}
			nodeId, chain = node.recorded.NodeId, node.recorded.ChainSha256
		}
		journaled := &SessionJournaled{Key: key, NodeId: nodeId, ChainSha256: chain}
		if archive := node.archived; archive != nil {
			if nodeId != archive.NodeId || chain != archive.ChainSha256 {
				return fmt.Errorf("%w: an archived node disagrees with its index", ErrHarnessReopenUnread)
			}
			journaled = archive
		} else if node.recorded != nil && node.recorded.workEntry != nil {
			// The live entry holds its restored values. Hash the archived
			// references a subsequent SessionRebuild reads for this call.
			if nodeId != node.recorded.NodeId || chain != node.recorded.ChainSha256 {
				return fmt.Errorf("%w: an archived work node disagrees with its index", ErrHarnessReopenUnread)
			}
			body := node.recorded.workEntry
			journaled.Item, journaled.Parts = body.GetItem(), body.GetParts()
			journaled.ItemSha256 = node.recorded.ItemSha256
			journaled.Redactions, journaled.Stubs = int(body.GetRedactions()), int(body.GetStubs())
		} else {
			item, err := SessionHarnessEntryWithTrust(node.Entry, node.Untrusted, node.Sender).Json()
			if err != nil {
				return err
			}
			if journaled.Item, err = CanonicalJson(item); err != nil {
				return err
			}
		}
		keyNodes[key] = &harnessSessionNode{node: node, journaled: journaled}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sessionRun := self.runWithLock(runId)
	sessionRun.keyNodes, sessionRun.open, sessionRun.call, sessionRun.replaced = keyNodes, true, nil, true
	return nil
}

// The recorder's view of the Harness's events, which a Sidecar's Harness passes as its observer.
func (self *harnessSessionJournal) observe(agentId Id, event *HarnessEvent) {
	receipt := event.turnReceipt
	event.turnReceipt = nil
	if event.Type == HarnessEventMessageEnd {
		if event.turnReceiptHandled {
			return
		}
		event.turnReceiptHandled = receipt != nil
	}
	if self.recorder != nil {
		self.recorder.observe(agentId, event, receipt)
	}
}

// Binds the recorder to the Harness whose events it observes.
func (self *harnessSessionJournal) bind(harness *Harness) {
	if self.recorder != nil {
		self.recorder.bind(harness)
	}
}

// A journal that observes its Harness's events: the session journal, whose recorder writes the run's own entries.
type harnessObservedJournal interface {
	observe(agentId Id, event *HarnessEvent)
	bind(harness *Harness)
}

// A run's nodes read back from the Sidecar's record (CTXH's SessionReader), each item restored with its parts and its
// trust taken from it, for a reopen.
type harnessSidecarRunReader struct {
	sidecar *Sidecar
}

var _ HarnessRunReader = (*harnessSidecarRunReader)(nil)

// Reads recorded content for the roles that interpret it as Pi blocks on reopen.
func harnessRecordedBlocks(message *HarnessPiMessage) ([]*HarnessPiBlock, error) {
	if message == nil {
		return nil, nil
	}
	switch message.Role() {
	case HarnessPiRoleUser, HarnessPiRoleAssistant, HarnessPiRoleToolResult:
	default:
		return nil, nil
	}
	blocks := message.Blocks()
	if slices.Contains(blocks, nil) {
		return nil, fmt.Errorf("%w: a recorded message contains a null block", ErrHarnessReopenUnread)
	}
	return blocks, nil
}

// Reads a recorded assistant's calls in their original order.
func harnessRecordedToolCalls(message *HarnessPiMessage) ([]*HarnessPiToolCall, error) {
	if message == nil || message.Role() != HarnessPiRoleAssistant {
		return nil, nil
	}
	blocks, err := harnessRecordedBlocks(message)
	if err != nil {
		return nil, err
	}
	var calls []*HarnessPiToolCall
	for _, block := range blocks {
		if call := block.ToolCall(); call != nil {
			calls = append(calls, call)
		}
	}
	return calls, nil
}

// Carries the verified identity of an observed node. A Work call recorded
// alongside large text needs its archived references on reopen as well.
func harnessRecordedSessionNode(body, held *protocol.SessionEntryBody, entry *HarnessPiEntry) *sessionRecordedNode {
	node := &sessionRecordedNode{
		NodeId: Id(body.GetNodeId()), ItemSha256: [sha256.Size]byte(body.GetItemSha256()),
		ChainSha256: [sha256.Size]byte(body.GetChainSha256()),
	}
	if 0 < len(held.GetParts()) {
		if message := entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant {
			calls, err := harnessRecordedToolCalls(message)
			if err == nil && slices.ContainsFunc(calls, func(call *HarnessPiToolCall) bool { return harnessWorkToolName(call.Name) }) {
				node.workEntry = held
			}
		}
	}
	return node
}

// The run's nodes in the vault's read order; an error where one is not held, so the run is not reopened on less.
func (self *harnessSidecarRunReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	nodes, _, err := self.recordedRun(ctx, runId)
	return nodes, err
}

// See harnessUnsentRunReader.
func (self *harnessSidecarRunReader) runUnsent(runId Id) (bool, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return false, err
	}
	return record.runUnsent(runId)
}

// Nodes, with what the same read holds of the recorder's state.
func (self *harnessSidecarRunReader) recordedRun(ctx context.Context, runId Id) ([]*HarnessJournalNode, *harnessRecordedRun, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, nil, err
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, nil, err
	}
	view, err := reader.Open(ctx, vaultId, runId)
	if err != nil {
		return nil, nil, err
	}
	nodes, err := harnessNodesFromSessionView(view, record.writer.sidecarId)
	if err != nil {
		return nil, nil, err
	}
	return nodes, newHarnessRecordedRun(view, record.writer.sidecarId), nil
}

// Whether nothing of the run will ever read back.
func sessionRunErased(view *SessionRunView) bool {
	return 0 < len(view.Nodes) && !slices.ContainsFunc(view.Nodes, func(node *SessionReadNode) bool { return !node.State.KeyGone() })
}

// Whether nothing is missing of the run but what will never read back.
func sessionRunPartGone(view *SessionRunView) bool {
	return !slices.ContainsFunc(view.Nodes, func(node *SessionReadNode) bool {
		held, ok := view.itemOf(node)
		return node.Invalid != nil || ok && held.Invalid != nil || !ok && !node.State.KeyGone()
	})
}

// Reads live entries and keeps their original verified archive forms for the
// next request's hash. A flagged run keeps its flag and its individual entries
// keep their original payload provenance.
func harnessNodesFromSessionView(view *SessionRunView, sidecarId Id) ([]*HarnessJournalNode, error) {
	if sessionRunErased(view) {
		return nil, errHarnessRunErased
	}
	nodes := []*HarnessJournalNode{}
	for _, read := range view.Nodes {
		held, ok := view.itemOf(read)
		if !ok && sessionRunPartGone(view) {
			return nil, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, errHarnessRunPartGone)
		}
		if !ok || read.Invalid != nil || held.Invalid != nil {
			return nil, fmt.Errorf("%w: a node is not held or did not check", ErrHarnessReopenUnread)
		}
		node, err := harnessReopenReadNode(view.RunId, read, held)
		if err != nil {
			return nil, err
		}
		if _, err := harnessRecordedBlocks(node.Entry.Message()); err != nil {
			return nil, err
		}
		archive := &SessionJournaled{
			links: sessionFileLinks(read.Body),
			Key:   node.Entry.Id(), NodeId: Id(read.Body.GetNodeId()),
			ItemSha256: [sha256.Size]byte(read.Body.GetItemSha256()), ChainSha256: [sha256.Size]byte(read.Body.GetChainSha256()),
			Item: held.Body.GetItem(), Parts: held.Body.GetParts(), Redactions: int(read.Body.GetRedactions()), Stubs: int(read.Body.GetStubs()),
		}
		node.archived, node.archivedLogId = archive, view.LogId
		node.untrustedAccounting = read.untrustedAccounting || held.untrustedAccounting
		node.recordSequence = read.Seq
		if read.Source == RecordSourceObserved && read.WriterSidecarId == sidecarId {
			node.recorded = harnessRecordedSessionNode(read.Body, held.Body, node.Entry)
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

// Decodes the session reader's verified item.
func harnessReopenReadNode(runId Id, read *SessionReadNode, held *SessionReadNode) (*HarnessJournalNode, error) {
	item, err := SessionItemRestore(held.Body.GetItem(), held.Body.GetParts(), held.PartBytes)
	if err != nil {
		return nil, err
	}
	if item, err = harnessTextPartsMarked(item, held); err != nil {
		return nil, err
	}
	entry, untrusted, sender, err := harnessRecordedEntry(item)
	if err != nil {
		return nil, err
	}
	// a flagged run keeps its flag on every node, and each entry keeps its own payload provenance
	return &HarnessJournalNode{RunId: runId, Entry: entry, Tainted: read.Flagged,
		Untrusted: untrusted, Sender: sender, Marks: HarnessMark(read.Body.GetMarks())}, nil
}

// item with a marker for each text part that the record holds no longer, or never did, as a continued run has it
// (session_continue.go). Its reference is no text, and a context that holds one doesn't render.
func harnessTextPartsMarked(item []byte, held *SessionReadNode) ([]byte, error) {
	var value any
	for _, part := range held.Body.GetParts() {
		if _, ok := held.PartBytes[part.GetPointer()]; ok || part.GetMediaType() == sessionWorkPartMediaType {
			continue
		}
		if value == nil {
			var err error
			if value, err = sessionItemDecode(item); err != nil {
				return nil, err
			}
		}
		if err := SessionPointerSet(value, part.GetPointer(), SessionPartMarker(part)); err != nil {
			return nil, err
		}
	}
	if value == nil {
		return item, nil
	}
	return json.Marshal(value)
}

// The live entry of a recorded item with its parts back, and whose text it holds, which the entry itself does not say.
func harnessRecordedEntry(item []byte) (entry *HarnessPiEntry, untrusted bool, sender string, err error) {
	entry = &HarnessPiEntry{}
	if err := json.Unmarshal(item, entry); err != nil {
		return nil, false, "", err
	}
	untrusted, sender = sessionHarnessEntryTrust(entry)
	entry.object.remove(sessionHarnessUntrustedMember)
	return entry, untrusted, sender, nil
}

// Registers the session journal and recorder as Harness sources.
func init() {
	RegisterHarnessSources("session", installHarnessSessionSources)
}

// Wires the session journal and the recorder into every Sidecar's Harness, each reading the network's journal, record,
// spool and catalog at use.
func installHarnessSessionSources(sidecar *Sidecar, sources *HarnessSources) error {
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) {
		journal, err := sidecar.SessionJournal()
		if err != nil {
			return nil, err
		}
		return journal, nil
	})
	newHarnessRecorder(&harnessRecorderArgs{
		Writer: func() (RecordWriter, error) {
			record, err := sidecar.Record()
			if err != nil {
				return nil, err
			}
			return record.Writer(), nil
		},
		Redactor: func() (*Redactor, error) {
			spool, err := sidecar.Spool()
			if err != nil {
				return nil, err
			}
			return spool.Redactor(), nil
		},
		Runs:    &harnessSidecarRuns{sidecar: sidecar},
		Version: sidecar.settings.AppVersion,
		Clock:   sidecar.settings.ClockOrReal(),
		Log:     sidecar.log,
		Catalog: func(ctx context.Context) (*InferCatalog, error) {
			router, err := sidecar.InferRouter()
			if err != nil {
				return nil, err
			}
			return router.Catalog(ctx)
		},
		List: sidecar.activeRedactions,
	}, journal)
	journal.reader = &harnessRecordNodeReader{record: sidecar.Record}
	sources.Journal = journal
	return nil
}
