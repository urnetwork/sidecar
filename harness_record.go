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
	// The vault a continuation read and verified the node in when it took it (session_continue.go), zero for a node no
	// continuation took.
	continuedLogId Id
}

// One run's nodes, by key, and its last call's context.
type harnessSessionRun struct {
	keyNodes map[string]*harnessSessionNode
	call     *protocol.CallContext
}

// The Harness's context journal over CTXH's session journal and harness-3.
type harnessSessionJournal struct {
	store    func() (harnessSessionStore, error)
	renderer SessionRenderer
	// told of each node once it is journaled, nil for none
	recorder *harnessRecorder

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
	parentNodeId, chain, ok := store.Node(*node.ParentRunId, parentKey)
	if held, adopted := self.heldNode(*node.ParentRunId, parentKey); !ok && adopted {
		// a run another device journaled, whose path a continuation took in (session_continue.go)
		parentNodeId, chain, ok = held.journaled.NodeId, held.journaled.ChainSha256, true
	}
	if !ok {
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

// The nodes of the path from key to its root, root first, as this journal holds them.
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
	journaled, err := store.Journal(ctx, run, sessionNode)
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
		sessionRun, ok := self.runs[node.RunId]
		if !ok {
			sessionRun = &harnessSessionRun{keyNodes: map[string]*harnessSessionNode{}}
			self.runs[node.RunId] = sessionRun
		}
		sessionRun.keyNodes[node.Entry.Id()] = &harnessSessionNode{node: node, journaled: journaled[0], native: native}
		if self.recorder != nil && record {
			return harnessModelChangeAfterAppend(sessionRun, node.Entry)
		}
		return nil
	}()
	if receipt != nil {
		receipt.takeAppend(self, native, node, sessionNode, journaled[0])
	}
	if self.recorder != nil && record {
		self.recorder.journaled(ctx, node, journaled[0], committedModelChange)
	}
	return nil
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

// The node of key in run, crossing into another run this journal holds where a continuation's root names one.
func (self *harnessSessionJournal) nodeWithLock(runId Id, key string) (*harnessSessionNode, bool) {
	if sessionRun, ok := self.runs[runId]; ok {
		if node, ok := sessionRun.keyNodes[key]; ok {
			return node, true
		}
	}
	for _, sessionRun := range self.runs {
		if node, ok := sessionRun.keyNodes[key]; ok {
			return node, true
		}
	}
	return nil, false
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

// A path's nodes as a render takes them: live, the entries as the loop journaled them, each with its trust, for the
// request sent; or as recorded, the journal's items and parts, for the request's hash, a mail tool's result as its
// reference, which names the hash of the text the model read in the text's place, as a rebuild reads it (§24.9;
// QD-1631).
func harnessRenderNodes(path []*harnessSessionNode, recorded bool) ([]*SessionRenderNode, error) {
	nodes := make([]*SessionRenderNode, 0, len(path))
	for _, node := range path {
		renderNode := &SessionRenderNode{NodeId: node.journaled.NodeId, Type: SessionNodeTypeOfPi(node.node.Entry.Type())}
		if node.node.fileEdit != nil {
			renderNode.Type = SessionNodeFileEdit
		}
		if recorded {
			renderNode.Item = node.journaled.Item
			renderNode.Parts = node.journaled.Parts
		} else {
			item, err := SessionHarnessEntryWithTrust(node.node.Entry, node.node.Untrusted, node.node.Sender).Json()
			if err != nil {
				return nil, err
			}
			renderNode.Item = item
		}
		nodes = append(nodes, renderNode)
	}
	return nodes, nil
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
	return self.renderTurn(args, nil)
}

// Renders the original request and optionally retains its native receipt scope from that same view.
func (self *harnessSessionJournal) renderTurn(args *HarnessRenderArgs, receipt *harnessTurnReceipt) (*InferRequest, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	request, recorded, err := self.renderCallWithLock(args, receipt)
	if err != nil {
		return nil, err
	}
	self.runs[args.RunId].call = recorded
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runs[args.RunId] == nil {
		return nil, fmt.Errorf("%w: the call's run is not journaled here", ErrSessionRenderRefused)
	}
	request, recorded, err := self.renderWithLock(args)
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	request, recorded, err := self.renderWithLock(args)
	if err != nil {
		return nil, nil, Id{}, err
	}
	vault := Id{}
	if input, ok := self.nodeWithLock(args.RunId, args.InputNodeId); ok && harnessSealedSessionEntry(input.journaled.Entry) {
		vault = input.journaled.Entry.LogId
	}
	return request, recorded, vault, nil
}

// Renders the live request and its recorded context from one journal view.
func (self *harnessSessionJournal) renderWithLock(args *HarnessRenderArgs) (*InferRequest, *protocol.CallContext, error) {
	return self.renderCallWithLock(args, nil)
}

// Renders the journal view and takes the optional receipt's native path from that same view.
func (self *harnessSessionJournal) renderCallWithLock(args *HarnessRenderArgs, receipt *harnessTurnReceipt) (*InferRequest, *protocol.CallContext, error) {
	path, err := self.pathWithLock(args.RunId, args.InputNodeId)
	if err != nil {
		return nil, nil, err
	}
	system, ok := self.nodeWithLock(args.RunId, args.SystemNodeId)
	if !ok {
		return nil, nil, fmt.Errorf("%w: the call's system node is not journaled here", ErrSessionRenderRefused)
	}
	systemNodeId := system.journaled.NodeId
	renderer := self.renderer
	for _, node := range path {
		if sessionHasPackedWorkArguments(node.journaled.Item) {
			renderer, err = SessionRendererOf(sessionRendererHarnessWorkParts)
			if err != nil {
				return nil, nil, err
			}
			break
		}
	}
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
	exact := true
	for _, node := range path {
		if harnessNodeMarked(node.journaled) {
			exact = false
		}
		for _, part := range node.journaled.Parts {
			if part.GetOmitted() {
				exact = false
			}
		}
	}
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
	vault       Id
	inputKey    string
	inputChain  [sha256.Size]byte
	// the request as rendered to be sent, which the dispatch is held to; context's request_sha256 is the recorded
	// form's, each part by its reference (§24.5), so it differs from this wherever the path holds a part
	sentSha256  [sha256.Size]byte
	context     *protocol.CallContext
	appendClaim atomic.Bool
	output      *RecordEntryRef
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
// verified from the same vault; the input is always one this journal sealed. A continued run's nodes may be any
// writer's the reader trusts: a rebuild crosses into them.
func (self *harnessTurnReceipt) takeRender(path []*harnessSessionNode, live []*SessionRenderNode, request *InferRequest, call *protocol.CallContext) {
	input := path[len(path)-1]
	if len(live) != len(path) || input.native == nil || !harnessSealedSessionEntry(input.journaled.Entry) {
		return
	}
	record, ok := input.native.record.(*SidecarRecord)
	if !ok || record == nil || record.writer == nil {
		return
	}
	vault := input.journaled.Entry.LogId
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
			if held.continuedLogId != vault || held.node.untrustedAccounting {
				return
			}
		} else if held.node.RunId != self.runId || own < i && held.node.ParentRunId != nil {
			return
		} else if held.native != nil {
			if held.native != input.native || held.node.AgentId != self.agentId || !harnessSealedSessionEntry(held.journaled.Entry) ||
				held.journaled.Entry.LogId != vault {
				return
			}
		} else if held.node.archived == nil || held.journaled != held.node.archived || held.node.recorded == nil ||
			held.node.untrustedAccounting || held.node.archivedLogId != vault {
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
	sent, err := SessionRequestSha256Of(request)
	if err != nil {
		return
	}
	self.store, self.writer, self.vault = input.native, record.writer, vault
	self.inputKey, self.inputChain = input.node.Entry.Id(), input.journaled.ChainSha256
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

// Accepts only the original signed append of the answer extending the submitted logical request's input: the request
// dispatched is the one rendered, and the output is recorded whole, a large part kept in blobs (never omitted) and
// checked against the item as the Harness wrote it, but where the record keeps a value of it out as a marker. A cut
// call's answer is what had come of it, whose stop reason says so.
func (self *harnessTurnReceipt) takeAppend(journal *harnessSessionJournal, store *SessionJournal, node *HarnessJournalNode, sessionNode *SessionNode, output *SessionJournaled) {
	if self.journal != journal || self.store == nil || self.store != store || self.context == nil || !self.ended && !self.cut ||
		node.RunId != self.runId || node.AgentId != self.agentId || sessionNode.ParentKey != self.inputKey ||
		!self.dispatchedAsRendered() ||
		output == nil || output.Key != node.Entry.Id() || output.NodeId == (Id{}) || !harnessSealedSessionEntry(output.Entry) ||
		output.Entry.LogId != self.vault || output.Stubs != 0 || output.SameAs != nil {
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
	ref := *output.Entry
	self.output, self.outputEntry, self.outputKey = &ref, node.Entry, output.Key
	self.context.OutputNodeIds = [][]byte{output.NodeId.Bytes()}
}

// The context of the run's last rendered call, with the response's node as its output, nil for none.
func (self *harnessSessionJournal) callContext(runId Id, outputKey string) *protocol.CallContext {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sessionRun, ok := self.runs[runId]
	if !ok || sessionRun.call == nil {
		return nil
	}
	call := &protocol.CallContext{
		InputNodeId: sessionRun.call.InputNodeId, SystemNodeId: sessionRun.call.SystemNodeId,
		RequestSha256: sessionRun.call.RequestSha256, Exact: sessionRun.call.Exact, Renderer: sessionRun.call.Renderer,
		Params: sessionRun.call.Params,
	}
	if node, ok := sessionRun.keyNodes[outputKey]; ok {
		call.OutputNodeIds = [][]byte{node.journaled.NodeId.Bytes()}
	}
	return call
}

// Lets the turn's session entries leave in the run's push.
func (self *harnessSessionJournal) TurnEnd(ctx context.Context, runId Id) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	return store.TurnEnd(ctx, runId)
}

// Forgets a closed run's nodes.
func (self *harnessSessionJournal) forget(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.runs, runId)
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

// One run as the recorder follows it.
type harnessRecordRun struct {
	agentId Id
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
	// each tool call's start, by its id
	toolStarted map[string]time.Time
	// the call in flight: its start, its response's node and attestation
	callStarted time.Time
	responseKey string
	attestation *protocol.AttestationResult
	cost        *RecordRunCost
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
		run = &harnessRecordRun{agentId: agentId, toolStarted: map[string]time.Time{}, cost: &RecordRunCost{}}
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
	draft.Source = RecordSourceObserved
	draft.RunId = &runId
	if draft.AgentId == nil {
		agentId := run.agentId
		draft.AgentId = &agentId
	}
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

// The agent's registered name and the model its next call runs on, "" where the Harness does not hold it.
func (self *harnessRecorder) agentOf(agentId Id) (string, string) {
	harness := self.harness.Load()
	if harness == nil {
		return "", ""
	}
	agent, ok := harness.Agent(agentId)
	if !ok {
		return "", ""
	}
	return agent.Name(), HarnessAgentModel(agent)
}

// A context entry of the run at stage: its harness, version, agent, model, and the title or the prompts.
func (self *harnessRecorder) writeContextWithLock(ctx context.Context, runId Id, run *harnessRecordRun, stage uint32) {
	label, model := self.agentOf(run.agentId)
	if run.model == "" {
		run.model = model
	}
	body := &protocol.ContextBody{Stage: stage, Harness: harnessRecordHarness, HarnessVersion: self.args.Version,
		AgentLabel: label, Model: run.contextModel()}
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

// What the journal tells the recorder of each node once it is journaled: a user's prompt, a committed model change,
// or a tool result whose tool_call names the session entry that holds it.
func (self *harnessRecorder) journaled(ctx context.Context, node *HarnessJournalNode, journaled *SessionJournaled, committedModelChange *HarnessPiEntry) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runWithLock(node.RunId, node.AgentId)
	if committedModelChange != nil {
		model := committedModelChange.object.str("modelId")
		previous := run.model
		run.model = model
		if previous != "" && previous != model {
			self.writeContextWithLock(ctx, node.RunId, run, 2)
		}
	}
	if node.Entry.Type() != HarnessPiEntryMessage {
		return
	}
	message := node.Entry.Message()
	switch message.Role() {
	case HarnessPiRoleUser:
		run.addPrompt(self.redact(node.RunId, harnessRecordRedactPlacePrompt, message.Text()), DefaultRecordBodySettings().ContextPromptByteCount, self.cut)
		if !run.started {
			run.started = true
			self.writeContextWithLock(ctx, node.RunId, run, 1)
		}
	case HarnessPiRoleAssistant:
		// the response's node, journaled before its message_end
		run.responseKey = node.Entry.Id()
	case HarnessPiRoleToolResult:
		self.writeToolCallWithLock(ctx, node, run, message, journaled)
	}
}

// A tool call's tool_call entry: empty input and output, its content the session entry holding its result and
// details, and the action id joining them.
func (self *harnessRecorder) writeToolCallWithLock(ctx context.Context, node *HarnessJournalNode, run *harnessRecordRun, message *HarnessPiMessage, journaled *SessionJournaled) {
	toolCallId, now := message.ToolCallId(), self.args.Clock.Now()
	body := &protocol.ToolCallBody{ToolName: message.ToolName(), ToolUseId: toolCallId, EndedMillis: now.UnixMilli()}
	body.Links, body.Paths = self.fileActivity(node, run.agentId, toolCallId, now)
	if started, ok := run.toolStarted[toolCallId]; ok {
		body.StartedMillis = harnessRecordStartedMillis(started, now, now.Sub(started))
		delete(run.toolStarted, toolCallId)
	}
	draft := &RecordDraft{Kind: RecordKindToolCall, Body: body}
	if body.ToolName == WebSearchToolName && node.Tool != nil && node.Tool.billingAgentId != nil &&
		*node.Tool.billingAgentId != (Id{}) {
		draft.AgentId = node.Tool.billingAgentId
	}
	if actionId, err := RecordToolActionId(node.RunId, toolCallId); err == nil {
		draft.ActionId = actionId[:]
	}
	if journaled.Entry != nil && !journaled.Entry.Spooled {
		draft.Content = []*RecordContentRef{{LogId: journaled.Entry.LogId, EntryId: journaled.Entry.EntryId, Commitment: journaled.Entry.Commitment}}
	}
	self.append(ctx, node.RunId, run, draft)
}

// When a call that ended at ended began, for its record. The two times are the wall clock's, which its keeper sets back
// by some milliseconds now and then, and a call that became a job at 30 s was recorded as one of 29.975 s: elapsed, which
// the machine counted, then moves the start back too, so that the record gives a call no less time than it took. A wall
// clock that went on further than elapsed says of a machine that slept, and its times stand.
func harnessRecordStartedMillis(started time.Time, ended time.Time, elapsed time.Duration) int64 {
	return min(started.UnixMilli(), ended.Add(-elapsed).UnixMilli())
}

// One of the Harness's events, in its loop's order: what the recorder reads of calls, tools and idles.
func (self *harnessRecorder) observe(agentId Id, event *HarnessEvent, receipt *harnessTurnReceipt) {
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runWithLock(runId, agentId)
	now := self.args.Clock.Now()
	switch event.Type {
	case HarnessEventToolExecutionStart:
		toolCallId := ""
		event.Decode("toolCallId", &toolCallId)
		run.toolStarted[toolCallId] = now
	case HarnessEventMessageStart:
		if receipt != nil {
			if receipt.journal != self.journal || receipt.runId != runId || receipt.agentId != agentId {
				break
			}
			if receipt.startedAt.IsZero() {
				receipt.startedAt = now
			}
		} else if message := event.Message(); message == nil || message.Role() != HarnessPiRoleAssistant {
			break
		}
		run.callStarted, run.attestation, run.responseKey = now, nil, ""
	case HarnessEventAttestation:
		raw := event.Field("result")
		if raw != nil {
			result := &protocol.AttestationResult{}
			if err := protojson.Unmarshal(raw, result); err == nil {
				run.attestation = result
			}
		}
	case HarnessEventMessageEnd:
		if receipt != nil {
			self.writeTurnReceiptWithLock(ctx, runId, run, receipt, now, true)
		} else if message := event.Message(); message != nil && message.Role() == HarnessPiRoleAssistant {
			self.writeModelCallWithLock(ctx, runId, run, message, event, now)
		}
	case HarnessEventAgentStart:
		run.running = true
	case HarnessEventAgentSettled:
		run.running = false
		self.writeIdleWithLock(ctx, runId, run)
	case HarnessEventFile:
		if file := event.File(); file != nil {
			self.countFileWithLock(ctx, runId, run, file.Action)
		}
	case HarnessEventHumanInput:
		if input := event.HumanInput(); input != nil {
			self.countHumanInputWithLock(ctx, runId, run, input)
		}
	}
}

// A finished call's model_call: InferModelCall's body of the call as its message names it, with its context, the
// response's node its output, and the id event says it was sent under (§6.8). A call the record cannot hold is the run's
// gap.
func (self *harnessRecorder) writeModelCallWithLock(ctx context.Context, runId Id, run *harnessRecordRun, message *HarnessPiMessage, event *HarnessEvent, now time.Time) {
	model := message.Model()
	var entry *InferCatalogEntry
	if self.args.Catalog != nil {
		if event.localModelCall {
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
		ownRequestId: event.callRequestId, StartedAt: run.callStarted}
	if !run.callStarted.IsZero() {
		args.Duration = now.Sub(run.callStarted)
	}
	body, err := InferModelCall(args)
	if err != nil {
		self.modelCallGap(ctx, runId, err)
		return
	}
	if self.journal != nil {
		body.Context = self.journal.callContext(runId, run.responseKey)
	}
	run.cost.AddCall(body, self.args.Cost)
	self.append(ctx, runId, run, &RecordDraft{Kind: RecordKindModelCall, Body: body})
}

// A compaction's summary call, which ends no turn and has no message of its own: its model_call's context is the path
// its instruction closes, exactly what the summary replaces (§24.4), and names no output, since the summary joins the
// record only when the compaction installs it. Its cost is the run's, and it is written beside its context, in vault
// where that is known.
func (self *harnessRecorder) recordSummaryCall(ctx context.Context, runId Id, agentId Id, args *InferModelCallArgs, call *protocol.CallContext, vault Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runWithLock(runId, agentId)
	args.Duration = self.args.Clock.Now().Sub(args.StartedAt)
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

// Closes a checked dispatch that cannot produce its ordinary assistant message_end.
func (self *harnessRecorder) abandonTurnReceipt(receipt *harnessTurnReceipt) {
	self.closeTurnReceipt(receipt, false)
}

// Closes a call no message_end follows, answered where its answer is journaled.
func (self *harnessRecorder) closeTurnReceipt(receipt *harnessTurnReceipt, answered bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runWithLock(receipt.runId, receipt.agentId)
	self.writeTurnReceiptWithLock(context.Background(), receipt.runId, run, receipt, self.args.Clock.Now(), answered)
}

// Charges the actual call once and writes its original output association only into the assistant's signed vault. A cut
// call is signed with the context it was sent and what is kept of its answer, or no output, so nothing of the run is
// missing.
func (self *harnessRecorder) writeTurnReceiptWithLock(ctx context.Context, runId Id, run *harnessRecordRun,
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
	args := &InferModelCallArgs{Call: &InferCall{Entry: selected.entry, Name: selected.name}, Usage: usage,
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
	vault := Id{}
	if messageEnded && receipt.output != nil {
		vault = receipt.output.LogId
	} else if receipt.cut && receipt.dispatchedAsRendered() {
		vault = receipt.vault
	}
	if vault == (Id{}) || self.args.Writer == nil {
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
		return native.appendModelCallInVault(draft, vault)
	})
}

// At an idle: the run's coverage, source harness, and its cost.
func (self *harnessRecorder) writeIdleWithLock(ctx context.Context, runId Id, run *harnessRecordRun) {
	gaps := self.writeCoverageWithLock(ctx, runId, run)
	if body, ok := run.cost.Body(gaps); ok {
		draft := RecordRunCostDraft(runId, body)
		self.append(ctx, runId, run, draft)
	}
}

// The run's coverage, answering the gaps it names.
func (self *harnessRecorder) writeCoverageWithLock(ctx context.Context, runId Id, run *harnessRecordRun) []string {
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
	sessionRun := &harnessSessionRun{keyNodes: map[string]*harnessSessionNode{}}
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
		} else if packed := node.recordedWork; packed != nil {
			journaled.Item, journaled.Parts = packed.Item, packed.Parts
			journaled.Redactions, journaled.Stubs = packed.Redactions, packed.Stubs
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
		sessionRun.keyNodes[key] = &harnessSessionNode{node: node, journaled: journaled}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runs[runId] = sessionRun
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
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, err
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	view, err := reader.Open(ctx, vaultId, runId)
	if err != nil {
		return nil, err
	}
	return harnessNodesFromSessionView(view, record.writer.sidecarId)
}

// Reads live entries and keeps their original verified archive forms for the
// next request's hash. A flagged run keeps its flag and its individual entries
// keep their original payload provenance.
func harnessNodesFromSessionView(view *SessionRunView, sidecarId Id) ([]*HarnessJournalNode, error) {
	nodes := []*HarnessJournalNode{}
	for _, read := range view.Nodes {
		held, ok := view.itemOf(read)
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

// Decodes the session reader's verified item. Missing packed work data
// cannot be substituted in the next live model call after reopening.
func harnessReopenReadNode(runId Id, read *SessionReadNode, held *SessionReadNode) (*HarnessJournalNode, error) {
	if err := sessionRequirePackedWorkArguments(held.Body.GetItem(), held.Body.GetParts(), held.PartBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	item, err := SessionItemRestore(held.Body.GetItem(), held.Body.GetParts(), held.PartBytes)
	if err != nil {
		return nil, err
	}
	entry := &HarnessPiEntry{}
	if err := json.Unmarshal(item, entry); err != nil {
		return nil, err
	}
	untrusted, sender := sessionHarnessEntryTrust(entry)
	entry.object.remove(sessionHarnessUntrustedMember)
	// a flagged run keeps its flag on every node, and each entry keeps its own payload provenance
	node := &HarnessJournalNode{RunId: runId, Entry: entry, Tainted: read.Flagged,
		Untrusted: untrusted, Sender: sender, Marks: HarnessMark(read.Body.GetMarks())}
	if sessionHasPackedWorkArguments(held.Body.GetItem()) {
		node.recordedWork = &SessionJournaled{Item: held.Body.GetItem(), Parts: held.Body.GetParts(),
			Redactions: int(read.Body.GetRedactions()), Stubs: int(read.Body.GetStubs())}
	}
	return node, nil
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
	sources.Journal = journal
	return nil
}
