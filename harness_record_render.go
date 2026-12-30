//go:build !ios_extension && !sidecar_http

// A call's render from what is new since its run's last one (DESIGN-COMPUTE §24.6, §53.3). A run keeps the context its
// last call rendered, so a call reads only the nodes journaled since, whatever the session's length. The request and
// its request_sha256 are the ones a render of the whole path gives.
//
//	path      copied under the journal's lock, sharing what it has in common with the last call's, and rendered under the
//	          run's own
//	node      read once: its place in a context, and the message it renders to. The recorded form is rendered again only
//	          where a redaction, a stub or a part makes it differ from the live one
//	hash      goes on from the last call's, whose messages stand before the new ones
//	restart   a compaction or another branch chooses the context again, keeping each message both hold. A change of the
//	          system message hashes the context's messages again
//	released  the text of a node no call carried is read back where the context holds it again (harness_record_release.go)
//	whole     any other renderer, and a node whose recorded form stands elsewhere than its live one, render the whole
//	          path, twice
//
// A request shares its messages with the run's other requests: a caller replaces a message in its own list and never
// changes one.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// A path only a whole render reads.
var errHarnessRenderWhole = errors.New("the path renders whole")

// What a node's two forms say of its place in a context.
type harnessNodeShape struct {
	entryType HarnessPiEntryType
	key       string
	system    bool
	// a compaction's first kept entry
	firstKept string
	// a model change's names, before and after
	previousModel string
	nextModel     string
	toolResult    bool
	// a model's answer
	answer bool
	// the recorded form is the live one
	same bool
	// the recorded form with its parts put back is the live one
	whole bool
	// the record names what was sent of the node: whole, by the hash of a part past a storage cap, or by a marker's own
	// references. namedAsRoot says it of a continuation's first node, which is recorded without its parent's key, another
	// run's (sessionNodeOf), and of a marked one
	named       bool
	namedAsRoot bool
	// the recorded form holds a marker, a stub or a reference where the request sent held something else
	inexact bool
}

// The place an entry takes in a context.
func newHarnessNodeShape(entry *HarnessPiEntry) *harnessNodeShape {
	shape := &harnessNodeShape{entryType: entry.Type(), key: entry.Id(), system: sessionHarnessIsSystem(entry)}
	switch shape.entryType {
	case HarnessPiEntryCompaction:
		_, shape.firstKept, _, _ = entry.Compaction()
	case HarnessPiEntryModelChange:
		shape.previousModel, shape.nextModel = entry.object.str("previousModelId"), entry.object.str("modelId")
	}
	return shape
}

// Whether both stand at the same place in a context.
func (self *harnessNodeShape) placedAs(other *harnessNodeShape) bool {
	return self.entryType == other.entryType && self.key == other.key && self.system == other.system &&
		self.firstKept == other.firstKept
}

// The node's shape, read at its first render. Errors where a form does not read, and errHarnessRenderWhole where the two
// are placed apart.
func (self *harnessSessionNode) shapeOf() (*harnessNodeShape, error) {
	if shape := self.shape.Load(); shape != nil {
		return shape, nil
	}
	live, err := harnessRenderNode(self, false)
	if err != nil {
		return nil, err
	}
	entry, err := sessionHarnessEntryOf(live.Item)
	if err != nil {
		return nil, err
	}
	shape := newHarnessNodeShape(entry)
	if message := self.node.Entry.Message(); message != nil {
		shape.toolResult = message.Role() == HarnessPiRoleToolResult
		shape.answer = message.Role() == HarnessPiRoleAssistant
	}
	journaled := self.journaled
	if canonical, err := CanonicalJson(live.Item); err == nil {
		shape.same = len(journaled.Parts) == 0 && bytes.Equal(canonical, journaled.Item)
		shape.whole = shape.same || sessionItemWhole(canonical, journaled.Item, journaled.Parts)
		shape.named = shape.whole || sessionItemMatches(canonical, journaled.Item, journaled.Parts)
		if !shape.named {
			shape.namedAsRoot = harnessNodeNamedAsRoot(live.Item, journaled)
		}
	}
	if harnessNodeMarked(journaled) {
		shape.named = harnessMarkedNodeHeld(journaled)
		shape.namedAsRoot = shape.named
	}
	if !shape.same {
		recorded, err := harnessRenderNode(self, true)
		if err != nil {
			return nil, err
		}
		entry, err := sessionHarnessEntryOf(recorded.Item)
		if err != nil {
			return nil, err
		}
		if !shape.placedAs(newHarnessNodeShape(entry)) {
			return nil, errHarnessRenderWhole
		}
	}
	shape.inexact = harnessNodeInexact(journaled)
	self.shape.Store(shape)
	return shape, nil
}

// Whether the record names what was sent of a continuation's first node, live its item with its parent's key.
func harnessNodeNamedAsRoot(live []byte, journaled *SessionJournaled) bool {
	entry, err := sessionHarnessEntryOf(live)
	if err != nil {
		return false
	}
	root, err := harnessSessionRootEntry(entry).Json()
	if err != nil {
		return false
	}
	canonical, err := CanonicalJson(root)
	return err == nil && sessionItemMatches(canonical, journaled.Item, journaled.Parts)
}

// Whether a marker, a stub or mail kept by reference stands where the request sent held something else, or a part past a
// storage cap is kept by its hash alone.
func harnessNodeInexact(journaled *SessionJournaled) bool {
	return harnessNodeMarked(journaled) ||
		slices.ContainsFunc(journaled.Parts, func(part *protocol.SessionPart) bool { return part.GetOmitted() })
}

// The message the node renders to in one of its forms, nil for none.
func (self *harnessSessionNode) message(shape *harnessNodeShape, recorded bool) (*InferMessage, error) {
	node, err := harnessRenderNode(self, recorded)
	if err != nil {
		return nil, err
	}
	form := sessionRenderSend
	if recorded {
		form = sessionRenderHash
	}
	item, err := sessionRenderItemOf(node, form)
	if err != nil {
		return nil, err
	}
	return sessionHarnessMessage(item, self.node.untrustedAccounting && shape.toolResult)
}

// The system messages in force, in one form, as a request holds them.
type harnessSystemRender struct {
	nodes                  []*harnessSessionNode
	text                   string
	tools                  []*InferTool
	skillSectionByteCounts []int
	// RFC 8785, for the request's hash
	messageJson []byte
	toolsJson   []byte
}

// The render of nodes, self where it is of the same ones.
func (self *harnessSystemRender) forNodes(nodes []*harnessSessionNode, recorded bool) (*harnessSystemRender, error) {
	if self != nil && slices.Equal(self.nodes, nodes) {
		return self, nil
	}
	form := sessionRenderSend
	if recorded {
		form = sessionRenderHash
	}
	items := make([]*SessionRenderItem, 0, len(nodes))
	for _, node := range nodes {
		renderNode, err := harnessRenderNode(node, recorded)
		if err != nil {
			return nil, err
		}
		item, err := sessionRenderItemOf(renderNode, form)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	text, tools, skillSectionByteCounts, err := sessionHarnessSystem(items)
	if err != nil {
		return nil, err
	}
	system := &harnessSystemRender{nodes: slices.Clone(nodes), text: text, tools: tools, skillSectionByteCounts: skillSectionByteCounts}
	if message := system.message(); message != nil {
		if system.messageJson, err = harnessCanonicalJson(message); err != nil {
			return nil, err
		}
	}
	if len(tools) != 0 {
		if system.toolsJson, err = harnessCanonicalJson(tools); err != nil {
			return nil, err
		}
	}
	return system, nil
}

// The request's system message, nil for no text.
func (self *harnessSystemRender) message() *InferMessage {
	if self.text == "" {
		return nil
	}
	return &InferMessage{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: self.text}}}
}

// value as RFC 8785 JSON.
func harnessCanonicalJson(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return CanonicalJson(encoded)
}

// How far a request's hash went at one of the run's calls.
type harnessRequestMark struct {
	// the context's nodes hashed
	nodeCount int
	// a message stands before the next
	follows bool
	hash    hash.Cloner
}

// The running hash of one form of a run's requests.
type harnessRequestHash struct {
	// the request's RFC 8785 form up to its first context message
	opening []byte
	// oldest first
	marks []*harnessRequestMark
}

// The calls whose hash another branch of the run's session can go on from.
const harnessRequestMarkCount = 4

// Forgets what was hashed past the context's first nodeCount nodes.
func (self *harnessRequestHash) truncate(nodeCount int) {
	self.marks = slices.DeleteFunc(self.marks, func(mark *harnessRequestMark) bool { return nodeCount < mark.nodeCount })
}

// Whether request is sent with its system's tools. A consult's or a judge's call may use none, and is sent without the
// list, as harness-3 renders it.
func harnessRequestTakesTools(request *InferRequest) bool {
	return request.ToolChoice != "none"
}

// SessionRequestSha256Of of request, whose messages are system's and those messageOf gives for the context's nodes, nil
// for none, and whose tools are system's, none where the request may use none.
func (self *harnessRequestHash) sum(request *InferRequest, system *harnessSystemRender, nodeCount int,
	messageOf func(i int) (*InferMessage, error)) ([sha256.Size]byte, error) {
	none := [sha256.Size]byte{}
	shell := *request
	shell.Messages, shell.Tools = nil, nil
	encoded, err := harnessCanonicalJson(&shell)
	if err != nil {
		return none, err
	}
	// RFC 8785 sorts the names, so tools stand last, and no value before the messages holds this name
	messagesName := []byte(`"messages":`)
	at := bytes.Index(encoded, append(slices.Clone(messagesName), "null"...))
	if at < 0 {
		return none, fmt.Errorf("%w: a request with no messages", ErrSessionRenderRefused)
	}
	opening := slices.Concat(encoded[:at], messagesName, []byte("["), system.messageJson)
	closing := encoded[at+len(messagesName)+len("null"):]
	if len(system.toolsJson) != 0 && harnessRequestTakesTools(request) {
		closing = slices.Concat(closing[:len(closing)-1], []byte(`,"tools":`), system.toolsJson, []byte("}"))
	}
	if !bytes.Equal(self.opening, opening) {
		start := sha256.New()
		start.Write(opening)
		self.opening = opening
		self.marks = []*harnessRequestMark{{follows: len(system.messageJson) != 0, hash: start.(hash.Cloner)}}
	}
	mark := *self.marks[len(self.marks)-1]
	if mark.hash, err = mark.hash.Clone(); err != nil {
		return none, err
	}
	for ; mark.nodeCount < nodeCount; mark.nodeCount += 1 {
		message, err := messageOf(mark.nodeCount)
		if err != nil {
			return none, err
		}
		if message == nil {
			continue
		}
		messageJson, err := harnessCanonicalJson(message)
		if err != nil {
			return none, err
		}
		if mark.follows {
			mark.hash.Write([]byte(","))
		}
		mark.hash.Write(messageJson)
		mark.follows = true
	}
	if self.marks[len(self.marks)-1].nodeCount < mark.nodeCount {
		if harnessRequestMarkCount <= len(self.marks) {
			// the first stays, where another branch starts from
			self.marks = slices.Delete(self.marks, 1, 2)
		}
		self.marks = append(self.marks, &mark)
	}
	if !mark.follows {
		// a request with no message holds null
		return SessionRequestSha256Of(request)
	}
	end, err := mark.hash.Clone()
	if err != nil {
		return none, err
	}
	end.Write([]byte("]"))
	end.Write(closing)
	return [sha256.Size]byte(end.Sum(nil)), nil
}

// Whose path a run's is, for its receipts: one run's, sealed by one journal into one vault for one agent, or left by it in
// the spool, or read back from the vault as the writer's own, below the nodes that a continuation took from the same vault
// (§24.7). It judges a path as harnessTurnReceipt.takeRender does, a node at a time.
type harnessPathOwner struct {
	// the run whose nodes the path ends in, and their vault, zero until a node names it
	runId Id
	vault Id
	// nil, and no agent, while every node of the run was read back
	native  *SessionJournal
	agentId Id
	// a node of the run is another's, the record doesn't name what was sent of it, or it doesn't continue the nodes
	// before it
	broken bool
	// the vault a continuation verified every node so far in, and whether one was not
	takenVault  Id
	takenBroken bool
}

// Takes in the path's next node.
func (self *harnessPathOwner) add(first bool, held *harnessSessionNode, shape *harnessNodeShape) {
	vault, waits := held.node.archivedLogId, false
	if held.native != nil {
		vault = Id{}
		if waits = harnessSpooledSessionEntry(held.journaled); !waits && harnessSealedSessionEntry(held.journaled.Entry) {
			vault = held.journaled.Entry.LogId
		}
	}
	hasVault := !waits && vault != (Id{})
	named := shape.named
	linked := held.node.ParentRunId
	if first {
		self.runId, self.vault, self.takenVault = held.node.RunId, vault, held.continuedLogId
		self.broken = linked != nil
	} else if held.node.RunId != self.runId {
		// a continuation's own nodes start here, linked to the node before them
		if waits {
			vault = self.takenVault
		}
		named = shape.namedAsRoot
		self.broken = linked == nil || *linked != self.runId || self.takenBroken || self.takenVault != vault
		self.runId, self.vault, self.native, self.agentId = held.node.RunId, vault, nil, Id{}
	} else if linked != nil {
		self.broken = true
	}
	if !named || held.node.untrustedAccounting || held.continuedLogId == (Id{}) || held.continuedLogId != self.takenVault {
		self.takenBroken = true
	}
	switch {
	case held.native == nil:
		if !held.readBackOwn() {
			self.broken = true
		}
	case !waits && !hasVault:
		self.broken = true
		return
	default:
		if self.native == nil {
			self.native, self.agentId = held.native, held.node.AgentId
		}
		if held.native != self.native || held.node.AgentId != self.agentId {
			self.broken = true
		}
	}
	if self.vault == (Id{}) {
		self.vault = vault
	}
	if !waits && (!hasVault || vault != self.vault) || !named {
		self.broken = true
	}
}

// Whether the node is the writer's own observed entry, read back from its vault.
func (self *harnessSessionNode) readBackOwn() bool {
	return self.node.archived != nil && self.journaled == self.node.archived && self.node.recorded != nil &&
		!self.node.untrustedAccounting
}

// The render of a run's newest call, which its next goes on from. A run renders one call at a time.
type harnessRunRender struct {
	renderLock sync.Mutex

	path         []*harnessSessionNode
	inexactCount int
	owner        harnessPathOwner
	// the places in the path of its system messages, and of its newest compaction, -1 for none
	systemsAt    []int
	compactionAt int

	// the context: its nodes' places in the path, the message each renders to, nil for none, and how many messages
	// stand up to each
	contextAt     []int
	rendered      []*InferMessage
	messageCounts []int
	messages      []*InferMessage
	// the context's nodes whose recorded form differs, its tool results no writer was verified for, and its model
	// changes, by their places in it
	differs      []int
	untrusted    []int
	modelChanges []int

	liveSystem     *harnessSystemRender
	recordedSystem *harnessSystemRender
	// the requests as sent and as recorded
	sent     harnessRequestHash
	recorded harnessRequestHash
	// the run's paths render whole, so its text stays (harness_record_release.go)
	whole bool
}

// Takes path, whose first shared nodes are the last call's, and renders what its context holds past it. hold puts back
// the text of the nodes at the path's places it is given.
func (self *harnessRunRender) take(path []*harnessSessionNode, shared int, hold func(at []int) error) error {
	goesOn := 0 < shared && shared == len(self.path)
	from, compactionAt := 0, self.compactionAt
	if goesOn {
		from = shared
	}
	if err := self.scan(path, from); err != nil {
		return err
	}
	if goesOn && self.compactionAt == compactionAt {
		self.contextAt = self.appendContext(self.contextAt, shared)
	} else {
		contextAt := self.chooseContext()
		kept := 0
		for kept < min(len(self.rendered), len(contextAt)) && contextAt[kept] < shared && contextAt[kept] == self.contextAt[kept] {
			kept += 1
		}
		self.truncate(kept)
		self.contextAt = contextAt
	}
	if err := hold(self.contextAt[len(self.rendered):]); err != nil {
		return err
	}
	return self.renderContext()
}

// Reads the shapes of path past its first from nodes, which it shares with the last.
func (self *harnessRunRender) scan(path []*harnessSessionNode, from int) error {
	self.path = path
	if from == 0 {
		self.inexactCount, self.owner, self.systemsAt, self.compactionAt = 0, harnessPathOwner{}, nil, -1
	}
	for i := from; i < len(path); i += 1 {
		shape, err := path[i].shapeOf()
		if err != nil {
			return err
		}
		if shape.inexact {
			self.inexactCount += 1
		}
		if shape.system {
			self.systemsAt = append(self.systemsAt, i)
		}
		if shape.entryType == HarnessPiEntryCompaction {
			self.compactionAt = i
		}
		self.owner.add(i == 0, path[i], shape)
	}
	return nil
}

// The path's context, as sessionHarnessContext chooses it: the newest compaction, then the nodes from its first kept
// entry on, the system messages apart.
func (self *harnessRunRender) chooseContext() []int {
	if self.compactionAt < 0 {
		return self.appendContext(nil, 0)
	}
	keepFrom := self.compactionAt
	firstKept := self.path[keepFrom].shape.Load().firstKept
	for i := range self.compactionAt {
		if self.path[i].shape.Load().key == firstKept {
			keepFrom = i
			break
		}
	}
	return self.appendContext([]int{self.compactionAt}, keepFrom)
}

// contextAt with the path's nodes past its first from.
func (self *harnessRunRender) appendContext(contextAt []int, from int) []int {
	for i := from; i < len(self.path); i += 1 {
		if i != self.compactionAt && !self.path[i].shape.Load().system {
			contextAt = append(contextAt, i)
		}
	}
	return contextAt
}

// Forgets what was rendered past the context's first nodeCount nodes.
func (self *harnessRunRender) truncate(nodeCount int) {
	self.messages = self.messages[:self.messageCount(nodeCount)]
	self.rendered, self.messageCounts = self.rendered[:nodeCount], self.messageCounts[:nodeCount]
	self.differs = slices.DeleteFunc(self.differs, func(at int) bool { return nodeCount <= at })
	self.untrusted = slices.DeleteFunc(self.untrusted, func(at int) bool { return nodeCount <= at })
	self.modelChanges = slices.DeleteFunc(self.modelChanges, func(at int) bool { return nodeCount <= at })
	self.sent.truncate(nodeCount)
	self.recorded.truncate(nodeCount)
}

// The messages the context's first nodeCount nodes render to.
func (self *harnessRunRender) messageCount(nodeCount int) int {
	if nodeCount == 0 {
		return 0
	}
	return self.messageCounts[nodeCount-1]
}

// Renders the context's nodes past those rendered.
func (self *harnessRunRender) renderContext() error {
	for i := len(self.rendered); i < len(self.contextAt); i += 1 {
		node := self.path[self.contextAt[i]]
		shape := node.shape.Load()
		message, err := node.message(shape, false)
		if err != nil {
			return err
		}
		if message != nil {
			self.messages = append(self.messages, message)
		} else if shape.entryType == HarnessPiEntryModelChange {
			self.modelChanges = append(self.modelChanges, i)
		}
		if !shape.same {
			self.differs = append(self.differs, i)
		}
		if node.node.untrustedAccounting && shape.toolResult {
			self.untrusted = append(self.untrusted, i)
		}
		self.rendered, self.messageCounts = append(self.rendered, message), append(self.messageCounts, len(self.messages))
	}
	return nil
}

// Renders the system messages in force up to the path's place systemAt.
func (self *harnessRunRender) renderSystem(systemAt int) error {
	nodes := []*harnessSessionNode{}
	same := true
	for _, i := range self.systemsAt {
		if i <= systemAt {
			nodes = append(nodes, self.path[i])
			same = same && self.path[i].shape.Load().same
		}
	}
	var err error
	if self.liveSystem, err = self.liveSystem.forNodes(nodes, false); err != nil {
		return err
	}
	if same {
		self.recordedSystem = self.liveSystem
		return nil
	}
	self.recordedSystem, err = self.recordedSystem.forNodes(nodes, true)
	return err
}

// The request sent, of the call's params.
func (self *harnessRunRender) request(params []byte) (*InferRequest, error) {
	request, _, err := sessionHarnessRequestOf(params, SessionRendererHarness3)
	if err != nil {
		return nil, err
	}
	messages := make([]*InferMessage, 0, 1+len(self.messages))
	if system := self.liveSystem.message(); system != nil {
		messages = append(messages, system)
	}
	systemCount := len(messages)
	messages = append(messages, self.messages...)
	if harnessRequestTakesTools(request) {
		// a call's own tools, since a provider's form marks them
		for _, tool := range self.liveSystem.tools {
			copied := *tool
			request.Tools = append(request.Tools, &copied)
		}
	}
	request.harnessSkillSectionByteCounts = slices.Clone(self.liveSystem.skillSectionByteCounts)
	for _, at := range self.modelChanges {
		shape := self.path[self.contextAt[at]].shape.Load()
		request.Messages = messages[:systemCount+self.messageCount(at)]
		request.noteCacheEffort(shape.previousModel, shape.nextModel)
	}
	request.Messages = nil
	if len(messages) != 0 {
		request.Messages = messages
	}
	return request, nil
}

// The hash of request in the form recorded.
func (self *harnessRunRender) recordedSha256(request *InferRequest) ([sha256.Size]byte, error) {
	return self.recorded.sum(request, self.recordedSystem, len(self.contextAt), func(i int) (*InferMessage, error) {
		node := self.path[self.contextAt[i]]
		if shape := node.shape.Load(); !shape.same {
			return node.message(shape, true)
		}
		return self.rendered[i], nil
	})
}

// The hash of request as sent, whose recorded form's is recordedSha256.
func (self *harnessRunRender) sentSha256(request *InferRequest, recordedSha256 [sha256.Size]byte) ([sha256.Size]byte, error) {
	if len(self.differs) == 0 && self.recordedSystem == self.liveSystem {
		return recordedSha256, nil
	}
	return self.sent.sum(request, self.liveSystem, len(self.contextAt), func(i int) (*InferMessage, error) {
		return self.rendered[i], nil
	})
}

// The path from the input node to its root, root first, how many of its first nodes are held's, whose memory it takes
// over, and held's nodes past them.
func (self *harnessSessionJournal) extendPathWithLock(sessionRun *harnessSessionRun, runId Id, held []*harnessSessionNode,
	inputKey string) ([]*harnessSessionNode, int, []*harnessSessionNode, error) {
	added := []*harnessSessionNode{}
	shared := 0
	for key := inputKey; key != ""; {
		node, ok := self.nodeWithLock(runId, key)
		if !ok {
			return nil, 0, nil, fmt.Errorf("%w: node %s is not journaled here", ErrSessionRenderRefused, key)
		}
		if 0 < node.depth && node.depth <= len(held) && held[node.depth-1] == node {
			shared = node.depth
			break
		}
		if len(sessionRun.keyNodes)+len(sessionRun.inherited) <= len(added) {
			return nil, 0, nil, fmt.Errorf("%w: the session tree loops", ErrSessionRenderRefused)
		}
		added = append(added, node)
		key, _ = node.node.Entry.ParentId()
	}
	slices.Reverse(added)
	for i, node := range added {
		// one path leads to a node, so another run that holds it finds the same place and writes nothing
		if depth := shared + i + 1; node.depth != depth {
			node.depth = depth
		}
	}
	left := slices.Clone(held[shared:])
	return append(held[:shared], added...), shared, left, nil
}

// Renders the live request and its recorded context, taking the optional receipt's native path from the same view. A
// held run renders one call at a time, and no other run waits for it.
func (self *harnessSessionJournal) render(ctx context.Context, args *HarnessRenderArgs, receipt *harnessTurnReceipt) (*InferRequest, *protocol.CallContext, error) {
	sessionRun := func() *harnessSessionRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.runs[args.RunId]
	}()
	if sessionRun == nil {
		return nil, nil, fmt.Errorf("%w: the call's run is not journaled here", ErrSessionRenderRefused)
	}
	state := &sessionRun.render
	state.renderLock.Lock()
	defer state.renderLock.Unlock()
	systemAt, startedOver := -1, false
	path, shared, left, system, err := func() ([]*harnessSessionNode, int, []*harnessSessionNode, *harnessSessionNode, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if sessionRun.replaced {
			sessionRun.replaced = false
			state.path = nil
		}
		startedOver = len(state.path) == 0
		path, shared, left, err := self.extendPathWithLock(sessionRun, args.RunId, state.path, args.InputNodeId)
		if err != nil {
			return nil, 0, nil, nil, err
		}
		for _, node := range sessionRun.release.added {
			if at := node.depth - 1; at < 0 || len(path) <= at || path[at] != node {
				// no call carried it, as the last results before a compaction, and this one doesn't
				left = append(left, node)
			}
		}
		sessionRun.release.added = nil
		system, ok := self.nodeWithLock(args.RunId, args.SystemNodeId)
		if !ok {
			return nil, 0, nil, nil, fmt.Errorf("%w: the call's system node is not journaled here", ErrSessionRenderRefused)
		}
		if at := system.depth - 1; 0 <= at && at < len(path) && path[at] == system {
			systemAt = at
		}
		return path, shared, left, system, nil
	}()
	if err != nil {
		state.path = nil
		return nil, nil, err
	}
	if len(path) == 0 {
		return nil, nil, fmt.Errorf("%w: a call with no input node", ErrSessionRenderRefused)
	}
	compactionAt := state.compactionAt
	request, call, err := self.renderState(state, path, shared, systemAt, args, receipt, func(at []int) error {
		return self.restorePath(ctx, sessionRun, path, at)
	})
	if err != nil {
		// the next call reads the path again
		state.path = nil
	}
	if errors.Is(err, errHarnessRenderWhole) {
		state.whole = true
		every := make([]int, len(path))
		for i := range every {
			every[i] = i
		}
		if err := self.restorePath(ctx, sessionRun, path, every); err != nil {
			return nil, nil, err
		}
		return self.renderWhole(path, system, args, receipt)
	}
	if err != nil {
		return nil, nil, err
	}
	if !startedOver && state.compactionAt != compactionAt && 0 <= state.compactionAt {
		// a compaction on the path leaves out nodes before it
		left = append(left, path[:state.compactionAt]...)
	}
	if startedOver || len(left) != 0 {
		self.releaseLeft(args.RunId, sessionRun, left, startedOver)
	}
	return request, call, nil
}

// The request and its recorded context from the run's last render and what path adds to it, its system message in force
// at systemAt.
func (self *harnessSessionJournal) renderState(state *harnessRunRender, path []*harnessSessionNode, shared int, systemAt int,
	args *HarnessRenderArgs, receipt *harnessTurnReceipt, hold func(at []int) error) (*InferRequest, *protocol.CallContext, error) {
	if _, ok := self.renderer.(sessionHarnessRenderer); !ok {
		return nil, nil, errHarnessRenderWhole
	}
	if err := state.take(path, shared, hold); err != nil {
		return nil, nil, err
	}
	if systemAt < 0 || !path[systemAt].shape.Load().system {
		return nil, nil, fmt.Errorf("%w: the call's system node is no system message on its path", ErrSessionRenderRefused)
	}
	if err := state.renderSystem(systemAt); err != nil {
		return nil, nil, err
	}
	var untrustedResults []Id
	for _, at := range state.untrusted {
		untrustedResults = append(untrustedResults, path[state.contextAt[at]].journaled.NodeId)
	}
	params, err := harnessRenderParams(args, untrustedResults)
	if err != nil {
		return nil, nil, err
	}
	request, err := state.request(params)
	if err != nil {
		return nil, nil, err
	}
	hash, err := state.recordedSha256(request)
	if err != nil {
		return nil, nil, err
	}
	input := path[len(path)-1]
	call := &protocol.CallContext{
		InputNodeId:   input.journaled.NodeId.Bytes(),
		SystemNodeId:  path[systemAt].journaled.NodeId.Bytes(),
		RequestSha256: hash[:],
		Exact:         state.inexactCount == 0,
		Renderer:      self.renderer.Id(),
		Params:        params,
	}
	if owner := &state.owner; receipt != nil && !owner.broken && owner.runId == receipt.runId && owner.agentId == receipt.agentId &&
		owner.native == input.native {
		receipt.takeOwned(input, owner.vault, call, func() ([sha256.Size]byte, error) { return state.sentSha256(request, hash) })
	}
	return request, call, nil
}
