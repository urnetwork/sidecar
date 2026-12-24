//go:build !ios_extension && !sidecar_http && !js

// An open run's memory (DESIGN-COMPUTE §24.6, §53.3): the text no call carries leaves it, comes back checked where it is
// asked for, and every rule reads a released node as it read the whole one.

package sidecar

import (
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"
)

// A session's text as a device answers it: every node journaled, and what goes wrong as a test asks.
type harnessTestNodeReader struct {
	stateLock sync.Mutex
	nodes     map[Id]*harnessReadNode
	// the nodes this device's copy does not hold, and those no one answers
	away map[Id]bool
	gone map[Id]bool
	// the nodes answered with another text
	changed map[Id]bool
	// the nodes answered, by node and whether the read was local
	readCounts map[Id]map[bool]int
}

func (self *harnessTestNodeReader) keepsLocal() bool {
	return true
}

func (self *harnessTestNodeReader) readNodes(ctx context.Context, runId Id, nodeSeqs map[Id]uint64, local bool) (map[Id]*harnessReadNode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	read := map[Id]*harnessReadNode{}
	for nodeId := range nodeSeqs {
		held := self.nodes[nodeId]
		if held == nil || self.gone[nodeId] || local && self.away[nodeId] {
			continue
		}
		if self.readCounts[nodeId] == nil {
			self.readCounts[nodeId] = map[bool]int{}
		}
		self.readCounts[nodeId][local] += 1
		entry := held.entry.Clone()
		if self.changed[nodeId] {
			entry.object.set("changed", true)
		}
		read[nodeId] = &harnessReadNode{entry: entry, item: held.item}
	}
	return read, nil
}

// A render test's session whose journal releases text to reader, and a second journal that keeps it all.
func newHarnessReleaseTestSession(t *testing.T) (*harnessRenderTestSession, *harnessTestNodeReader) {
	t.Helper()
	session := newHarnessRenderTestSession(t)
	reader := newHarnessTestNodeReader()
	session.journal.reader = reader
	session.keepAlso(reader)
	return session, reader
}

func newHarnessTestNodeReader() *harnessTestNodeReader {
	return &harnessTestNodeReader{nodes: map[Id]*harnessReadNode{}, away: map[Id]bool{}, gone: map[Id]bool{}, changed: map[Id]bool{},
		readCounts: map[Id]map[bool]int{}}
}

// Holds every node whole beside the journal, in reader and in a second journal, and lets text of any size go.
func (self *harnessRenderTestSession) keepAlso(reader *harnessTestNodeReader) {
	self.reader = reader
	self.whole = newHarnessSessionJournal(self.journal.store)
	self.harness.settings.ReleasedTextByteCount = 1
	self.keepWhole()
}

// Copies what the run's journal holds that the whole journal and the reader do not.
func (self *harnessRenderTestSession) keepWhole() {
	if self.whole == nil {
		return
	}
	self.journal.stateLock.Lock()
	defer self.journal.stateLock.Unlock()
	self.whole.stateLock.Lock()
	defer self.whole.stateLock.Unlock()
	self.reader.stateLock.Lock()
	defer self.reader.stateLock.Unlock()
	held := self.journal.runs[self.runId]
	run := self.whole.runWithLock(self.runId)
	copyOf := func(node *harnessSessionNode) *harnessSessionNode {
		return &harnessSessionNode{node: node.node, journaled: node.journaled, native: node.native}
	}
	for key, node := range held.keyNodes {
		if run.keyNodes[key] == nil && node.textSha256 == nil {
			run.keyNodes[key] = copyOf(node)
			self.reader.nodes[node.journaled.NodeId] = &harnessReadNode{entry: node.node.Entry, item: node.journaled.Item}
		}
	}
	for key, node := range held.inherited {
		if run.inherited[key] == nil && node.textSha256 == nil {
			if run.inherited == nil {
				run.inherited = map[string]*harnessSessionNode{}
			}
			run.inherited[key] = copyOf(node)
		}
	}
}

// Waits until the run releases nothing more, and answers the nodes of it without their text.
func (self *harnessRenderTestSession) released(t *testing.T) map[string]*harnessSessionNode {
	t.Helper()
	for {
		released, done := func() (map[string]*harnessSessionNode, chan struct{}) {
			self.journal.stateLock.Lock()
			defer self.journal.stateLock.Unlock()
			run := self.journal.runs[self.runId]
			released := map[string]*harnessSessionNode{}
			for key, node := range run.keyNodes {
				if node.textSha256 != nil {
					released[key] = node
				}
			}
			return released, run.release.done
		}()
		if done == nil {
			return released
		}
		select {
		case <-done:
		case <-t.Context().Done():
			t.Fatal("the release did not end")
		}
	}
}

// Random paths, compacted, forked and gone on from anywhere: with text released between calls, every call's request,
// hash, context and receipt are the whole path's.
func TestHarnessReleasedRenderIsTheWholePaths(t *testing.T) {
	releasedCount, restoredCount := 0, 0
	for seed := range uint64(3) {
		random := rand.New(rand.NewPCG(seed, 531))
		session, reader := newHarnessReleaseTestSession(t)
		type point struct{ leaf, system string }
		points := []point{{leaf: session.leaf, system: session.system}}
		for i := range 50 {
			session.addRandom(t, random)
			points = append(points, point{leaf: session.leaf, system: session.system})
			session.check(t, session.args())
			released := session.released(t)
			releasedCount = max(releasedCount, len(released))
			for key, node := range released {
				if whole := session.whole.runs[session.runId].keyNodes[key]; node.node.Tainted != whole.node.Tainted || node.node.Marks != whole.node.Marks ||
					node.node.Untrusted != whole.node.Untrusted || node.node.Sender != whole.node.Sender || node.node.Tool != whole.node.Tool ||
					node.node.untrustedAccounting != whole.node.untrustedAccounting || node.journaled.ChainSha256 != whole.journaled.ChainSha256 {
					t.Fatalf("seed %d: a released node changed its taint, marks, trust, tool or chain", seed)
				}
				if i%2 == 0 {
					// half the time the device's own copy is gone by the time the text is wanted
					reader.stateLock.Lock()
					reader.away[node.journaled.NodeId] = true
					reader.stateLock.Unlock()
				}
			}
			switch random.IntN(8) {
			case 0:
				at := points[random.IntN(len(points))]
				args := session.args()
				args.InputNodeId, args.SystemNodeId = at.leaf, at.system
				session.check(t, args)
				session.check(t, session.args())
			case 1:
				at := points[random.IntN(len(points))]
				session.leaf, session.system = at.leaf, at.system
			}
		}
		for _, counts := range reader.readCounts {
			restoredCount += counts[false]
		}
	}
	if releasedCount < 5 || restoredCount == 0 {
		t.Fatalf("at most %d nodes stood released and %d were read back from the network", releasedCount, restoredCount)
	}
}

// A run of turns, each a call and a long result, compacted to its last one: the released nodes keep what a path is read
// by, none of the text stays, and result_read answers it.
func TestHarnessReleasedNodeKeepsItsPlace(t *testing.T) {
	session, reader := newHarnessReleaseTestSession(t)
	session.harness.settings.ReleasedTextByteCount = 200
	results := []string{}
	turn := func(i int, tool string) {
		callId := fmt.Sprint("call-", i)
		session.message(t, NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(strings.Repeat("some words ", 40)),
			NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: callId, Name: tool, Arguments: json.RawMessage(`{"path":"a"}`)})}, Api: HarnessPiApi,
			Provider: "engy", Model: harnessTestModel, StopReason: HarnessPiStopToolUse}), nil)
		result := NewHarnessPiToolResultMessage(callId, tool, []*HarnessPiBlock{NewHarnessPiTextBlock(strings.Repeat(fmt.Sprint("line ", i, "\n"), 60))},
			json.RawMessage(`{"more":"`+strings.Repeat("d", 300)+`"}`), false, 1)
		results = append(results, session.message(t, result, func(node *HarnessJournalNode) {
			node.Tool, node.Untrusted, node.Sender = &HarnessJournalTool{Name: tool, BuiltIn: true}, i%2 == 0, "a sender"
		}).Id())
	}
	for i := range 6 {
		turn(i, "read")
	}
	turn(6, HarnessToolAskPerson)
	session.check(t, session.args())
	if released := session.released(t); len(released) != 0 {
		t.Fatalf("%d nodes a call carries were released", len(released))
	}
	kept := session.message(t, NewHarnessPiUserMessage(strings.Repeat("a long question ", 60), nil, 1), nil).Id()
	session.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
		return NewHarnessPiCompactionEntry(id, parentId, at, "what came before", kept, 1000)
	}, nil)
	session.check(t, session.args())
	released := session.released(t)
	if len(released) != 13 {
		t.Fatalf("%d nodes were released, not 7 answers and 6 results", len(released))
	}
	if released[results[6]] != nil {
		t.Fatal("a person's answer was released")
	}
	node := released[results[2]]
	message := node.node.Entry.Message()
	if message.Role() != HarnessPiRoleToolResult || message.ToolCallId() != "call-2" || message.ToolName() != "read" || len(message.Blocks()) != 0 ||
		message.Details() != nil || node.journaled.Item != nil || !node.node.released {
		t.Fatal("a released result lost its place, or kept its text")
	}
	parentId, _ := node.node.Entry.ParentId()
	if calls := released[parentId].node.Entry.Message().ToolCalls(); len(calls) != 1 || calls[0].Id != "call-2" || calls[0].Name != "read" {
		t.Fatal("a released answer lost the calls it names")
	}
	if _, err := harnessRenderNode(node, false); !errors.Is(err, errHarnessTextAway) {
		t.Fatalf("a released node rendered: %v", err)
	}
	// the path's nodes are the ones the whole path holds, and an edit cannot copy one without its text
	agent, _ := session.harness.agentOf(session.agentId)
	nodes, err := session.journal.branchPath(session.runId, session.leaf)
	if err != nil {
		t.Fatal(err)
	}
	path, byId := agent.contextEditPath(nodes)
	wholeNodes, err := session.whole.branchPath(session.runId, session.leaf)
	if err != nil || len(wholeNodes) != len(path) {
		t.Fatalf("the path holds %d nodes, not %d: %v", len(path), len(wholeNodes), err)
	}
	wholePath, _ := agent.contextEditPath(wholeNodes)
	for i := range path {
		message, whole := path[i].entry.Message(), wholePath[i].entry.Message()
		if path[i].entry.Id() != wholePath[i].entry.Id() || path[i].entry.Type() != wholePath[i].entry.Type() || path[i].untrusted != wholePath[i].untrusted ||
			(message == nil) != (whole == nil) || message != nil && (message.Role() != whole.Role() || harnessContextResultMatches(path[i].tool, message) !=
			harnessContextResultMatches(wholePath[i].tool, whole) || len(message.ToolCalls()) != len(whole.ToolCalls())) {
			t.Fatalf("the path reads its place %d otherwise than the whole path's", i)
		}
	}
	start, err := json.Marshal(&harnessContextEditStart{From: session.leaf, Tail: "00000002", Op: harnessContextEditOpCompact})
	if err != nil {
		t.Fatal(err)
	}
	branch := &harnessContextEditBranch{previousLeafId: session.leaf, tainted: agent.run.Tainted(), entries: []*harnessContextEditNode{
		{entry: NewHarnessPiCustomEntry("00000001", session.leaf, session.clock.Now(), harnessContextEditCustomType, start)},
		{entry: NewHarnessPiMessageEntry("00000002", "00000001", session.clock.Now(), message), copyOf: kept}}}
	if err := agent.checkContextEditBranch(branch, byId); err != nil {
		t.Fatalf("a branch over a node with its text was refused: %v", err)
	}
	branch.entries[1].copyOf = results[2]
	if err := agent.checkContextEditBranch(branch, byId); err == nil {
		t.Fatal("a branch copied a node without its text")
	}
	// result_read's text and trust, from this device's copy, then from the network
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.leafNodeId = session.leaf
	}()
	for i := range 6 {
		nodeId := released[results[i]].journaled.NodeId
		reader.away[nodeId] = i%3 == 0
		text, untrusted, err := agent.recordedResult(t.Context(), results[i])
		if err != nil || text != strings.Repeat(fmt.Sprint("line ", i, "\n"), 60) || untrusted != (i%2 == 0) {
			t.Fatalf("result %d read back as %q, untrusted %t: %v", i, text, untrusted, err)
		}
	}
	reader.changed[released[results[1]].journaled.NodeId] = true
	reader.gone[released[results[2]].journaled.NodeId] = true
	for _, i := range []int{1, 2} {
		if _, _, err := agent.recordedResult(t.Context(), results[i]); !errors.Is(err, errHarnessTextAway) {
			t.Fatalf("result %d, changed or gone, was answered: %v", i, err)
		}
	}
	// a call that carries the changed one again is refused, and nothing is sent
	args := session.args()
	args.InputNodeId = results[1]
	if _, _, err := session.journal.render(t.Context(), args, nil); !errors.Is(err, ErrSessionRenderRefused) || !errors.Is(err, errHarnessTextAway) {
		t.Fatalf("a call over a changed text: %v", err)
	}
	args.InputNodeId = results[0]
	session.check(t, args)
	session.check(t, session.args())
}

// The same over a real record and this device's copy of its sessions, queued and pushed: every node a call leaves is
// answered back as it was, long text in parts and redacted text among them, and comes back where a call carries it again.
func TestHarnessReleasedTextComesBackFromTheRecord(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 531))
	world := newHarnessRecordTestWorld(t, nil, nil)
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	directory := func(name string) SidecarStore {
		store, err := instance.Store(&testNetworkId).Directory(name, name)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	sessionStore := directory(sessionComponentName)
	record := newTestRecordBodyWorld().recordWith(t, directory(recordComponentName), func(args *SidecarRecordArgs) {
		args.Clock, args.Runs = world.clock, sessionGatewayRunStore{runs: world.runs}
	})
	record.KeepSessionText(sessionStore, nil)
	redactor, err := NewRedactor(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: sessionStore, Redactor: redactor, Clock: world.clock,
		Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	world.journal.store = func() (harnessSessionStore, error) { return sessions, nil }
	world.journal.reader = &harnessRecordNodeReader{record: func() (*SidecarRecord, error) { return record, nil }}
	session := newHarnessRenderTestSessionOn(t, world)
	session.keepAlso(newHarnessTestNodeReader())

	releasedCount, restoredCount := 0, 0
	leaves := []string{}
	for i := range 40 {
		session.addRandom(t, random)
		if i%7 == 6 {
			// as the Harness compacts: the last nodes alone stay
			kept := session.message(t, NewHarnessPiUserMessage("go on", nil, 1), nil).Id()
			session.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
				return NewHarnessPiCompactionEntry(id, parentId, at, "what came before", kept, 1000)
			}, nil)
		}
		leaves = append(leaves, session.leaf)
		session.check(t, session.args())
		before := session.released(t)
		releasedCount = max(releasedCount, len(before))
		if kept := session.keptText(); len(kept) != 0 {
			t.Fatalf("step %d: %d nodes no call carries kept their text, the first %s", i, len(kept), kept[0])
		}
		if i%10 == 9 {
			if err := record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if i%5 == 4 {
			args := session.args()
			args.InputNodeId = leaves[random.IntN(len(leaves))]
			session.check(t, args)
			for key := range before {
				if node, _ := session.journal.heldNode(session.runId, key); node.textSha256 == nil {
					restoredCount += 1
				}
			}
			session.check(t, session.args())
			session.released(t)
		}
	}
	if releasedCount < 10 || restoredCount == 0 {
		t.Fatalf("at most %d nodes stood released and %d came back", releasedCount, restoredCount)
	}
}

// The run's nodes that hold text which could go and the last call did not carry, by their keys.
func (self *harnessRenderTestSession) keptText() []string {
	self.journal.stateLock.Lock()
	defer self.journal.stateLock.Unlock()
	run := self.journal.runs[self.runId]
	carried := map[*harnessSessionNode]bool{}
	for _, at := range run.render.contextAt {
		carried[run.render.path[at]] = true
	}
	for _, node := range run.render.path[run.render.compactionAt+1:] {
		// an empty answer is in no request, and goes with the ones around it at the next compaction
		carried[node] = true
	}
	kept := []string{}
	for key, node := range run.keyNodes {
		if !carried[node] && node.holdsText(1) && node.releasable() {
			kept = append(kept, key)
		}
	}
	return kept
}

// Text goes only once this device answered it unchanged: a node not answered, answered changed, or not sealed stays,
// and one not answered goes with the next release once it is.
func TestHarnessTextStaysUntilItIsAnswered(t *testing.T) {
	session, reader := newHarnessReleaseTestSession(t)
	keys := []string{}
	for i := range 4 {
		keys = append(keys, session.message(t, NewHarnessPiToolResultMessage(fmt.Sprint("call-", i), "read",
			[]*HarnessPiBlock{NewHarnessPiTextBlock(fmt.Sprint("a result ", i))}, nil, false, 1), func(node *HarnessJournalNode) {
			node.Tool = &HarnessJournalTool{Name: "read", BuiltIn: true}
		}).Id())
	}
	held := session.journal.runs[session.runId].keyNodes
	reader.away[held[keys[0]].journaled.NodeId] = true
	reader.changed[held[keys[1]].journaled.NodeId] = true
	// one waits unsealed in the spool
	unsealed := *held[keys[2]].journaled
	unsealed.Entry = nil
	held[keys[2]] = &harnessSessionNode{node: held[keys[2]].node, journaled: &unsealed, native: held[keys[2]].native}
	compact := func() {
		kept := session.message(t, NewHarnessPiUserMessage("go on", nil, 1), nil).Id()
		session.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
			return NewHarnessPiCompactionEntry(id, parentId, at, "what came before", kept, 1000)
		}, nil)
		if _, _, err := session.journal.render(t.Context(), session.args(), nil); err != nil {
			t.Fatal(err)
		}
	}
	compact()
	released := session.released(t)
	if len(released) != 1 || released[keys[3]] == nil {
		t.Fatalf("%d nodes were released, not the one answered unchanged", len(released))
	}
	reader.away = map[Id]bool{}
	session.message(t, NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock("an answer")}, Api: HarnessPiApi,
		Provider: "engy", Model: harnessTestModel, StopReason: HarnessPiStopStop}), nil)
	compact()
	if released = session.released(t); released[keys[0]] == nil || released[keys[1]] != nil || released[keys[2]] != nil {
		t.Fatal("a node answered at last was not released, or one that must stay was")
	}
}

// A run closed while its text is being read back for its release ends the release, and nothing is held for it.
func TestHarnessReleaseEndsWithItsRun(t *testing.T) {
	session, reader := newHarnessReleaseTestSession(t)
	for i := range 3 * harnessReleaseNodeCount {
		session.message(t, NewHarnessPiToolResultMessage(fmt.Sprint("call-", i), "read", []*HarnessPiBlock{NewHarnessPiTextBlock("a result")}, nil, false, 1),
			func(node *HarnessJournalNode) { node.Tool = &HarnessJournalTool{Name: "read", BuiltIn: true} })
	}
	kept := session.message(t, NewHarnessPiUserMessage("go on", nil, 1), nil).Id()
	session.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
		return NewHarnessPiCompactionEntry(id, parentId, at, "what came before", kept, 1000)
	}, nil)
	run := session.journal.runs[session.runId]
	// the reader held inside the first batch
	reader.stateLock.Lock()
	if _, _, err := session.journal.render(t.Context(), session.args(), nil); err != nil {
		reader.stateLock.Unlock()
		t.Fatal(err)
	}
	session.journal.stateLock.Lock()
	done := run.release.done
	session.journal.stateLock.Unlock()
	session.journal.forget(session.runId)
	reader.stateLock.Unlock()
	if done == nil {
		t.Fatal("nothing was releasing")
	}
	select {
	case <-done:
	case <-t.Context().Done():
		t.Fatal("the release went on past its run")
	}
	readCount := 0
	for _, counts := range reader.readCounts {
		readCount += counts[true]
	}
	if harnessReleaseNodeCount < readCount || session.journal.runs[session.runId] != nil {
		t.Fatalf("%d nodes were read for a run already freed", readCount)
	}
}
