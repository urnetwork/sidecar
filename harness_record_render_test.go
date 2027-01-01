//go:build !ios_extension && !sidecar_http && !js

// A call rendered from what is new since its run's last one (DESIGN-COMPUTE §24.6, §53.3): the request, its hash and
// its context are byte for byte the whole path's, whatever the path holds, and a node is rendered once.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// A run's session as a render test writes it, one node at a time, and its calls.
type harnessRenderTestSession struct {
	*harnessRecordTestWorld
	runId   Id
	agentId Id
	system  string
	leaf    string
	// the count of calls checked
	calls int
	// holds the whole text of every node, where the journal releases it; nil where the journal holds it itself
	whole  *harnessSessionJournal
	reader *harnessTestNodeReader
}

func newHarnessRenderTestSession(t *testing.T) *harnessRenderTestSession {
	t.Helper()
	return newHarnessRenderTestSessionOn(t, newHarnessRecordTestWorld(t, nil, nil))
}

func newHarnessRenderTestSessionOn(t *testing.T, world *harnessRecordTestWorld) *harnessRenderTestSession {
	t.Helper()
	agent := world.agent(t, nil).(*harnessAgent)
	if _, err := agent.journalMessage(t.Context(), NewHarnessPiUserMessage("a first question", nil, 1), false, ""); err != nil {
		t.Fatal(err)
	}
	return &harnessRenderTestSession{harnessRecordTestWorld: world, runId: agent.Run().Id(), agentId: agent.Id(),
		system: agent.systemNodeId, leaf: agent.leafNodeId}
}

// Journals an entry built under the session's leaf, as change leaves its node, and moves the leaf to it.
func (self *harnessRenderTestSession) add(t *testing.T, build func(id string, parentId string, at time.Time) *HarnessPiEntry,
	change func(node *HarnessJournalNode)) *HarnessPiEntry {
	t.Helper()
	self.clock.Advance(time.Second)
	entry := build(NewHarnessPiEntryId(), self.leaf, self.clock.Now())
	node := &HarnessJournalNode{RunId: self.runId, AgentId: self.agentId, Entry: entry}
	if change != nil {
		change(node)
	}
	if err := self.journal.Journal(t.Context(), node); err != nil {
		t.Fatal(err)
	}
	self.keepWhole()
	self.leaf = entry.Id()
	return entry
}

// Journals a message under the leaf.
func (self *harnessRenderTestSession) message(t *testing.T, message *HarnessPiMessage, change func(node *HarnessJournalNode)) *HarnessPiEntry {
	t.Helper()
	return self.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
		return NewHarnessPiMessageEntry(id, parentId, at, message)
	}, change)
}

// The args of a call at the leaf.
func (self *harnessRenderTestSession) args() *HarnessRenderArgs {
	agentId := self.agentId
	return &HarnessRenderArgs{RunId: self.runId, InputNodeId: self.leaf, SystemNodeId: self.system, Model: harnessTestModel, AgentId: &agentId,
		MaxOutput: 1000 + self.calls%3, Budget: &InferBudgetRef{Kind: InferBudgetHarness, Id: self.agentId}}
}

// Renders a call both ways and holds them equal, every member no JSON carries among them.
func (self *harnessRenderTestSession) check(t *testing.T, args *HarnessRenderArgs) *InferRequest {
	t.Helper()
	self.calls += 1
	reference := self.journal
	if self.whole != nil {
		reference = self.whole
	}
	path, system := func() ([]*harnessSessionNode, *harnessSessionNode) {
		reference.stateLock.Lock()
		defer reference.stateLock.Unlock()
		path, err := reference.pathWithLock(args.RunId, args.InputNodeId)
		if err != nil {
			t.Fatal(err)
		}
		system, _ := reference.nodeWithLock(args.RunId, args.SystemNodeId)
		return path, system
	}()
	wantReceipt, receipt := &harnessTurnReceipt{runId: args.RunId, agentId: *args.AgentId}, &harnessTurnReceipt{runId: args.RunId, agentId: *args.AgentId}
	want, wantCall, wantErr := self.journal.renderWhole(path, system, args, wantReceipt)
	request, call, err := self.journal.render(context.Background(), args, receipt)
	if (wantErr == nil) != (err == nil) || err != nil && !errors.Is(err, ErrSessionRenderRefused) {
		t.Fatalf("call %d of %d nodes: the whole path answered %v and the run's render %v", self.calls, len(path), wantErr, err)
	}
	if err != nil {
		return nil
	}
	if !proto.Equal(wantCall, call) {
		t.Fatalf("call %d of %d nodes: the contexts differ:\n%v\n%v", self.calls, len(path), wantCall, call)
	}
	wantJson, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := json.Marshal(request); err != nil || string(got) != string(wantJson) || !reflect.DeepEqual(want, request) {
		t.Fatalf("call %d of %d nodes: the requests differ: %v\n%s\n%s", self.calls, len(path), err, wantJson, got)
	}
	if wantReceipt.sentSha256 != receipt.sentSha256 || !proto.Equal(wantReceipt.context, receipt.context) || wantReceipt.vault != receipt.vault ||
		wantReceipt.inputKey != receipt.inputKey || wantReceipt.inputChain != receipt.inputChain || wantReceipt.store != receipt.store {
		t.Fatalf("call %d of %d nodes: the receipts differ", self.calls, len(path))
	}
	// the sent hash, which only a sealed path's receipt carries
	sessionRun := self.journal.runs[args.RunId]
	if state := &sessionRun.render; state.path != nil {
		wantSent, err := SessionRequestSha256Of(want)
		if err != nil {
			t.Fatal(err)
		}
		if sent, err := state.sentSha256(request, [32]byte(call.GetRequestSha256())); err != nil || sent != wantSent {
			t.Fatalf("call %d of %d nodes: the sent hash differs: %v", self.calls, len(path), err)
		}
	}
	return request
}

// A secret the capture rules redact, made here.
func harnessRenderTestSecret(random *rand.Rand) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	secret := []byte("ghp_")
	for range 36 {
		secret = append(secret, letters[random.IntN(len(letters))])
	}
	return string(secret)
}

// Adds one random node of the kinds a session holds.
func (self *harnessRenderTestSession) addRandom(t *testing.T, random *rand.Rand) {
	t.Helper()
	text := func() string {
		words := []string{"plain words", "a \"quoted\" line\nand \u2028 another", "<html>&amp;</html>", "[turn 3: 4 of 5]", "naïve café 数据 🙂", "\ttabs\\"}
		text := words[random.IntN(len(words))] + fmt.Sprint(" ", random.IntN(1000))
		switch random.IntN(12) {
		case 0:
			// past an item's bytes: a part
			text += strings.Repeat(" long text", 2500)
		case 1:
			text += " " + harnessRenderTestSecret(random)
		}
		return text
	}
	stamp := self.clock.Now().UnixMilli()
	callId := fmt.Sprint("call_", random.IntN(1_000_000))
	untrusted := func(node *HarnessJournalNode) {
		if random.IntN(3) == 0 {
			node.Untrusted, node.Sender = true, "a sender "+fmt.Sprint(random.IntN(9))
		}
		if random.IntN(5) == 0 {
			node.Tainted = true
		}
		node.untrustedAccounting = random.IntN(6) == 0
	}
	switch kind := random.IntN(20); kind {
	case 0, 1, 2:
		images := []*HarnessPiBlock{}
		if random.IntN(4) == 0 {
			images = append(images, NewHarnessPiTextBlock(text()), NewHarnessPiImageBlock([]byte(text()), "image/png"))
		}
		self.message(t, NewHarnessPiUserMessage(text(), images, stamp), untrusted)
	case 3, 4, 5, 6:
		content := []*HarnessPiBlock{NewHarnessPiThinkingBlock(text()), NewHarnessPiTextBlock(text())}
		arguments := []string{`{}`, `{"b":1.50,"a":[3e2,{"z":null,"y":"\u00e9"}]}`, `{"n":12345678901234567890}`, `{"path":"` + strings.Repeat("a/", random.IntN(9000)) + `"}`}
		for range random.IntN(3) {
			content = append(content, NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: callId, Name: "lookup",
				Arguments: json.RawMessage(arguments[random.IntN(len(arguments))])}))
		}
		if random.IntN(8) == 0 {
			content = nil
		}
		self.message(t, NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: content, Api: HarnessPiApi, Provider: "engy",
			Model: harnessTestModel, StopReason: HarnessPiStopToolUse, TimestampMs: stamp}), untrusted)
	case 7, 8, 9, 10, 11:
		result := NewHarnessPiToolResultMessage(callId, "lookup", []*HarnessPiBlock{NewHarnessPiTextBlock(text())}, nil, random.IntN(4) == 0, stamp)
		if random.IntN(3) == 0 {
			result.object.set(harnessTurnMeterMember, &HarnessTurnMeter{Attempt: random.IntN(4), PromptTurn: 1 + random.IntN(9), TurnCap: 10, WorkingShare: random.IntN(2) == 0})
		}
		tool := &HarnessJournalTool{Name: "lookup", BuiltIn: random.IntN(2) == 0, KeepFalse: random.IntN(5) == 0}
		self.message(t, result, func(node *HarnessJournalNode) {
			untrusted(node)
			node.Tool = tool
		})
	case 12:
		// a patch of the system message, the one in force from here on
		entry := self.message(t, NewHarnessPiSystemMessage([]*HarnessPiSection{{Name: fmt.Sprint("section ", random.IntN(3)), Text: text()}},
			[]*HarnessPiTool{{Name: fmt.Sprint("tool_", random.IntN(4)), Description: text(), Parameters: json.RawMessage(`{"type":"object","b":1,"a":2}`)}}, stamp), nil)
		if random.IntN(4) != 0 {
			self.system = entry.Id()
		}
	case 13:
		names := []string{harnessTestModel, "engy-glm-5.2-low", "chutes-kimi-3-high", "engy-glm-5.2-medium"}
		self.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
			return NewHarnessPiModelChangeEntry(id, parentId, at, &HarnessPiModelChange{Provider: "engy", ModelId: names[random.IntN(len(names))],
				PreviousModelId: names[random.IntN(len(names))]})
		}, nil)
	case 14:
		self.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
			return NewHarnessPiBranchSummaryEntry(id, parentId, at, self.leaf, text())
		}, nil)
	case 15:
		kinds := []string{harnessCompactionSummaryCustomType, harnessOpeningCustomType, "another"}
		self.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
			return NewHarnessPiCustomMessageEntry(id, parentId, at, kinds[random.IntN(len(kinds))], text(), true)
		}, untrusted)
	case 16:
		self.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
			return NewHarnessPiThinkingLevelChangeEntry(id, parentId, at, "high")
		}, nil)
	case 17:
		self.message(t, NewHarnessPiCompactionSummaryMessage(text(), 100, stamp), nil)
	default:
		// a compaction that keeps from one of the path's last nodes, or from none it names
		kept := "ffffffff"
		if random.IntN(5) != 0 {
			nodes, err := self.journal.branchPath(self.runId, self.leaf)
			if err != nil {
				t.Fatal(err)
			}
			kept = nodes[max(0, len(nodes)-1-random.IntN(12))].Entry.Id()
		}
		self.add(t, func(id string, parentId string, at time.Time) *HarnessPiEntry {
			return NewHarnessPiCompactionEntry(id, parentId, at, text(), kept, 1000)
		}, nil)
	}
}

// Long, compacted, forked, tainted, untrusted, redacted, stubbed and patched paths, and contexts whose texts are kept
// as parts: every call's request, hash, context and receipt are the whole path's, with the tools and without.
func TestHarnessRenderIsTheWholePaths(t *testing.T) {
	for seed := range uint64(4) {
		random := rand.New(rand.NewPCG(seed, 53))
		session := newHarnessRenderTestSession(t)
		type point struct{ leaf, system string }
		points := []point{{leaf: session.leaf, system: session.system}}
		inexact := 0
		for range 60 {
			session.addRandom(t, random)
			points = append(points, point{leaf: session.leaf, system: session.system})
			if random.IntN(3) != 0 {
				// some calls stand after several nodes
				if session.check(t, session.args()); !session.lastExact() {
					inexact += 1
				}
				// a consult's or a judge's, which is sent without the tools
				args := session.args()
				args.NoTools = true
				if request := session.check(t, args); request != nil && len(request.Tools) != 0 {
					t.Fatalf("a call that may use no tool lists %d", len(request.Tools))
				}
			}
			switch random.IntN(12) {
			case 0:
				// a call at an older node, then on from where the session was
				at := points[random.IntN(len(points))]
				args := session.args()
				args.InputNodeId, args.SystemNodeId = at.leaf, at.system
				session.check(t, args)
				session.check(t, session.args())
			case 1:
				// another branch, which the session goes on along
				at := points[random.IntN(len(points))]
				session.leaf, session.system = at.leaf, at.system
			}
		}
		if inexact == 0 {
			t.Fatalf("seed %d: no call stood on a redacted or stubbed path", seed)
		}
	}
}

// A consult's call may use no tool: it is sent without the list and its hash names none, before and after a call that
// offers the tools.
func TestHarnessRenderOfACallWithoutToolsIsTheWholePaths(t *testing.T) {
	session := newHarnessRenderTestSessionOn(t, newHarnessRecordTestWorld(t, nil, map[string]*HarnessToolSpec{
		"read": harnessLoopTool("read", "", HarnessToolTierRead, nil)}))
	for i := range 3 {
		args := session.args()
		args.NoTools = true
		if request := session.check(t, args); request == nil || request.ToolChoice != "none" || len(request.Tools) != 0 {
			t.Fatalf("round %d: a call that may use no tool renders as %v", i, request)
		}
		if request := session.check(t, session.args()); request == nil || len(request.Tools) == 0 {
			t.Fatalf("round %d: a turn's call renders without its tools: %v", i, request)
		}
		session.message(t, NewHarnessPiUserMessage(fmt.Sprintf("question %d", i), nil, int64(2+i)), nil)
	}
}

// Whether the run's last render named an exact context.
func (self *harnessRenderTestSession) lastExact() bool {
	state := &self.journal.runs[self.runId].render
	return state.path != nil && state.inexactCount == 0
}

// A continuation of a run, and the run it continues, each render their own path over the nodes they share.
func TestHarnessContinuedRenderIsTheWholePaths(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 53))
	session := newHarnessRenderTestSession(t)
	for range 40 {
		session.addRandom(t, random)
	}
	session.check(t, session.args())
	agent, err := session.harness.Continue(t.Context(), &HarnessAgentSpec{Model: harnessTestModel},
		&HarnessContinuation{ParentRunId: session.runId, ParentNodeId: session.leaf, PreviousModel: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	started := agent.(*harnessAgent)
	continued := &harnessRenderTestSession{harnessRecordTestWorld: session.harnessRecordTestWorld, runId: agent.Run().Id(), agentId: agent.Id(),
		system: started.systemNodeId, leaf: started.leafNodeId}
	for range 20 {
		continued.addRandom(t, random)
		continued.check(t, continued.args())
		session.addRandom(t, random)
		session.check(t, session.args())
	}
}

// Work arguments kept as one part, and read back after a reopen, render as the whole path does.
func TestHarnessWorkPartRenderIsTheWholePaths(t *testing.T) {
	session := newHarnessRenderTestSession(t)
	items := []string{}
	for i := range 500 {
		items = append(items, fmt.Sprintf(`{"id":"r%d","name":"repository-%d","state":"todo"}`, i, i))
	}
	arguments := json.RawMessage(`{"items":[` + strings.Join(items, ",") + `]}`)
	session.message(t, NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(&HarnessPiToolCall{
		Id: "work-1", Name: AgentToolWorkItems, Arguments: arguments})}, Api: HarnessPiApi, Provider: "engy", Model: harnessTestModel,
		StopReason: HarnessPiStopToolUse}), nil)
	held, ok := session.journal.heldNode(session.runId, session.leaf)
	if !ok || len(held.journaled.Parts) != 1 || held.journaled.Parts[0].GetPointer() != "/message/content/0/arguments" {
		t.Fatal("the fixture's arguments are not one part")
	}
	session.check(t, session.args())
	session.message(t, NewHarnessPiToolResultMessage("work-1", AgentToolWorkItems, []*HarnessPiBlock{NewHarnessPiTextBlock("kept")}, nil, false, 1), nil)
	session.check(t, session.args())
}

// Each call renders only the nodes journaled since the last, hashes only their messages, and gives its messages away
// unchanged; a retry renders nothing.
func TestHarnessRenderReadsOnlyWhatIsNew(t *testing.T) {
	session := newHarnessRenderTestSession(t)
	for i := range 50 {
		session.message(t, NewHarnessPiUserMessage(fmt.Sprint("question ", i), nil, 1), nil)
	}
	// a call's own parameters stand before its messages, and a run's stay as they are
	args := func() *HarnessRenderArgs {
		args := session.args()
		args.MaxOutput = 0
		return args
	}
	first := session.check(t, args())
	state := &session.journal.runs[session.runId].render
	hashed := func() (from int, to int) {
		marks := state.recorded.marks
		return marks[len(marks)-2].nodeCount, marks[len(marks)-1].nodeCount
	}
	for i := range 20 {
		session.message(t, NewHarnessPiUserMessage(fmt.Sprint("answer ", i), nil, 1), nil)
		next := session.check(t, args())
		if len(next.Messages) != len(first.Messages)+1 {
			t.Fatalf("call %d holds %d messages after %d", i, len(next.Messages), len(first.Messages))
		}
		for j := 1; j < len(first.Messages); j += 1 {
			if first.Messages[j] != next.Messages[j] {
				t.Fatalf("call %d rendered message %d again", i, j)
			}
		}
		if from, to := hashed(); to != len(state.contextAt) || from != to-1 {
			t.Fatalf("call %d hashed messages %d to %d of %d", i, from, to, len(state.contextAt))
		}
		first = next
	}
	marks := len(state.recorded.marks)
	if retry, _, err := session.journal.render(t.Context(), args(), nil); err != nil || retry.Messages[len(retry.Messages)-1] != first.Messages[len(first.Messages)-1] ||
		len(state.recorded.marks) != marks {
		t.Fatalf("a retry rendered again: %v", err)
	}
	// every node's text stands in both forms alike, so the second render never ran
	if len(state.differs) != 0 || state.recordedSystem != state.liveSystem || len(state.sent.marks) != 0 {
		t.Fatalf("%d of %d unredacted nodes rendered twice", len(state.differs), len(state.contextAt))
	}
}

// Runs render at once, each over its own path, while others journal: under -race, and no run waits for a render held in
// another.
func TestHarnessRunsRenderAtOnce(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	sessions := []*harnessRenderTestSession{}
	for range 8 {
		agent := world.agent(t, nil).(*harnessAgent)
		if _, err := agent.journalMessage(t.Context(), NewHarnessPiUserMessage("a question", nil, 1), false, ""); err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, &harnessRenderTestSession{harnessRecordTestWorld: world, runId: agent.Run().Id(), agentId: agent.Id(),
			system: agent.systemNodeId, leaf: agent.leafNodeId})
	}
	// a render held in one run
	held := &world.journal.runs[sessions[0].runId].render
	held.renderLock.Lock()
	group := sync.WaitGroup{}
	for _, session := range sessions[1:] {
		group.Go(func() {
			for i := range 30 {
				entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), session.leaf, time.UnixMilli(1), NewHarnessPiUserMessage(fmt.Sprint(i), nil, 1))
				if err := world.journal.Journal(context.Background(), &HarnessJournalNode{RunId: session.runId, AgentId: session.agentId, Entry: entry}); err != nil {
					t.Error(err)
					return
				}
				session.leaf = entry.Id()
				agentId := session.agentId
				request, _, err := world.journal.render(t.Context(), &HarnessRenderArgs{RunId: session.runId, InputNodeId: session.leaf, SystemNodeId: session.system,
					Model: harnessTestModel, AgentId: &agentId}, nil)
				if err != nil || request.Messages[len(request.Messages)-1].Text() != fmt.Sprint(i) {
					t.Errorf("a render beside a held one: %v", err)
					return
				}
			}
		})
	}
	group.Wait()
	held.renderLock.Unlock()
}

// A benchmark session's text, made again each time it is read, so none of it is held.
type harnessBenchmarkNodeReader struct {
	builds map[Id]func() *harnessReadNode
}

func (self *harnessBenchmarkNodeReader) keepsLocal() bool {
	return true
}

func (self *harnessBenchmarkNodeReader) readNodes(ctx context.Context, runId Id, nodeSeqs map[Id]uint64, local bool) (map[Id]*harnessReadNode, error) {
	read := map[Id]*harnessReadNode{}
	for nodeId := range nodeSeqs {
		read[nodeId] = self.builds[nodeId]()
	}
	return read, nil
}

// A session of nodeCount nodes as a render reads them, put in the journal's memory with no record: a system message,
// then turns of a call and its result, compacted where compacted so the context holds its last 200 nodes, its text
// released to reader where it is not nil.
func harnessRenderBenchmarkSession(b *testing.B, nodeCount int, compacted bool, reader *harnessBenchmarkNodeReader) (*harnessSessionJournal, *HarnessRenderArgs, func()) {
	b.Helper()
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return nil, ErrHarnessJournalUnwired })
	runId, agentId := NewId(), NewId()
	sessionRun := journal.runWithLock(runId)
	args := &HarnessRenderArgs{RunId: runId, Model: harnessTestModel, AgentId: &agentId}
	at := time.UnixMilli(1_800_000_000_000)
	keys := []string{}
	add := func(build func(id string, parentId string) *HarnessPiEntry) {
		entry := build(fmt.Sprintf("%08x", len(keys)+1), args.InputNodeId)
		encoded, err := entry.Json()
		if err != nil {
			b.Fatal(err)
		}
		item, err := CanonicalJson(encoded)
		if err != nil {
			b.Fatal(err)
		}
		node := &harnessSessionNode{node: &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry},
			journaled: &SessionJournaled{Key: entry.Id(), NodeId: NewId(), Item: item, Entry: &RecordEntryRef{Seq: uint64(len(keys) + 1)}}}
		if message := entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			node.node.Tool = &HarnessJournalTool{Name: "read", BuiltIn: true}
		}
		if reader != nil {
			id, parentId := entry.Id(), args.InputNodeId
			reader.builds[node.journaled.NodeId] = func() *harnessReadNode {
				entry := build(id, parentId)
				encoded, _ := entry.Json()
				item, _ := CanonicalJson(encoded)
				return &harnessReadNode{entry: entry, item: item}
			}
		}
		sessionRun.keyNodes[entry.Id()] = node
		args.InputNodeId = entry.Id()
		keys = append(keys, entry.Id())
	}
	addTurn := func() {
		callId := NewId().String()
		add(func(id string, parentId string) *HarnessPiEntry {
			return NewHarnessPiMessageEntry(id, parentId, at, NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{
				NewHarnessPiTextBlock(strings.Repeat("the model's words ", 20)),
				NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: callId, Name: "read", Arguments: json.RawMessage(`{"path":"a/file.go"}`)})},
				Api: HarnessPiApi, Provider: "engy", Model: harnessTestModel, StopReason: HarnessPiStopToolUse}))
		})
		add(func(id string, parentId string) *HarnessPiEntry {
			return NewHarnessPiMessageEntry(id, parentId, at, NewHarnessPiToolResultMessage(callId, "read",
				[]*HarnessPiBlock{NewHarnessPiTextBlock(strings.Repeat("a line of the file\n", 100))}, nil, false, 1))
		})
	}
	add(func(id string, parentId string) *HarnessPiEntry {
		tools := []*HarnessPiTool{}
		for i := range 40 {
			tools = append(tools, &HarnessPiTool{Name: fmt.Sprint("tool_", i), Description: strings.Repeat("what it does ", 20), Parameters: json.RawMessage(`{"type":"object"}`)})
		}
		return NewHarnessPiMessageEntry(id, parentId, at, NewHarnessPiSystemMessage([]*HarnessPiSection{{Name: "skill", Text: strings.Repeat("how to work ", 1000)}}, tools, 1))
	})
	args.SystemNodeId = args.InputNodeId
	for len(keys) < nodeCount {
		addTurn()
		if compacted && len(keys)/2 == max(nodeCount-200, 2)/2 {
			kept := keys[len(keys)-1]
			add(func(id string, parentId string) *HarnessPiEntry {
				return NewHarnessPiCompactionEntry(id, parentId, at, "what came before", kept, 1000)
			})
		}
	}
	return journal, args, addTurn
}

// The cost of a call one turn after the last, as the whole path renders it, under the journal's lock as it was, or as
// the run's last render goes on.
func harnessRenderBenchmark(b *testing.B, nodeCount int, compacted bool, whole bool, released bool) {
	before := harnessRenderHeldBytes()
	var reader *harnessBenchmarkNodeReader
	if released {
		reader = &harnessBenchmarkNodeReader{builds: map[Id]func() *harnessReadNode{}}
	}
	journal, args, addTurn := harnessRenderBenchmarkSession(b, nodeCount, compacted, reader)
	if released {
		journal.reader = reader
	}
	call := func() {
		if whole {
			journal.stateLock.Lock()
			defer journal.stateLock.Unlock()
			path, err := journal.pathWithLock(args.RunId, args.InputNodeId)
			if err != nil {
				b.Fatal(err)
			}
			system, _ := journal.nodeWithLock(args.RunId, args.SystemNodeId)
			if _, _, err := journal.renderWhole(path, system, args, nil); err != nil {
				b.Fatal(err)
			}
			return
		}
		if _, _, err := journal.render(b.Context(), args, nil); err != nil {
			b.Fatal(err)
		}
	}
	call()
	settle := func() {
		journal.stateLock.Lock()
		done := journal.runs[args.RunId].release.done
		journal.stateLock.Unlock()
		if done != nil {
			<-done
		}
	}
	settle()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		addTurn()
		b.StartTimer()
		call()
	}
	b.StopTimer()
	settle()
	if released {
		reader.builds = nil
	}
	b.ReportMetric(float64(harnessRenderHeldBytes()-before), "held-B")
	runtime.KeepAlive(journal)
}

// The heap in use.
func harnessRenderHeldBytes() int64 {
	runtime.GC()
	stats := runtime.MemStats{}
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}

// One call at 100, 5,000 and 50,000 nodes, as it was, as it is, and as it is once the session's own copy answers released
// text, with and without a compaction. Run with -benchtime=20x, so the session stays near its size.
func BenchmarkHarnessRender(b *testing.B) {
	for _, nodeCount := range []int{100, 5_000, 50_000} {
		for _, compacted := range []bool{true, false} {
			for _, kind := range []string{"before", "after", "released"} {
				b.Run(fmt.Sprintf("nodes=%d/compacted=%t/%s", nodeCount, compacted, kind), func(b *testing.B) {
					harnessRenderBenchmark(b, nodeCount, compacted, kind == "before", kind == "released")
				})
			}
		}
	}
}
