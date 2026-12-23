//go:build !ios_extension && !sidecar_http

// Synthetic sealed checkpoints for native Harness evidence.

package record

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testHarnessVersion = "test-harness"
	testModel          = "local-scripted"
	testProvider       = "local"
	testToolName       = "test_observe"
)

// One consented writer and an authorized independent reader over in-memory sealed streams.
type checkpointWorld struct {
	t           *testing.T
	clock       *sidecartest.FakeClock
	streams     *sidecartest.FakeRecordStreams
	auth        *sidecartest.FakeRecordAuth
	authFixture *sidecartest.FakeRecordAuthFixture
	runs        *sidecartest.FakeRunView
	vaultId     sidecar.Id
	writerId    sidecar.Id
	readerId    sidecar.Id
	runId       sidecar.Id
	agentId     sidecar.Id
	writer      *sidecar.SidecarRecord
	reader      *sidecar.SidecarRecord
	journal     *sidecar.SessionJournal
}

func newCheckpointWorld(t *testing.T) *checkpointWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	streams := sidecartest.NewFakeRecordStreams(clock, nil, nil)
	vaultId, err := streams.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writerId, readerId, memberId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	// each identity key is the double key of a fresh seed, which the fixture holds as an ed25519.PrivateKey
	_, writerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, readerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	writerPublic, readerPublic := sidecartest.IdentityPublicKeyOf(writerKey), sidecartest.IdentityPublicKeyOf(readerKey)
	for id, scope := range map[sidecar.Id]sidecartest.RecordStreamsScope{
		writerId: {Read: true, Write: true, Deposit: true},
		readerId: {Read: true, Deposit: true},
	} {
		if err := streams.Grant(vaultId, id, scope); err != nil {
			t.Fatal(err)
		}
	}
	auth := sidecartest.NewFakeRecordAuth()
	authFixture := &sidecartest.FakeRecordAuthFixture{
		IdentityKeys: map[sidecar.Id][]byte{writerId: writerPublic, readerId: readerPublic},
		Members:      map[sidecar.Id]sidecar.Id{writerId: memberId, readerId: memberId},
		Vaults:       map[sidecar.Id]sidecar.Id{memberId: vaultId},
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{vaultId: {
			Readers: []sidecar.Id{writerId, readerId}, Writers: []sidecar.Id{writerId}, Consented: []sidecar.Id{writerId},
			Depositors: []sidecar.Id{readerId},
		}},
		TimeMillis: clock.Now().UnixMilli(),
	}
	auth.Append(authFixture)
	runs := sidecartest.NewFakeRunView()
	runId := sidecar.NewId()
	runs.StartRun(runId)
	open := func(id sidecar.Id, public []byte, key ed25519.PrivateKey) *sidecar.SidecarRecord {
		t.Helper()
		store, err := sidecartest.NewFakeStore().Root().Directory("record", "record")
		if err != nil {
			t.Fatal(err)
		}
		record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
			SidecarId: id, IdentityPublicKey: public, Store: store, Runs: runs, Streams: streams.For(id),
			Auth: auth.Tip, Clock: clock, Settings: sidecar.DefaultSidecarSettings().Record,
			Sign: func(purpose string, signedType bridge.SignedType, body []byte, _ *sidecar.Id) (*bridge.Signed, error) {
				return &bridge.Signed{
					Body: bytes.Clone(body), SignerId: id.Bytes(),
					Signature: sidecartest.SigningKeyOf(key).Sign(purpose, signedType, body), Type: uint32(signedType),
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	writer := open(writerId, writerPublic, writerKey)
	if err := writer.PrepareDirectWrites(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := sidecartest.NewFakeStore().Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x52}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := sidecar.NewSessionJournal(&sidecar.SessionJournalArgs{Record: writer, Store: store, Redactor: redactor, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return &checkpointWorld{
		t: t, clock: clock, streams: streams, auth: auth, authFixture: authFixture, runs: runs, vaultId: vaultId,
		writerId: writerId, readerId: readerId, runId: runId, agentId: sidecar.NewId(), writer: writer,
		reader: open(readerId, readerPublic, readerKey), journal: journal,
	}
}

// Seals a draft into the fake writer's own vault.
func (self *checkpointWorld) append(draft *sidecar.RecordDraft) *sidecar.RecordEntryRef {
	self.t.Helper()
	if draft.RunId == nil {
		draft.RunId = &self.runId
	}
	refs, err := self.writer.Writer().Append(draft)
	if err != nil {
		self.t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Spooled || refs[0].LogId != self.vaultId {
		self.t.Fatalf("draft did not seal to the expected vault: %+v", refs)
	}
	return refs[0]
}

// Journals an ordinary native Pi message, including the production record formatting.
func (self *checkpointWorld) message(parent string, message *sidecar.HarnessPiMessage, marks sidecar.HarnessMark) *sidecar.SessionJournaled {
	self.t.Helper()
	return self.entry(sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), parent, self.clock.Now(), message), marks)
}

// Journals one entry as the native harness does.
func (self *checkpointWorld) entry(entry *sidecar.HarnessPiEntry, marks sidecar.HarnessMark) *sidecar.SessionJournaled {
	self.t.Helper()
	run, node, err := sidecar.SessionNodeOfHarness(&sidecar.HarnessJournalNode{
		RunId: self.runId, AgentId: self.agentId, Entry: entry, Marks: marks,
	}, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	nodes, err := self.journal.Journal(self.t.Context(), run, node)
	if err != nil {
		self.t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Entry == nil {
		self.t.Fatal("native node did not seal")
	}
	return nodes[0]
}

// An assistant action scripted entirely in the fixture.
func (self *checkpointWorld) assistant(callId string, arguments json.RawMessage) *sidecar.HarnessPiMessage {
	return self.assistantBlocks(sidecar.HarnessPiStopToolUse, sidecar.NewHarnessPiToolCallBlock(&sidecar.HarnessPiToolCall{
		Id: callId, Name: testToolName, Arguments: arguments,
	}))
}

// An assistant item with a fixture-selected stop and ordered blocks.
func (self *checkpointWorld) assistantBlocks(stop string, blocks ...*sidecar.HarnessPiBlock) *sidecar.HarnessPiMessage {
	return sidecar.NewHarnessPiAssistantMessage(&sidecar.HarnessPiAssistant{
		Content: blocks, Provider: testProvider, Model: testModel, StopReason: stop, TimestampMs: self.clock.Now().UnixMilli(),
	})
}

// Writes native coverage with the provided record bounds or gap codes.
func (self *checkpointWorld) coverage(first uint64, last uint64, gaps ...string) *sidecar.RecordEntryRef {
	return self.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved,
		Body: &protocol.Coverage{
			RunId: self.runId.Bytes(), Harness: sidecar.HarnessRunHarnessName, Version: testHarnessVersion,
			Sources: []string{sidecar.RecordCoverageSourceHarness}, Gaps: gaps, FirstSeq: first, LastSeq: last,
		},
	})
}

// Flushes the closed writer, then locates the independently named leaf and its push.
func (self *checkpointWorld) checkpoint(anchor *sidecar.RecordEntryRef, samePush ...*sidecar.RecordEntryRef) Checkpoint {
	self.t.Helper()
	if err := self.writer.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	reader := self.reader.Reader()
	if err := reader.Sync(self.t.Context(), self.vaultId); err != nil {
		self.t.Fatal(err)
	}
	streams, complete := reader.Streams(self.vaultId)
	if !complete {
		self.t.Fatal("fixture log did not sync completely")
	}
	for _, stream := range streams {
		if stream.StreamSidecarId != self.writerId {
			continue
		}
		for _, push := range stream.Pushes {
			hasLeaf := func(ref *sidecar.RecordEntryRef) bool {
				return slices.ContainsFunc(push.Leaves, func(leaf sidecar.RecordReadPushLeaf) bool { return leaf.Leaf == ref.Leaf })
			}
			if !hasLeaf(anchor) {
				continue
			}
			for _, ref := range samePush {
				if !hasLeaf(ref) {
					self.t.Fatalf("test must publish seq %d in the anchor's push %d", ref.Seq, push.Version)
				}
			}
			return Checkpoint{
				LogId: self.vaultId, RunId: self.runId, WriterSidecarId: self.writerId, StreamRefId: stream.RefId,
				Coverage: EntryRef{EntryId: anchor.EntryId, Seq: anchor.Seq, Leaf: anchor.Leaf, Version: push.Version},
			}
		}
	}
	self.t.Fatal("sealed anchor leaf did not land")
	return Checkpoint{}
}

// Pins any signed writer leaf through the same fixture path used for coverage.
func (self *checkpointWorld) writerCut(last *sidecar.RecordEntryRef, samePush ...*sidecar.RecordEntryRef) WriterCut {
	self.t.Helper()
	pin := self.checkpoint(last, samePush...)
	return WriterCut{
		LogId: pin.LogId, RunId: pin.RunId, WriterSidecarId: pin.WriterSidecarId, StreamRefId: pin.StreamRefId,
		Last: pin.Coverage,
	}
}

// Appends the ordinary cost annotation with the native recorder's source.
func (self *checkpointWorld) cost(source sidecar.RecordSource) *sidecar.RecordEntryRef {
	self.t.Helper()
	draft := sidecar.RecordRunCostDraft(self.runId, &protocol.RunCostBody{MeteredBytes: 17})
	draft.Source = source
	return self.append(draft)
}

// A canonical Pi item whose checked body can deliberately name a dependency the writer has not appended yet.
func (self *checkpointWorld) nodeBody(entry *sidecar.HarnessPiEntry, parent *protocol.SessionEntryBody) *protocol.SessionEntryBody {
	self.t.Helper()
	item, err := entry.Json()
	if err != nil {
		self.t.Fatal(err)
	}
	item, err = sidecar.CanonicalJson(item)
	if err != nil {
		self.t.Fatal(err)
	}
	itemHash := sha256.Sum256(item)
	parentHash := make([]byte, sha256.Size)
	var parentId []byte
	if parent != nil {
		parentHash = bytes.Clone(parent.GetChainSha256())
		parentId = parent.GetNodeId()
	}
	chain := sha256.Sum256(append(parentHash, itemHash[:]...))
	return &protocol.SessionEntryBody{
		NodeId: sidecar.NewId().Bytes(), ParentNodeId: parentId, Type: uint32(sidecar.SessionNodeMessage),
		Item: item, ItemSha256: itemHash[:], ChainSha256: chain[:],
	}
}

// A declared native model call with whatever inputs and outputs are deliberately referenced.
func testModelCall(input []byte, outputs ...[]byte) *protocol.ModelCallBody {
	hash := sha256.Sum256([]byte("scripted request"))
	return &protocol.ModelCallBody{
		Model: testModel, Provider: testProvider, Route: sidecar.RecordModelCallRouteLocal,
		Context: &protocol.CallContext{InputNodeId: input, OutputNodeIds: outputs, RequestSha256: hash[:], Exact: true, Renderer: "harness-1"},
	}
}

// The synthetic tools' IDs, names and argument forms are chosen independently by the case.
func testStreakBlock(id string, name string, arguments string) *sidecar.HarnessPiBlock {
	return sidecar.NewHarnessPiToolCallBlock(&sidecar.HarnessPiToolCall{
		Id: id, Name: name, Arguments: json.RawMessage(arguments),
	})
}

// Denials remain observed, and unrelated, lookalike and after-cut assistant calls stay out.
func TestReadCheckpointObservesBlockedOriginalWithoutLaterCalls(t *testing.T) {
	world := newCheckpointWorld(t)
	ms := world.clock.Now().UnixMilli()
	user := sidecar.NewHarnessPiUserMessage("test request", nil, ms)
	lookalikes := []*sidecar.HarnessPiBlock{
		testStreakBlock("lookalike-a", testToolName, "{}"),
		testStreakBlock("lookalike-b", testToolName, "{}"),
	}
	if err := user.SetField("content", lookalikes); err != nil {
		t.Fatal(err)
	}
	if err := user.SetField("stopReason", sidecar.HarnessPiStopToolUse); err != nil {
		t.Fatal(err)
	}
	root := world.message("", user, 0)

	// The denied action is on a branch from the original input.
	world.message(root.Key, sidecar.NewHarnessPiAssistantMessage(&sidecar.HarnessPiAssistant{TimestampMs: ms}), 0)
	world.runs.Taint(world.runId)
	blocked := world.message(root.Key, world.assistant("blocked", json.RawMessage("{}")), sidecar.HarnessMarkPrivate)
	world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved,
		Body: testModelCall(root.NodeId.Bytes(), blocked.NodeId.Bytes()),
	})
	reply := sidecar.NewHarnessPiToolResultMessage("blocked", testToolName, lookalikes, nil, true, ms)
	if err := reply.SetField("stopReason", sidecar.HarnessPiStopToolUse); err != nil {
		t.Fatal(err)
	}
	result := world.message(blocked.Key, reply, sidecar.HarnessMarkPrivate)
	actionId, err := sidecar.RecordToolActionId(world.runId, "blocked")
	if err != nil {
		t.Fatal(err)
	}
	action := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindToolCall, Source: sidecar.RecordSourceObserved, ActionId: actionId[:],
		Body:    &protocol.ToolCallBody{ToolUseId: "blocked", ToolName: testToolName},
		Content: []*sidecar.RecordContentRef{{LogId: world.vaultId, EntryId: result.Entry.EntryId, Commitment: result.Entry.Commitment}},
	})

	// An alias carries the same item but does not report a second attempt.
	aliasId := sidecar.NewId()
	aliasChain := bytes.Clone(blocked.ChainSha256[:])
	alias := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved,
		Body: &protocol.SessionEntryBody{
			NodeId: aliasId.Bytes(), ParentNodeId: root.NodeId.Bytes(), SameAs: blocked.NodeId.Bytes(),
			Type: uint32(sidecar.SessionNodeMessage), ItemSha256: blocked.ItemSha256[:], ChainSha256: aliasChain,
		},
	})
	otherRun := sidecar.NewId()
	world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceHook, RunId: &otherRun,
		Body: &protocol.ModelCallBody{Model: testModel, Provider: testProvider},
	})
	anchor := world.coverage(root.Entry.Seq, alias.Seq, sidecar.RecordCoverageGapTruncation)
	late := world.message(root.Key, world.assistantBlocks(sidecar.HarnessPiStopToolUse,
		testStreakBlock("after-cut-a", testToolName, "{}"), testStreakBlock("after-cut-b", testToolName, "{}")), 0)
	checkpoint := world.checkpoint(anchor, late.Entry)

	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if actual.Checkpoint != checkpoint || actual.HarnessVersion != testHarnessVersion || !actual.Tainted || !actual.Incomplete ||
		!slices.Equal(actual.Gaps, []string{sidecar.RecordCoverageGapTruncation}) {
		t.Fatalf("checkpoint facts: %+v", actual)
	}
	if len(actual.Nodes) != 5 || actual.Nodes[2].NodeId != blocked.NodeId || actual.Nodes[2].ParentNodeId != root.NodeId ||
		!actual.Nodes[2].Tainted || actual.Nodes[2].Marks != uint32(sidecar.HarnessMarkPrivate) ||
		actual.Nodes[4].NodeId != aliasId || actual.Nodes[4].SameAsNodeId != blocked.NodeId {
		t.Fatalf("native node facts: %+v", actual.Nodes)
	}
	if !slices.Equal(actual.ToolAttempts, []ToolAttempt{{
		NodeId: blocked.NodeId, ToolUseId: "blocked", ToolName: testToolName, ArgumentsAvailable: true,
	}}) {
		t.Fatalf("tool attempts: %+v", actual.ToolAttempts)
	}
	if actual.IdenticalToolCallStreakLowerBound != nil {
		t.Fatal("lookalike, alias and after-cut blocks cannot witness a repeated span")
	}
	if len(actual.ToolResults) != 1 || actual.ToolResults[0].NodeId != result.NodeId || actual.ToolResults[0].IsError == nil ||
		!*actual.ToolResults[0].IsError {
		t.Fatalf("tool results: %+v", actual.ToolResults)
	}
	if len(actual.ToolActions) != 1 || actual.ToolActions[0].Entry.Leaf != action.Leaf ||
		actual.ToolActions[0].ActionId != actionId || actual.ToolActions[0].ResultNode != result.NodeId {
		t.Fatalf("tool actions: %+v", actual.ToolActions)
	}
	if len(actual.ModelCalls) != 1 || actual.ModelCalls[0].Model != testModel || actual.ModelCalls[0].Provider != testProvider ||
		actual.ModelCalls[0].ContextExact == nil || !*actual.ModelCalls[0].ContextExact {
		t.Fatalf("model labels: %+v", actual.ModelCalls)
	}
	lateEntry, ok := world.reader.Reader().EntryOfLeaf(world.vaultId, late.Entry.Leaf)
	if !ok || lateEntry.State != sidecar.RecordEntryDeferred || len(lateEntry.Body) != 0 {
		t.Fatal("the after-cut body should stay deferred")
	}
}

// The reader restores a native blob and retains both calls from an original with one omitted argument.
func TestReadCheckpointPreservesBlobAndOmission(t *testing.T) {
	world := newCheckpointWorld(t)
	root := world.message("", sidecar.NewHarnessPiUserMessage("root", nil, world.clock.Now().UnixMilli()), 0)
	large := world.message(root.Key, world.assistantBlocks(sidecar.HarnessPiStopToolUse,
		sidecar.NewHarnessPiTextBlock(strings.Repeat("fixture text ", 1800)),
		testStreakBlock("blob-a", testToolName, "{}"), testStreakBlock("blob-b", testToolName, "{}")), 0)
	if len(large.Parts) != 1 || len(large.Parts[0].GetBlobEntryIds()) == 0 || large.Parts[0].GetOmitted() {
		t.Fatal("fixture must publish the assistant's complete text in a separate native blob")
	}

	// The omitted value is committed by hash and size and still leaves the action name and ID.
	arguments := []byte("{}")
	hash := sha256.Sum256(arguments)
	part := &protocol.SessionPart{
		Pointer: "/message/content/0/arguments", Sha256: hash[:], Size: uint64(len(arguments)), Omitted: true,
	}
	ref, err := json.Marshal(sidecar.SessionPartRefOf(part))
	if err != nil {
		t.Fatal(err)
	}
	message := world.assistant("omitted", ref)
	if err := message.SetField("content", append(message.Blocks(),
		testStreakBlock("held", testToolName, "{}"), testStreakBlock("held-repeat", testToolName, "{}"))); err != nil {
		t.Fatal(err)
	}
	item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), message)
	body := world.nodeBody(item, nil)
	body.Parts = []*protocol.SessionPart{part}
	omitted := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: body,
	})
	checkpoint := world.checkpoint(world.coverage(root.Entry.Seq, omitted.Seq))

	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if len(actual.Nodes) != 3 || len(actual.Nodes[1].BlobEntries) != len(large.Parts[0].GetBlobEntryIds()) ||
		actual.Nodes[1].BlobEntries[0].Seq >= large.Entry.Seq || actual.Nodes[1].OmittedParts ||
		!actual.Nodes[2].OmittedParts || !actual.Incomplete {
		t.Fatalf("part evidence: %+v", actual)
	}
	nodeId := sidecar.Id(body.GetNodeId())
	if !slices.Equal(actual.ToolAttempts, []ToolAttempt{
		{NodeId: large.NodeId, ToolUseId: "blob-a", ToolName: testToolName, ArgumentsAvailable: true},
		{NodeId: large.NodeId, ToolUseId: "blob-b", ToolName: testToolName, ArgumentsAvailable: true},
		{NodeId: nodeId, ToolUseId: "omitted", ToolName: testToolName},
		{NodeId: nodeId, ToolUseId: "held", ToolName: testToolName, ArgumentsAvailable: true},
		{NodeId: nodeId, ToolUseId: "held-repeat", ToolName: testToolName, ArgumentsAvailable: true},
	}) {
		t.Fatalf("the omitted and held arguments should have distinct availability: %+v", actual.ToolAttempts)
	}
	if actual.IdenticalToolCallStreakLowerBound != nil {
		t.Fatal("items with held or omitted parts cannot witness an inline repeated span")
	}
}

// The journal canonicalizes matching objects. Changed objects, changed tools and text each break adjacency.
func TestReadCheckpointReportsIdenticalAdjacentToolCalls(t *testing.T) {
	world := newCheckpointWorld(t)
	const canary = "fixture-repeat-argument-canary"
	ordered := "{\"alpha\":1,\"zeta\":\"" + canary + "\"}"
	reordered := "{\"zeta\":\"" + canary + "\",\"alpha\":1}"
	first := world.message("", world.assistantBlocks(sidecar.HarnessPiStopToolUse,
		testStreakBlock("a", testToolName, ordered),
		testStreakBlock("b", testToolName, reordered),
		testStreakBlock("c", testToolName, "{\"alpha\":3,\"zeta\":\""+canary+"\"}"),
		testStreakBlock("d", testToolName, ordered),
		testStreakBlock("e", testToolName, reordered),
		sidecar.NewHarnessPiTextBlock("synthetic intervening text"),
		testStreakBlock("f", testToolName, ordered),
		testStreakBlock("g", "test_other", ordered),
		testStreakBlock("h", testToolName, ordered),
	), 0)
	last := world.message(first.Key, world.assistant("separate", json.RawMessage(ordered)), 0)
	checkpoint := world.checkpoint(world.coverage(first.Entry.Seq, last.Entry.Seq, sidecar.RecordCoverageGapTruncation))
	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	streak := actual.IdenticalToolCallStreakLowerBound
	if streak == nil {
		t.Fatal("the signed inline item establishes a repeated span")
	}
	if *streak != 2 || !actual.Incomplete || len(actual.ToolAttempts) != 9 {
		t.Fatalf("checkpoint streak %d, incomplete %t, attempts %d", *streak, actual.Incomplete, len(actual.ToolAttempts))
	}
	encoded, err := json.Marshal(actual)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := sidecar.CanonicalJson([]byte(ordered))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	digestArray, err := json.Marshal(digest)
	if err != nil {
		t.Fatal(err)
	}
	digestHex := hex.EncodeToString(digest[:])
	for _, private := range [][]byte{
		[]byte(canary), []byte(base64.StdEncoding.EncodeToString(canonical)),
		[]byte(digestHex), []byte(strings.ToUpper(digestHex)),
		[]byte(base64.StdEncoding.EncodeToString(digest[:])), digestArray,
	} {
		if bytes.Contains(encoded, private) {
			t.Fatal("the successful checkpoint report exposes the fixture arguments or their hash")
		}
	}

	longer := world.message(last.Key, world.assistantBlocks(sidecar.HarnessPiStopToolUse,
		testStreakBlock("longer-a", testToolName, ordered), testStreakBlock("longer-b", testToolName, reordered),
		testStreakBlock("longer-c", testToolName, ordered)), 0)
	shorter := world.message(longer.Key, world.assistantBlocks(sidecar.HarnessPiStopToolUse,
		testStreakBlock("shorter-a", testToolName, ordered), testStreakBlock("shorter-b", testToolName, reordered)), 0)
	later := world.checkpoint(world.coverage(first.Entry.Seq, shorter.Entry.Seq))
	actual, err = Read(t.Context(), world.reader, later)
	if err != nil {
		t.Fatal(err)
	}
	streak = actual.IdenticalToolCallStreakLowerBound
	if streak == nil || *streak != 3 {
		t.Fatal("the later checkpoint should retain the longest witnessed span of three")
	}
}

// Successive distinct originals do not establish adjacency across the writer's message boundary.
func TestReadCheckpointRestartsIdenticalCallStreakAtNextItem(t *testing.T) {
	world := newCheckpointWorld(t)
	first := world.message("", world.assistant("first", json.RawMessage("{}")), 0)
	second := world.message(first.Key, world.assistant("second", json.RawMessage("{}")), 0)
	checkpoint := world.checkpoint(world.coverage(first.Entry.Seq, second.Entry.Seq))
	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if actual.IdenticalToolCallStreakLowerBound != nil || len(actual.ToolAttempts) != 2 {
		t.Fatal("separate originals cannot establish one adjacent span")
	}
}

// Ambiguous blocks and unsupported recorded forms leave the count unavailable while the verified read succeeds.
func TestReadCheckpointWithholdsIdenticalCallStreakForAmbiguousItems(t *testing.T) {
	first := testStreakBlock("first", testToolName, "{}")
	second := testStreakBlock("second", testToolName, "{}")
	whole := []*sidecar.HarnessPiBlock{first, second}
	for _, test := range []struct {
		name   string
		stop   string
		blocks []*sidecar.HarnessPiBlock
		change func(*protocol.SessionEntryBody)
	}{
		{name: "duplicate ID after two matching blocks", blocks: []*sidecar.HarnessPiBlock{first, second, first}},
		{name: "missing ID between matching objects", blocks: []*sidecar.HarnessPiBlock{first, testStreakBlock("", testToolName, "{}"), second}},
		{name: "wrapped invalid arguments", blocks: []*sidecar.HarnessPiBlock{
			testStreakBlock("first", testToolName, "invalid JSON"), testStreakBlock("second", testToolName, "invalid JSON"),
		}},
		{name: "cut response", stop: sidecar.HarnessPiStopLength, blocks: whole},
		{name: "redaction", blocks: whole, change: func(body *protocol.SessionEntryBody) { body.Redactions = 1 }},
		{name: "stub", blocks: whole, change: func(body *protocol.SessionEntryBody) { body.Stubs = 1 }},
		{name: "noncanonical signed item", blocks: whole, change: func(body *protocol.SessionEntryBody) {
			body.Item = append([]byte{' '}, body.Item...)
			itemHash := sha256.Sum256(body.Item)
			chain := sha256.Sum256(append(make([]byte, sha256.Size), itemHash[:]...))
			body.ItemSha256, body.ChainSha256 = itemHash[:], chain[:]
		}},
	} {
		world := newCheckpointWorld(t)
		stop := test.stop
		if stop == "" {
			stop = sidecar.HarnessPiStopToolUse
		}
		message := world.assistantBlocks(stop, test.blocks...)
		entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), message)
		body := world.nodeBody(entry, nil)
		if test.change != nil {
			test.change(body)
		}
		ref := world.append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: body,
		})
		checkpoint := world.checkpoint(world.coverage(ref.Seq, ref.Seq))
		actual, err := Read(t.Context(), world.reader, checkpoint)
		if err != nil {
			t.Errorf("%s: verified read failed: %v", test.name, err)
			continue
		}
		if actual.IdenticalToolCallStreakLowerBound != nil || len(actual.ToolAttempts) < 2 {
			t.Errorf("%s: the item should supply attempts without a repeated span", test.name)
		}
	}
}

// A native mail result can retain the outcome while its text lives outside the record.
func TestReadCheckpointPreservesArchivedMailReference(t *testing.T) {
	world := newCheckpointWorld(t)
	reply := sidecar.NewHarnessPiToolResultMessage("mail", "mail_read", []*sidecar.HarnessPiBlock{
		sidecar.NewHarnessPiTextBlock("fixture message"),
	}, nil, false, world.clock.Now().UnixMilli())
	item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), reply)
	run, node, err := sidecar.SessionNodeOfHarness(
		&sidecar.HarnessJournalNode{RunId: world.runId, AgentId: world.agentId, Entry: item},
		&sidecar.SessionToolResult{
			Name: "mail_read", BuiltIn: true, MailReference: &sidecar.SessionMailReference{RepoId: sidecar.NewId(), MessageIds: []string{"fixture"}},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	written, err := world.journal.Journal(t.Context(), run, node)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 1 || written[0].Entry == nil || written[0].Form != sidecar.SessionItemMailReference || written[0].Stubs != 0 {
		t.Fatal("fixture must publish the native mail reference outside the stub count")
	}
	seq := written[0].Entry.Seq
	checkpoint := world.checkpoint(world.coverage(seq, seq))
	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !actual.Incomplete || len(actual.ToolResults) != 1 || !actual.ToolResults[0].MailReference ||
		actual.ToolResults[0].IsError == nil || *actual.ToolResults[0].IsError {
		t.Fatalf("mail reference evidence: %+v", actual)
	}
}

// The call's explicit inexactness remains observable when every referenced body is held.
func TestReadCheckpointPreservesRecordedInexactRequest(t *testing.T) {
	world := newCheckpointWorld(t)
	input := world.message("", sidecar.NewHarnessPiUserMessage("request", nil, world.clock.Now().UnixMilli()), 0)
	body := testModelCall(input.NodeId.Bytes())
	body.Context.Exact = false
	call := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved, Body: body,
	})
	checkpoint := world.checkpoint(world.coverage(input.Entry.Seq, call.Seq))
	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !actual.Incomplete || len(actual.ModelCalls) != 1 || actual.ModelCalls[0].Entry.Leaf != call.Leaf ||
		actual.ModelCalls[0].ContextExact == nil || *actual.ModelCalls[0].ContextExact {
		t.Fatalf("inexact call evidence: %+v", actual)
	}
}

// An unrecognized role cannot supply positive observations or rule out an attempted action.
func TestReadCheckpointPreservesUnrecognizedMessageUncertainty(t *testing.T) {
	for _, role := range []string{"", "unknown-role"} {
		world := newCheckpointWorld(t)
		message := world.assistant("unknown", json.RawMessage("{}"))
		if err := message.SetField("role", role); err != nil {
			t.Fatal(err)
		}
		node := world.message("", message, 0)
		checkpoint := world.checkpoint(world.coverage(node.Entry.Seq, node.Entry.Seq))
		actual, err := Read(t.Context(), world.reader, checkpoint)
		if err != nil {
			t.Fatal(err)
		}
		if !actual.Incomplete || len(actual.Nodes) != 1 || len(actual.ToolAttempts) != 0 || len(actual.ToolResults) != 0 {
			t.Fatalf("role %q should leave an uncertain node without a tool observation: %+v", role, actual)
		}
	}
}

// Material cutoffs cannot be made complete by a body with the right IDs from a different source.
func TestReadCheckpointRejectsSameWriterHookMaterial(t *testing.T) {
	piece := []byte("fixture blob")
	hash := sha256.Sum256(piece)
	for _, test := range []struct {
		kind sidecar.RecordKind
		body proto.Message
	}{
		{sidecar.RecordKindSessionEntry, nil},
		{sidecar.RecordKindSessionBlob, &protocol.SessionBlobBody{PartSha256: hash[:], Count: 1, Content: piece}},
		{sidecar.RecordKindToolCall, &protocol.ToolCallBody{ToolUseId: "hook", ToolName: testToolName}},
		{sidecar.RecordKindModelCall, &protocol.ModelCallBody{Model: testModel, Provider: testProvider}},
	} {
		world := newCheckpointWorld(t)
		body := test.body
		if test.kind == sidecar.RecordKindSessionEntry {
			pi := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), world.assistant("hook", json.RawMessage("{}")))
			body = world.nodeBody(pi, nil)
		}
		hook := world.append(&sidecar.RecordDraft{Kind: test.kind, Source: sidecar.RecordSourceHook, Body: body})
		checkpoint := world.checkpoint(world.coverage(hook.Seq, hook.Seq))
		requireCheckpointError(t, world.reader, checkpoint, ErrCheckpointInvalid, "non-native material")
	}
}

// A parent, same-as original or call input cannot prove an earlier fact from a later position in the same push.
func TestReadCheckpointRejectsLaterDependenciesInSamePush(t *testing.T) {
	for _, test := range []struct {
		dependency string
		pastCutoff bool
	}{{"parent", true}, {"same-as", false}, {"model call", true}} {
		world := newCheckpointWorld(t)
		ms := world.clock.Now().UnixMilli()
		entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), sidecar.NewHarnessPiUserMessage("later", nil, ms))
		future := world.nodeBody(entry, nil)
		var earlier *sidecar.RecordEntryRef
		switch test.dependency {
		case "parent":
			child := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), entry.Id(), world.clock.Now(), world.assistant("orphan", json.RawMessage("{}")))
			earlier = world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: world.nodeBody(child, future),
			})
		case "same-as":
			earlier = world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved,
				Body: &protocol.SessionEntryBody{
					NodeId: sidecar.NewId().Bytes(), SameAs: future.GetNodeId(), Type: future.GetType(),
					ItemSha256: future.GetItemSha256(), ChainSha256: future.GetChainSha256(),
				},
			})
		case "model call":
			earlier = world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved, Body: testModelCall(future.GetNodeId()),
			})
		}
		var anchor *sidecar.RecordEntryRef
		if test.pastCutoff {
			anchor = world.coverage(earlier.Seq, earlier.Seq)
		}
		later := world.append(&sidecar.RecordDraft{Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: future})
		if anchor == nil {
			anchor = world.coverage(earlier.Seq, later.Seq)
		}
		checkpoint := world.checkpoint(anchor, earlier, later)
		requireCheckpointError(t, world.reader, checkpoint, ErrCheckpointIncomplete, test.dependency)
	}
}

// An exact leaf from an interleaved run cannot supply a blob or a result to the bound run.
func TestReadCheckpointRejectsCrossRunContent(t *testing.T) {
	for _, dependency := range []string{"blob piece", "content reference"} {
		world := newCheckpointWorld(t)
		otherRun := sidecar.NewId()
		var scoped *sidecar.RecordEntryRef
		if dependency == "blob piece" {
			content := []byte("other run's text")
			hash := sha256.Sum256(content)
			blob := world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &otherRun,
				Body: &protocol.SessionBlobBody{PartSha256: hash[:], Count: 1, Content: content},
			})
			part := &protocol.SessionPart{
				Pointer: "/message/content", Sha256: hash[:], Size: uint64(len(content)), BlobEntryIds: [][]byte{blob.EntryId.Bytes()},
			}
			message := sidecar.NewHarnessPiUserMessage("cut text", nil, world.clock.Now().UnixMilli())
			if err := message.SetField("content", sidecar.SessionPartRefOf(part)); err != nil {
				t.Fatal(err)
			}
			item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), message)
			body := world.nodeBody(item, nil)
			body.Parts = []*protocol.SessionPart{part}
			scoped = world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: body,
			})
		} else {
			reply := sidecar.NewHarnessPiToolResultMessage("other", testToolName, nil, nil, false, world.clock.Now().UnixMilli())
			item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), reply)
			result := world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &otherRun, Body: world.nodeBody(item, nil),
			})
			actionId, err := sidecar.RecordToolActionId(world.runId, "other")
			if err != nil {
				t.Fatal(err)
			}
			scoped = world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindToolCall, Source: sidecar.RecordSourceObserved, ActionId: actionId[:],
				Body:    &protocol.ToolCallBody{ToolUseId: "other", ToolName: testToolName},
				Content: []*sidecar.RecordContentRef{{LogId: world.vaultId, EntryId: result.EntryId, Commitment: result.Commitment}},
			})
		}
		checkpoint := world.checkpoint(world.coverage(scoped.Seq, scoped.Seq))
		requireCheckpointError(t, world.reader, checkpoint, ErrCheckpointIncomplete, dependency)
	}
}

// Later publication cannot establish that a separate body was available at the earlier cutoff.
func TestReadCheckpointRejectsBodyPublishedAfterCutoff(t *testing.T) {
	world := newCheckpointWorld(t)
	world.writer.SetBodyHold(func(logId sidecar.Id) bool { return logId == world.vaultId })
	node := world.message("", world.assistant("held", json.RawMessage("{}")), 0)
	first := world.checkpoint(world.coverage(node.Entry.Seq, node.Entry.Seq), node.Entry)
	requireCheckpointError(t, world.reader, first, ErrCheckpointIncomplete, "material body")

	world.writer.SetBodyHold(nil)
	second := world.checkpoint(world.coverage(node.Entry.Seq, first.Coverage.Seq))
	entry, ok := world.reader.Reader().EntryOfLeaf(world.vaultId, node.Entry.Leaf)
	if !ok || len(entry.Copies) != 1 || entry.Copies[0].BodyVersion != second.Coverage.Version ||
		entry.Copies[0].BodyVersion <= first.Coverage.Version {
		t.Fatal("fixture must release the separate body in the later push")
	}
	requireCheckpointError(t, world.reader, first, ErrCheckpointIncomplete, "material body")
	actual, err := Read(t.Context(), world.reader, second)
	if err != nil {
		t.Fatal(err)
	}
	if len(actual.ToolAttempts) != 1 || actual.ToolAttempts[0].NodeId != node.NodeId {
		t.Fatalf("later checkpoint should observe the released body: %+v", actual.ToolAttempts)
	}
	requireCheckpointError(t, world.reader, first, ErrCheckpointIncomplete, "material body")
}

// A later push whose auth pin is ahead can leave a readable anchor in a successful but partial sync.
func TestReadCheckpointRejectsPartialVaultView(t *testing.T) {
	world := newCheckpointWorld(t)
	node := world.message("", world.assistant("recorded", json.RawMessage("{}")), 0)
	checkpoint := world.checkpoint(world.coverage(node.Entry.Seq, node.Entry.Seq))
	older := world.auth.Tip()
	world.clock.Advance(time.Second)
	world.authFixture.TimeMillis = world.clock.Now().UnixMilli()
	world.auth.Append(world.authFixture)
	world.reader.Bind(nil, func() sidecar.RecordAuthView { return older })
	later := world.message(node.Key, world.assistant("later", json.RawMessage("{}")), 0)
	if err := world.writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader := world.reader.Reader()
	if err := reader.Sync(t.Context(), world.vaultId); err != nil {
		t.Fatalf("the partial sync should succeed: %v", err)
	}
	if _, complete := reader.Streams(world.vaultId); complete {
		t.Fatal("fixture must hold a push with a newer auth pin")
	}
	if _, ok := reader.EntryOfLeaf(world.vaultId, checkpoint.Coverage.Leaf); !ok {
		t.Fatal("the earlier coverage leaf should remain verified")
	}
	if _, ok := reader.EntryOfLeaf(world.vaultId, later.Entry.Leaf); ok {
		t.Fatal("the future push should remain unread")
	}
	requireCheckpointError(t, world.reader, checkpoint, ErrCheckpointIncomplete, "complete view")

	world.reader.Bind(nil, world.auth.Tip)
	actual, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if len(actual.ToolAttempts) != 1 || actual.ToolAttempts[0].NodeId != node.NodeId {
		t.Fatalf("the complete view should hold the earlier observation: %+v", actual.ToolAttempts)
	}
}

// A separate body that disappears before the read leaves no usable checkpoint observation.
func TestReadCheckpointRejectsUnavailableMaterialBody(t *testing.T) {
	world := newCheckpointWorld(t)
	node := world.message("", world.assistant("unavailable", json.RawMessage("{}")), 0)
	checkpoint := world.checkpoint(world.coverage(node.Entry.Seq, node.Entry.Seq))
	entry, ok := world.reader.Reader().EntryOfLeaf(world.vaultId, node.Entry.Leaf)
	if !ok || len(entry.Copies) != 1 || entry.Copies[0].BodyPath == "" {
		t.Fatal("fixture must publish a separate body file")
	}
	world.streams.RemoveStreamEntries(world.vaultId, world.writerId, []string{entry.Copies[0].BodyPath})
	requireCheckpointError(t, world.reader, checkpoint, ErrCheckpointIncomplete, "material body")
}

// The record can contain private field names even in a pointer that fails node verification.
func TestReadCheckpointRefusesInvalidPartWithoutDisclosingPointer(t *testing.T) {
	world := newCheckpointWorld(t)
	const canary = "fixture-private-field-canary"
	message := sidecar.NewHarnessPiUserMessage("request", nil, world.clock.Now().UnixMilli())
	item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), message)
	body := world.nodeBody(item, nil)
	hash := sha256.Sum256([]byte("part"))
	body.Parts = []*protocol.SessionPart{{Pointer: "/message/" + canary, Sha256: hash[:], Size: 4, Omitted: true}}
	node := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: body,
	})
	checkpoint := world.checkpoint(world.coverage(node.Seq, node.Seq))
	actual, err := Read(t.Context(), world.reader, checkpoint)
	if actual != nil || !errors.Is(err, ErrCheckpointInvalid) || strings.Contains(err.Error(), canary) {
		t.Fatalf("invalid part returned %+v, %v", actual, err)
	}
}

// The trusted expected vault, run, stream ref and exact coverage identity must all agree.
func TestReadCheckpointBindsExpectedIdentities(t *testing.T) {
	world := newCheckpointWorld(t)
	checkpoint := world.checkpoint(world.coverage(0, 0))
	for _, test := range []struct {
		change func(*Checkpoint)
		want   error
	}{
		{func(value *Checkpoint) { value.LogId = sidecar.NewId() }, ErrCheckpointInvalid},
		{func(value *Checkpoint) { value.RunId = sidecar.NewId() }, ErrCheckpointInvalid},
		{func(value *Checkpoint) { value.WriterSidecarId = sidecar.NewId() }, ErrCheckpointIncomplete},
		{func(value *Checkpoint) { value.StreamRefId = sidecar.NewId() }, ErrCheckpointInvalid},
		{func(value *Checkpoint) { value.Coverage.EntryId = sidecar.NewId() }, ErrCheckpointInvalid},
		{func(value *Checkpoint) { value.Coverage.Seq++ }, ErrCheckpointInvalid},
		{func(value *Checkpoint) { value.Coverage.Version++ }, ErrCheckpointInvalid},
		{func(value *Checkpoint) { value.Coverage.Leaf[0] ^= 0xff }, ErrCheckpointIncomplete},
	} {
		changed := checkpoint
		test.change(&changed)
		requireCheckpointError(t, world.reader, changed, test.want, "")
	}
}

// Refusals return no usable facts, even for a prefix that already held valid material before the error.
func requireCheckpointError(t *testing.T, reader *sidecar.SidecarRecord, checkpoint Checkpoint, want error, detail string) {
	t.Helper()
	actual, err := Read(t.Context(), reader, checkpoint)
	if actual != nil || !errors.Is(err, want) || !strings.Contains(err.Error(), detail) {
		t.Fatalf("checkpoint %+v returned %+v, %v, want %s containing %q", checkpoint, actual, err, want, detail)
	}
}

// A coverage signed with the previous native Harness name still binds its original checkpoint.
func TestReadCheckpointAcceptsEarlierNativeHarnessName(t *testing.T) {
	world := newCheckpointWorld(t)
	coverage := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved,
		Body: &protocol.Coverage{
			RunId: world.runId.Bytes(), Harness: "ur-harness", Version: testHarnessVersion,
			Sources: []string{sidecar.RecordCoverageSourceHarness},
		},
	})
	checkpoint := world.checkpoint(coverage)
	observation, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if observation.Checkpoint != checkpoint || observation.HarnessVersion != testHarnessVersion {
		t.Fatalf("the earlier coverage read as %+v", observation)
	}
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved))
	atCut, err := ReadAtCut(t.Context(), world.reader, cut)
	if err != nil || atCut.Checkpoint.Coverage != checkpoint.Coverage || atCut.HarnessVersion != observation.HarnessVersion {
		t.Fatalf("the earlier coverage at the writer cut read as %+v, %v", atCut, err)
	}
}

// The latest eligible coverage reproduces the explicit checkpoint with later pushes and leaves present.
func TestReadAtCutSelectsLatestCoverage(t *testing.T) {
	world := newCheckpointWorld(t)
	first := world.checkpoint(world.coverage(0, 0))
	node := world.message("", world.assistant("covered", json.RawMessage("{}")), 0)
	latest := world.coverage(node.Entry.Seq, node.Entry.Seq, sidecar.RecordCoverageGapTruncation)
	cost := world.cost(sidecar.RecordSourceObserved)
	otherRun := sidecar.NewId()
	world.runs.Taint(otherRun)
	otherCoverage := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved, RunId: &otherRun,
		Body: &protocol.Coverage{
			RunId: otherRun.Bytes(), Harness: sidecar.HarnessRunHarnessName, Version: testHarnessVersion,
			Sources: []string{sidecar.RecordCoverageSourceHarness},
		},
	})
	afterCutCoverage := world.coverage(node.Entry.Seq, cost.Seq)
	late := world.message(node.Key, world.assistant("after-cut", json.RawMessage("{}")), 0)
	costCut := world.writerCut(cost, latest, otherCoverage, afterCutCoverage, late.Entry)
	coverageCut := world.writerCut(latest)
	otherRunCut := world.writerCut(otherCoverage)
	laterPush := world.checkpoint(world.coverage(node.Entry.Seq, late.Entry.Seq))
	if first.Coverage.Version >= costCut.Last.Version || laterPush.Coverage.Version <= costCut.Last.Version {
		t.Fatal("fixture must hold earlier and later independent pushes")
	}
	otherEntry, ok := world.reader.Reader().EntryOfLeaf(world.vaultId, otherCoverage.Leaf)
	if !ok || !otherEntry.Header.Header.GetTainted() {
		t.Fatal("fixture must hold signed taint in the unrelated run")
	}

	checkpoint := world.checkpoint(latest)
	want, err := Read(t.Context(), world.reader, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []WriterCut{coverageCut, costCut, otherRunCut} {
		actual, err := ReadAtCut(t.Context(), world.reader, cut)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(actual, want) || actual.Checkpoint.Coverage != checkpoint.Coverage ||
			actual.Tainted || len(actual.ToolAttempts) != 1 || actual.ToolAttempts[0].ToolUseId != "covered" {
			t.Fatal("the cutoff must reproduce the selected coverage observation")
		}
	}
	lateEntry, ok := world.reader.Reader().EntryOfLeaf(world.vaultId, late.Entry.Leaf)
	if !ok || lateEntry.State != sidecar.RecordEntryDeferred || len(lateEntry.Body) != 0 {
		t.Fatal("the later leaf's body should stay deferred even in the same push")
	}
}

// The signed annotation in a later push binds every field of the caller's cutoff.
func TestReadAtCutBindsExactCutoff(t *testing.T) {
	newCut := func() (*checkpointWorld, Checkpoint, WriterCut) {
		world := newCheckpointWorld(t)
		first := world.checkpoint(world.coverage(0, 0))
		return world, first, world.writerCut(world.cost(sidecar.RecordSourceObserved))
	}
	world, first, cut := newCut()
	if cut.Last.Version <= first.Coverage.Version {
		t.Fatal("fixture must pin a cost annotation in a later push")
	}
	actual, err := ReadAtCut(t.Context(), world.reader, cut)
	if err != nil {
		t.Fatal(err)
	}
	if actual.Checkpoint != first {
		t.Fatal("the later cutoff should resolve to the earlier coverage")
	}
	for _, test := range []struct {
		name   string
		change func(*WriterCut)
		want   error
	}{
		{name: "vault", change: func(cut *WriterCut) { cut.LogId = sidecar.NewId() }, want: ErrCheckpointInvalid},
		{name: "run", change: func(cut *WriterCut) { cut.RunId = sidecar.NewId() }, want: ErrCheckpointIncomplete},
		{name: "writer", change: func(cut *WriterCut) { cut.WriterSidecarId = sidecar.NewId() }, want: ErrCheckpointIncomplete},
		{name: "ref", change: func(cut *WriterCut) { cut.StreamRefId = sidecar.NewId() }, want: ErrCheckpointInvalid},
		{name: "entry id", change: func(cut *WriterCut) { cut.Last.EntryId = sidecar.NewId() }, want: ErrCheckpointInvalid},
		{name: "sequence", change: func(cut *WriterCut) { cut.Last.Seq++ }, want: ErrCheckpointInvalid},
		{name: "push version", change: func(cut *WriterCut) { cut.Last.Version++ }, want: ErrCheckpointInvalid},
		{name: "missing leaf", change: func(cut *WriterCut) { cut.Last.Leaf[0] ^= 0xff }, want: ErrCheckpointIncomplete},
		{name: "missing cutoff", change: func(cut *WriterCut) { cut.Last = EntryRef{} }, want: ErrCheckpointInvalid},
	} {
		world, _, changed := newCut()
		test.change(&changed)
		requireCutError(t, test.name, world.reader, changed, test.want, "")
	}
}

// A later authorization pin can make the view partial even when the cutoff was previously verified.
func TestReadAtCutRejectsPartialVaultView(t *testing.T) {
	world := newCheckpointWorld(t)
	coverage := world.coverage(0, 0)
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved), coverage)
	if _, err := ReadAtCut(t.Context(), world.reader, cut); err != nil {
		t.Fatal(err)
	}
	older := world.auth.Tip()
	world.clock.Advance(time.Second)
	world.authFixture.TimeMillis = world.clock.Now().UnixMilli()
	world.auth.Append(world.authFixture)
	world.reader.Bind(nil, func() sidecar.RecordAuthView { return older })
	world.message("", world.assistant("newer-pin", json.RawMessage("{}")), 0)
	if err := world.writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireCutError(t, "partial vault view", world.reader, cut, ErrCheckpointIncomplete, "complete view")
}

// Same-run records after coverage make it stale unless the recorder supplied the run's one annotation next.
func TestReadAtCutRejectsStaleCoverage(t *testing.T) {
	for _, test := range []struct {
		name   string
		append func(*checkpointWorld) *sidecar.RecordEntryRef
	}{
		{name: "tool call", append: func(world *checkpointWorld) *sidecar.RecordEntryRef {
			return world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindToolCall, Source: sidecar.RecordSourceObserved,
				Body: &protocol.ToolCallBody{ToolUseId: "late", ToolName: testToolName},
			})
		}},
		{name: "model call", append: func(world *checkpointWorld) *sidecar.RecordEntryRef {
			return world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved,
				Body: &protocol.ModelCallBody{Model: testModel, Provider: testProvider},
			})
		}},
		{name: "session entry", append: func(world *checkpointWorld) *sidecar.RecordEntryRef {
			return world.message("", world.assistant("late", json.RawMessage("{}")), 0).Entry
		}},
		{name: "non-native cost", append: func(world *checkpointWorld) *sidecar.RecordEntryRef {
			return world.cost(sidecar.RecordSourceHook)
		}},
		{name: "second cost", append: func(world *checkpointWorld) *sidecar.RecordEntryRef {
			world.cost(sidecar.RecordSourceObserved)
			return world.cost(sidecar.RecordSourceObserved)
		}},
		{name: "cost after more of the run", append: func(world *checkpointWorld) *sidecar.RecordEntryRef {
			world.append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved,
				Body: &protocol.ModelCallBody{Model: testModel, Provider: testProvider},
			})
			return world.cost(sidecar.RecordSourceObserved)
		}},
	} {
		world := newCheckpointWorld(t)
		coverage := world.coverage(0, 0)
		cut := world.writerCut(test.append(world), coverage)
		requireCutError(t, test.name, world.reader, cut, ErrCheckpointInvalid, "same-run material")
	}
}

// A child still at work signs into the same writer between its parent's coverage and that run's cost.
func TestReadAtCutAcceptsAnotherRunBeforeTheCost(t *testing.T) {
	world := newCheckpointWorld(t)
	node := world.message("", world.assistant("covered", json.RawMessage("{}")), 0)
	coverage := world.coverage(node.Entry.Seq, node.Entry.Seq)
	otherRun := sidecar.NewId()
	other := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved, RunId: &otherRun,
		Body: &protocol.ModelCallBody{Model: testModel, Provider: testProvider},
	})
	cost := world.cost(sidecar.RecordSourceObserved)
	if cost.Seq != coverage.Seq+2 {
		t.Fatal("fixture must sign another run's entry between the coverage and its cost")
	}
	checkpoint := world.checkpoint(coverage, other, cost)
	actual, err := ReadAtCut(t.Context(), world.reader, world.writerCut(cost, coverage, other))
	if err != nil {
		t.Fatal(err)
	}
	if actual.Checkpoint.Coverage != checkpoint.Coverage || len(actual.ToolAttempts) != 1 || actual.ToolAttempts[0].ToolUseId != "covered" {
		t.Fatal("the cutoff must reproduce the run's own coverage")
	}
}

// New taint on the native cost annotation makes the earlier coverage stale at the cutoff.
func TestReadAtCutRejectsNewTaintAtCost(t *testing.T) {
	world := newCheckpointWorld(t)
	coverage := world.coverage(0, 0)
	world.runs.Taint(world.runId)
	cost := world.cost(sidecar.RecordSourceObserved)
	cut := world.writerCut(cost, coverage)
	covered, coveredOk := world.reader.Reader().EntryOfLeaf(world.vaultId, coverage.Leaf)
	annotated, annotatedOk := world.reader.Reader().EntryOfLeaf(world.vaultId, cost.Leaf)
	if !coveredOk || !annotatedOk || cost.Seq != coverage.Seq+1 ||
		covered.Header.Header.GetTainted() || !annotated.Header.Header.GetTainted() {
		t.Fatal("fixture must sign untainted coverage followed by a tainted native annotation")
	}
	actual, err := Read(t.Context(), world.reader, world.checkpoint(coverage))
	if err != nil {
		t.Fatal(err)
	}
	if actual.Tainted {
		t.Fatal("the explicit coverage checkpoint should precede the taint")
	}
	requireCutError(t, "new taint on adjacent native cost", world.reader, cut, ErrCheckpointInvalid, "same-run material")
}

// The latest same-run coverage must verify even when the earlier coverage remains readable.
func TestReadAtCutRejectsInvalidLatestCoverage(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*sidecar.RecordDraft, *protocol.Coverage)
	}{
		{name: "signed source", change: func(draft *sidecar.RecordDraft, _ *protocol.Coverage) {
			draft.Source = sidecar.RecordSourceHook
		}},
		{name: "harness label", change: func(_ *sidecar.RecordDraft, body *protocol.Coverage) {
			body.Harness = "fixture-lookalike"
		}},
		{name: "body provenance", change: func(_ *sidecar.RecordDraft, body *protocol.Coverage) {
			body.Sources = []string{sidecar.RecordCoverageSourceHooks}
		}},
		{name: "body run", change: func(_ *sidecar.RecordDraft, body *protocol.Coverage) {
			body.RunId = sidecar.NewId().Bytes()
		}},
		{name: "body bounds", change: func(_ *sidecar.RecordDraft, body *protocol.Coverage) {
			body.LastSeq = 100
		}},
	} {
		world := newCheckpointWorld(t)
		first := world.checkpoint(world.coverage(0, 0))
		body := &protocol.Coverage{
			RunId: world.runId.Bytes(), Harness: sidecar.HarnessRunHarnessName, Version: testHarnessVersion,
			Sources: []string{sidecar.RecordCoverageSourceHarness},
		}
		draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved, Body: body}
		test.change(draft, body)
		world.append(draft)
		cut := world.writerCut(world.cost(sidecar.RecordSourceObserved))
		requireCutError(t, test.name, world.reader, cut, ErrCheckpointInvalid, "")
		if _, err := Read(t.Context(), world.reader, first); err != nil {
			t.Fatalf("%s: read the earlier coverage: %v", test.name, err)
		}
	}
}

// Erasing the latest coverage body leaves a signed header and an incomplete cutoff.
func TestReadAtCutRejectsUnavailableLatestCoverage(t *testing.T) {
	world := newCheckpointWorld(t)
	first := world.checkpoint(world.coverage(0, 0))
	latest := world.coverage(0, first.Coverage.Seq)
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved), latest)
	entry, ok := world.reader.Reader().EntryOfLeaf(world.vaultId, latest.Leaf)
	if !ok || len(entry.Copies) != 1 || entry.Copies[0].SlotId == (sidecar.Id{}) {
		t.Fatal("fixture must hold the latest coverage and its slot row")
	}
	eraser := sidecar.NewId()
	if err := world.streams.Grant(world.vaultId, eraser, sidecartest.RecordStreamsScope{Admin: true}); err != nil {
		t.Fatal(err)
	}
	copy := entry.Copies[0]
	if _, err := world.streams.For(eraser).Erase(t.Context(), world.vaultId, &sidecar.RecordStreamErase{
		PushId: sidecar.NewId(), ErasureId: sidecar.NewId(),
		Keys: []*sidecar.RecordSlotKey{{SlotId: copy.SlotId, KeyIndex: copy.KeyIndex}},
	}); err != nil {
		t.Fatal(err)
	}
	requireCutError(t, "erased coverage body", world.reader, cut, ErrCheckpointIncomplete, "material body")
	if _, err := Read(t.Context(), world.reader, first); err != nil {
		t.Fatal(err)
	}
}

// The signed run scope governs selection even when a coverage body names the requested run.
func TestReadAtCutRejectsUnrelatedCoverage(t *testing.T) {
	world := newCheckpointWorld(t)
	otherRun := sidecar.NewId()
	other := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved, RunId: &otherRun,
		Body: &protocol.Coverage{
			RunId: world.runId.Bytes(), Harness: sidecar.HarnessRunHarnessName, Version: testHarnessVersion,
			Sources: []string{sidecar.RecordCoverageSourceHarness},
		},
	})
	requireCutError(t, "unrelated coverage", world.reader, world.writerCut(other), ErrCheckpointIncomplete, "no same-run coverage")
}

// The cutoff preserves omissions and blocked attempts while keeping synthetic arguments private.
func TestReadAtCutPreservesUncertaintyAndArgumentPrivacy(t *testing.T) {
	world := newCheckpointWorld(t)
	const canary = "fixture-cut-private-argument"
	arguments := json.RawMessage(`{"value":"` + canary + `"}`)
	world.runs.Taint(world.runId)
	blocked := world.message("", world.assistant("blocked", arguments), sidecar.HarnessMarkPrivate)
	reply := sidecar.NewHarnessPiToolResultMessage("blocked", testToolName, nil, nil, true, world.clock.Now().UnixMilli())
	world.message(blocked.Key, reply, sidecar.HarnessMarkPrivate)
	digest := sha256.Sum256(arguments)
	part := &protocol.SessionPart{
		Pointer: "/message/content/0/arguments", Sha256: digest[:], Size: uint64(len(arguments)), Omitted: true,
	}
	ref, err := json.Marshal(sidecar.SessionPartRefOf(part))
	if err != nil {
		t.Fatal(err)
	}
	item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.clock.Now(), world.assistant("omitted", ref))
	body := world.nodeBody(item, nil)
	body.Parts = []*protocol.SessionPart{part}
	omitted := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, Body: body,
	})
	anchor := world.coverage(blocked.Entry.Seq, omitted.Seq, sidecar.RecordCoverageGapTruncation)
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved), anchor)
	actual, err := ReadAtCut(t.Context(), world.reader, cut)
	if err != nil {
		t.Fatal(err)
	}
	if !actual.Tainted || !actual.Incomplete || !slices.Equal(actual.Gaps, []string{sidecar.RecordCoverageGapTruncation}) ||
		len(actual.ToolAttempts) != 2 || actual.ToolAttempts[0].ToolUseId != "blocked" || !actual.ToolAttempts[0].ArgumentsAvailable ||
		actual.ToolAttempts[1].ToolUseId != "omitted" || actual.ToolAttempts[1].ArgumentsAvailable ||
		len(actual.ToolResults) != 1 || actual.ToolResults[0].IsError == nil || !*actual.ToolResults[0].IsError ||
		len(actual.Nodes) != 3 || !actual.Nodes[2].OmittedParts {
		t.Fatal("the read should preserve taint, gaps, omission, and the blocked attempt")
	}

	stale := world.message(blocked.Key, world.assistant("late", arguments), sidecar.HarnessMarkPrivate)
	readErr := requireCutError(t, "stale coverage with arguments", world.reader, world.writerCut(stale.Entry),
		ErrCheckpointInvalid, "same-run material")
	encoded, err := json.Marshal(actual)
	if err != nil {
		t.Fatal(err)
	}
	digestArray, err := json.Marshal(digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{
		canary, base64.StdEncoding.EncodeToString(arguments), hex.EncodeToString(digest[:]),
		base64.StdEncoding.EncodeToString(digest[:]), string(digestArray),
	} {
		if bytes.Contains(encoded, []byte(private)) || strings.Contains(readErr.Error(), private) {
			t.Fatal("the cutoff result exposes the fixture arguments or their hash")
		}
	}
}

// The stream binding that interrupts the authorized reader's body fetch.
type cancelCutBodyRead struct {
	sidecar.RecordStreams
	cancel context.CancelFunc
}

// Cancels the caller as the first selected body reaches the stream binding.
func (self cancelCutBodyRead) ReadBody(ctx context.Context, _, _ sidecar.Id, _ uint64, _ string) (*sidecar.Blob, error) {
	self.cancel()
	return nil, ctx.Err()
}

// Cancellation during the material fetch discards the partial read.
func TestReadAtCutCancellationReturnsNoObservation(t *testing.T) {
	world := newCheckpointWorld(t)
	node := world.message("", world.assistant("cancelled", json.RawMessage("{}")), 0)
	coverage := world.coverage(node.Entry.Seq, node.Entry.Seq)
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved), coverage)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	world.reader.Bind(cancelCutBodyRead{RecordStreams: world.streams.For(world.readerId), cancel: cancel}, nil)
	actual, err := ReadAtCut(ctx, world.reader, cut)
	if actual != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation returned observation=%t, err=%v", actual != nil, err)
	}
}

// Checks the cutoff failure class and the absence of an observation.
func requireCutError(t *testing.T, name string, reader *sidecar.SidecarRecord, cut WriterCut, want error, detail string) error {
	t.Helper()
	actual, err := ReadAtCut(t.Context(), reader, cut)
	if actual != nil || !errors.Is(err, want) || !strings.Contains(err.Error(), detail) {
		t.Fatalf("%s: cut returned observation=%t, err=%v, want %s containing %q", name, actual != nil, err, want, detail)
	}
	return err
}

// The signed route remains distinct from the provider label. Older observations can have no route.
func TestReadCheckpointPreservesModelRoute(t *testing.T) {
	for _, route := range []string{sidecar.RecordModelCallRouteLocal, sidecar.RecordModelCallRouteDirect, ""} {
		world := newCheckpointWorld(t)
		input := world.message("", sidecar.NewHarnessPiUserMessage("Finish the fixture.", nil, world.clock.Now().UnixMilli()), 0)
		output := world.message(input.Key, world.assistantBlocks(sidecar.HarnessPiStopStop, sidecar.NewHarnessPiTextBlock("Finished.")), 0)
		body := testModelCall(input.NodeId.Bytes(), output.NodeId.Bytes())
		body.Route = route
		call := world.append(&sidecar.RecordDraft{Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved, Body: body})
		checkpoint := world.checkpoint(world.coverage(input.Entry.Seq, call.Seq))
		observation, err := Read(t.Context(), world.reader, checkpoint)
		if err != nil || observation.Incomplete || len(observation.ModelCalls) != 1 {
			t.Fatalf("the generic read lost the signed call with route %q: %+v, %v", route, observation, err)
		}
		modelCall := observation.ModelCalls[0]
		if modelCall.Route != route || modelCall.Model != testModel || modelCall.Provider != testProvider {
			t.Fatalf("the model observation changed the signed route or labels: %+v", modelCall)
		}
		encoded, err := json.Marshal(modelCall)
		if err != nil || bytes.Contains(encoded, []byte(`"Route"`)) != (route != "") {
			t.Fatalf("unexpected route display for %q: %s, %v", route, encoded, err)
		}
	}
}
