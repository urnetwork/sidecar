//go:build !ios_extension && !sidecar_http

// The companion push a stream's own writer builds from its replica of the log (evs_index_record_content.go;
// DESIGN-DETAILS 1.2.6 and 15.2.9; SEARCH-M10-14): every push of the stream indexed at once under the writer's own row,
// a run's card and turns folded again as it moves and no other document entered twice, a build bounded by its runs, a
// row held below a card that an erasure blocks, and a body held apart read for its run's fold alone.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A reader over a log set by hand, whose store is never read: its syncs counted, its bodies held apart served from here.
type testRecordContentReader struct {
	*RecordReader
	syncs int
	// Each entry's body held apart, and the runs whose bodies were asked for.
	apart       map[Id][]byte
	runsVisited []Id
}

// Counts the sync; the log is the test's.
func (self *testRecordContentReader) Sync(ctx context.Context, logId Id) error {
	self.syncs += 1
	return nil
}

// Notes the run and visits its bodies that are held apart.
func (self *testRecordContentReader) visitRunBodies(ctx context.Context, logId Id, runId Id, visit func(entry *RecordReadEntry) error) error {
	self.runsVisited = append(self.runsVisited, runId)
	for _, entry := range self.Entries(logId) {
		if held, _ := recordEntryRunId(entry); held != runId || entry.State != RecordEntryDeferred {
			continue
		}
		shown := entry.clone()
		shown.State, shown.Body = RecordEntryLive, slices.Clone(self.apart[entry.EntryId])
		if err := visit(shown); err != nil {
			return err
		}
		clear(shown.Body)
	}
	return nil
}

// A writer's stream of a vault and the index it pushes beside it.
type testRecordContentWorld struct {
	*testBackfillWorld
	writer  Id
	logId   Id
	log     *recordReadLog
	reader  *testRecordContentReader
	streams *testRecordErasureStreams
	content *indexRecordContent
	builder *IndexBackfiller
}

// A world whose builds fold at most runCount runs.
func newTestRecordContentWorld(t *testing.T, runCount int) *testRecordContentWorld {
	t.Helper()
	self := &testRecordContentWorld{testBackfillWorld: testNewBackfillWorld(true), writer: evsTestId("stream writer"), logId: evsTestId("vault"), streams: &testRecordErasureStreams{}}
	self.repoKind = protocol.RepoKind_REPO_KIND_VAULT
	refId := self.testBackfillWorld.content.refId
	self.log = &recordReadLog{logId: self.logId, complete: true, streamRefIds: map[Id]Id{self.writer: refId}, streamPushes: map[Id][]*RecordReadPush{}}
	self.reader = &testRecordContentReader{RecordReader: &RecordReader{logs: map[Id]*recordReadLog{self.logId: self.log}}, apart: map[Id][]byte{}}
	log, err := newIndexRecordLog(self.reader, self.streams, self.logId, protocol.RepoKind_REPO_KIND_VAULT, nil, self.settings)
	if err != nil {
		t.Fatal(err)
	}
	if self.content, err = newIndexRecordContent(&indexRecordContentArgs{
		log: log, reader: self.reader, streamSidecarId: self.writer, refId: refId, settings: &IndexRecordContentSettings{BuildRunCount: runCount},
	}); err != nil {
		t.Fatal(err)
	}
	self.builder = self.newBuilder(t)
	return self
}

// The builder a process of the writer's starts with.
func (self *testRecordContentWorld) newBuilder(t *testing.T) *IndexBackfiller {
	t.Helper()
	builder, err := indexNewBackfiller(&indexBackfillArgs{
		store: self.index.store(self.writer), repoId: evsTestId("view repo"), refId: evsTestId("view ref"), repoKind: self.repoKind,
		companion: true, isAdmin: testIndexEraserAdmin, format: self.settings, tables: testHeadTables, clock: self, writer: self.writer,
		refKey: self.refKey, contents: []indexContentRef{self.content}, mayMerge: true, cards: self.content, own: true,
		padKey: func(ctx context.Context) (*indexPadKey, error) { return testPadKey(t, 2), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return builder
}

// Pushes one entry into the stream, and answers its path.
func (self *testRecordContentWorld) push(t *testing.T, label string, kind RecordKind, runId Id, state RecordEntryState, body proto.Message) string {
	t.Helper()
	version := uint64(len(self.log.ordered) + 1)
	path, err := RecordStreamPath(version)
	if err != nil {
		t.Fatal(err)
	}
	entry := testRecordEntry(t, label, kind, runId, version, body)
	read := testRecordReadEntry(entry, state, &RecordEntryCopy{StreamSidecarId: self.writer, Version: version, Path: path, SlotId: evsTestId("slot " + label), TimeMillis: self.now.UnixMilli()})
	if state == RecordEntryDeferred {
		self.reader.apart[read.EntryId], read.Body = read.Body, nil
	}
	self.log.ordered = append(self.log.ordered, read)
	self.log.streamPushes[self.writer] = append(self.log.streamPushes[self.writer], &RecordReadPush{Version: version, TimeMillis: self.now.UnixMilli()})
	return path
}

// One build of the companion push, which commits or not as wanted and brings the writer's row to through, the only row
// it ever leaves.
func (self *testRecordContentWorld) build(t *testing.T, commits bool, through uint64) *indexBackfillRef {
	t.Helper()
	outcome := self.backfill(t, self.builder)
	if (outcome.committed != nil) != commits || len(outcome.refs) != 1 {
		t.Fatalf("the build committed %t of refs %+v", outcome.committed != nil, outcome.refs)
	}
	if rows := self.headRows(t, self.writer); len(rows) != 1 || rows[0].Horizon || rows[0].Version != through {
		t.Fatalf("the writer's rows %+v, want its own at %d", rows, through)
	}
	return outcome.refs[0]
}

// The versions of the writer's entries of the document named name, oldest first.
func (self *testRecordContentWorld) versionsOf(t *testing.T, name string) []uint64 {
	t.Helper()
	versions := []uint64{}
	for _, entry := range self.entriesOf(t, self.writer, name, 0) {
		versions = append(versions, entry.version)
	}
	slices.Sort(versions)
	return versions
}

// A session entry in which who says text.
func testRecordSessionBody(t *testing.T, label string, who string, text string) *protocol.SessionEntryBody {
	t.Helper()
	item, err := json.Marshal(map[string]any{"role": who, "content": []map[string]string{{"type": "text", "text": text}}})
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.SessionEntryBody{NodeId: evsTestId("node " + label).Bytes(), Type: uint32(SessionNodeMessage), Item: item}
}

// 15.2.9's when and coverage rows: a stream's writer indexes what it pushed at once, its own row reaching the pin and
// no horizon; an entry pushed later enters alone, with its run's card and turns folded again over the earlier ones,
// and a build with nothing new pushes nothing, a process that starts anew on the same index included.
func TestRecordStreamIndexesItsOwnPushes(t *testing.T) {
	world := newTestRecordContentWorld(t, 64)
	first, second := evsTestId("run first"), evsTestId("run second")
	world.push(t, "context", RecordKindContext, first, RecordEntryLive, &protocol.ContextBody{Harness: "claude", Title: "Ship the changelog"})
	world.push(t, "ask", RecordKindSessionEntry, first, RecordEntryLive, testRecordSessionBody(t, "ask", "user", "Where does the orchard file live?"))
	note := world.push(t, "note", RecordKindNote, first, RecordEntryLive, &protocol.CoordinationBody{Text: "an orchard note"})
	other := world.push(t, "other", RecordKindNote, second, RecordEntryLive, &protocol.CoordinationBody{Text: "a harbour note"})
	if ref := world.build(t, true, 4); ref.h != 4 || world.content.stoppedAt(ref.h) {
		t.Fatalf("the first build reached %d", ref.h)
	}
	card, turn := string(indexRunCardName(first)), string(indexTurnName(first, evsTestId("node ask")))
	for name, version := range map[string]uint64{card: 2, turn: 2, note: 3, other: 4} {
		if versions := world.versionsOf(t, name); !slices.Equal(versions, []uint64{version}) {
			t.Fatalf("%s is indexed at %v, want %d", name, versions, version)
		}
	}

	world.build(t, false, 4)
	world.push(t, "answer", RecordKindSessionEntry, first, RecordEntryLive, testRecordSessionBody(t, "answer", "assistant", "Beside the harbour."))
	// a process that starts here holds no journal: the row in the index says what is left
	world.builder = world.newBuilder(t)
	ref := world.build(t, true, 5)
	if ref.entryCount != 2 {
		t.Fatalf("one answer entered %d documents, want its run's card and turn", ref.entryCount)
	}
	if versions := world.versionsOf(t, turn); !slices.Contains(versions, 5) {
		t.Fatalf("the turn stands at %v after its answer", versions)
	}
	for _, entry := range world.entriesOf(t, world.writer, card, 0) {
		if title := entry.entry.row.fields[indexFieldTitle]; title != "Ship the changelog" {
			t.Fatalf("the card at %d folded over a part of its run: its title is %q", entry.version, title)
		}
	}
	if versions := world.versionsOf(t, note); !slices.Equal(versions, []uint64{3}) {
		t.Fatalf("the note was entered again: %v", versions)
	}
}

// A long log is indexed in steps, each with its row, so that a build that ends early loses nothing.
func TestRecordStreamIndexesInBoundedSteps(t *testing.T) {
	world := newTestRecordContentWorld(t, 2)
	paths := []string{}
	for index := range 5 {
		label := fmt.Sprintf("run %d", index)
		world.push(t, label+" context", RecordKindContext, evsTestId(label), RecordEntryLive, &protocol.ContextBody{Harness: "codex", Title: label})
		paths = append(paths, string(indexRunCardName(evsTestId(label))))
	}
	// the first run moves again past every step
	world.push(t, "run 0 change", RecordKindToolCall, evsTestId("run 0"), RecordEntryLive, &protocol.ToolCallBody{ToolName: "Bash"})
	for step, through := range []uint64{2, 4, 6} {
		ref := world.build(t, true, through)
		if stopped := world.content.stoppedAt(ref.h); stopped != (through < 6) {
			t.Fatalf("step %d stopped at its bound: %t", step, stopped)
		}
	}
	for index, name := range paths {
		want := uint64(index + 1)
		if index == 0 {
			want = 6
		}
		if versions := world.versionsOf(t, name); !slices.Equal(versions, []uint64{want}) {
			t.Fatalf("run %d's card stands at %v, want %d", index, versions, want)
		}
	}
}

// 15.2.9's blocked row: a run whose first context is erased while its CUT is outstanding holds the stream's row below
// it, and the row passes it once the CUT has landed.
func TestRecordStreamWaitsBelowABlockedCard(t *testing.T) {
	world := newTestRecordContentWorld(t, 64)
	clear, blocked := evsTestId("run clear"), evsTestId("run blocked")
	world.push(t, "clear context", RecordKindContext, clear, RecordEntryLive, &protocol.ContextBody{Harness: "codex", Title: "clear"})
	world.push(t, "blocked context", RecordKindContext, blocked, RecordEntryLive, &protocol.ContextBody{Harness: "codex", Title: "blocked"})
	world.push(t, "blocked call", RecordKindToolCall, blocked, RecordEntryLive, &protocol.ToolCallBody{ToolName: "Bash"})
	erased := world.log.ordered[1]
	erased.State, erased.Body = RecordEntryErased, nil
	erasure := testRecordErase(t, evsTestId("context erasure"), false, 1, nil, erased.EntryId)
	world.streams.erasures = []*RecordStreamErasure{erasure}
	if ref := world.build(t, true, 1); ref.h != 1 || world.content.stoppedAt(ref.h) {
		t.Fatalf("beside a blocked card the build reached %d", ref.h)
	}
	if versions := world.versionsOf(t, string(indexRunCardName(blocked))); len(versions) != 0 {
		t.Fatalf("a blocked card was entered at %v", versions)
	}
	erasure.Complete = true
	world.build(t, true, 3)
	if versions := world.versionsOf(t, string(indexRunCardName(blocked))); !slices.Equal(versions, []uint64{3}) {
		t.Fatalf("after the CUT the card stands at %v", versions)
	}
}

// DESIGN-COMPUTE §24.5: the words of a body held apart reach the run's turn, the reader keeps none of it, and a build
// reads the bodies of the runs that moved alone.
func TestRecordStreamReadsBodiesHeldApart(t *testing.T) {
	world := newTestRecordContentWorld(t, 64)
	first, second := evsTestId("run first"), evsTestId("run second")
	world.push(t, "first ask", RecordKindSessionEntry, first, RecordEntryDeferred, testRecordSessionBody(t, "first ask", "user", "the orchard"))
	world.push(t, "second ask", RecordKindSessionEntry, second, RecordEntryDeferred, testRecordSessionBody(t, "second ask", "user", "the harbour"))
	world.build(t, true, 2)
	entries := world.entriesOf(t, world.writer, string(indexTurnName(first, evsTestId("node first ask"))), 0)
	if len(entries) != 1 || len(entries[0].entry.keys) == 0 {
		t.Fatalf("the turn of a body held apart: %+v", entries)
	}
	if world.log.ordered[0].Body != nil || world.log.ordered[0].State != RecordEntryDeferred {
		t.Fatal("the build left a body in the reader")
	}
	world.reader.runsVisited = nil
	world.push(t, "second again", RecordKindSessionEntry, second, RecordEntryDeferred, testRecordSessionBody(t, "second again", "user", "and the pier"))
	world.build(t, true, 3)
	if !slices.Equal(world.reader.runsVisited, []Id{second}) {
		t.Fatalf("a build read the bodies of %d runs", len(world.reader.runsVisited))
	}
}
