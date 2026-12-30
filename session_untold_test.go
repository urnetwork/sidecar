//go:build !ios_extension && !sidecar_http

// A run that began without the network and that its device reads back after its process was killed (session_untold.go), and what may be
// sent of it before the store was asked for something else (record_untold.go). External, on session_journal_test.go's world.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// No network, as the store's client says it.
var errTestUntoldNoRoute = sidecar.StoreUnreachedForTest(&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")})

// A store that a test can cut off, which says what reaches it.
type testUntoldStreams struct {
	sidecar.RecordStreams
	// what a listing and a stream's read end with, and what an append does, nil to serve them
	listErr, appendErr error
	// the next append is taken and its answer is lost
	losesNext bool
	// right before an append is taken or refused
	appending func()
	// how many listings were answered, and how many appends came
	listCount, appendCount int
}

func (self *testUntoldStreams) cut(err error) {
	self.listErr, self.appendErr = err, err
}

func (self *testUntoldStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if self.listErr != nil {
		return nil, self.listErr
	}
	self.listCount += 1
	return self.RecordStreams.Streams(ctx, repoId)
}

// A writer's start reads its own stream and lists none.
func (self *testUntoldStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if self.listErr != nil {
		return nil, self.listErr
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

func (self *testUntoldStreams) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	self.appendCount += 1
	if self.appending != nil {
		self.appending()
	}
	if self.appendErr != nil {
		return nil, self.appendErr
	}
	commit, err := self.RecordStreams.Append(ctx, repoId, push)
	if err == nil && self.losesNext {
		self.losesNext = false
		return nil, errTestUntoldNoRoute
	}
	return commit, err
}

// A device whose app begins a chat without the network, and is killed.
type testUntoldWorld struct {
	*testSessionJournalWorld
	streams *testUntoldStreams
	harness *sidecar.HarnessRecordForTest
	run     *sidecar.SessionRun
}

func newTestUntoldWorld(t *testing.T) *testUntoldWorld {
	t.Helper()
	world := newTestSessionJournalWorld(t, nil, nil)
	self := &testUntoldWorld{testSessionJournalWorld: world, run: testSessionRun(),
		streams: &testUntoldStreams{RecordStreams: world.device.tap.RecordStreams}}
	world.world.runs.StartRun(self.run.RunId)
	world.device.tap.RecordStreams = self.streams
	self.harness = world.harness()
	return self
}

// The app is gone and starts again, over what its stores hold. Its writer looks for its stream, as a start does.
func (self *testUntoldWorld) restart() {
	self.t.Helper()
	self.record = self.device.cold()
	if err := self.record.PrepareDirectWrites(self.t.Context()); (err == nil) != (self.streams.listErr == nil) {
		self.t.Fatal("the writer's start:", err)
	}
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x52}, 64)))
	if err != nil {
		self.t.Fatal(err)
	}
	if self.journal, err = sidecar.NewSessionJournal(&sidecar.SessionJournalArgs{
		Record: self.record, Store: self.store, Redactor: redactor, Ingest: self.ingest, Clock: self.world.clock,
	}); err != nil {
		self.t.Fatal(err)
	}
	self.harness = self.testSessionJournalWorld.harness()
}

func (self *testUntoldWorld) note() {
	self.t.Helper()
	if err := sidecar.NoteUntoldForTest(self.record, self.run.RunId); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testUntoldWorld) say(key string, parentKey string) {
	self.t.Helper()
	if err := self.harness.ToolResult(self.run, key, parentKey, "what "+key+" says"); err != nil {
		self.t.Fatal(err)
	}
	if err := self.harness.Wait(self.run); err != nil {
		self.t.Fatal(err)
	}
}

// What the device reads back of the run, nil where it may not.
func (self *testUntoldWorld) read() *sidecar.UntoldRunForTest {
	self.t.Helper()
	run, err := sidecar.ReadUntoldForTest(self.t.Context(), self.record, self.run.RunId)
	if err != nil {
		self.t.Fatal(err)
	}
	return run
}

func (self *testUntoldWorld) wantRead(keys ...string) *sidecar.UntoldRunForTest {
	self.t.Helper()
	run := self.read()
	if run == nil {
		self.t.Fatal("the run may not be read from the device")
	}
	texts := []string{}
	for _, key := range keys {
		texts = append(texts, "what "+key+" says")
	}
	if !slices.Equal(run.Keys, keys) || !slices.Equal(run.Texts, texts) {
		self.t.Fatalf("read back %v: %q", run.Keys, run.Texts)
	}
	return run
}

// The run's entries that the vault holds, by the text of each, in order.
func (self *testUntoldWorld) storedTexts() []string {
	self.t.Helper()
	texts := []string{}
	for _, stored := range self.world.storedEntries(self.device.sidecarId) {
		if bytes.Equal(stored.header.GetRunId(), self.run.RunId[:]) && sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindSessionEntry {
			texts = append(texts, string(stored.body))
		}
	}
	return texts
}

// The vault holds each key's entry once, in order.
func (self *testUntoldWorld) wantStored(keys ...string) {
	self.t.Helper()
	texts := self.storedTexts()
	if len(texts) != len(keys) {
		self.t.Fatalf("the vault holds %d entries of %d", len(texts), len(keys))
	}
	for i, key := range keys {
		if !strings.Contains(texts[i], "what "+key+" says") {
			self.t.Fatalf("entry %d isn't %s", i, key)
		}
	}
}

// Everything the device keeps of its record.
func (self *testUntoldWorld) files() map[string][]byte {
	files := map[string][]byte{}
	for _, path := range self.device.files.Paths() {
		files[path], _ = self.device.files.Contents(path)
	}
	return files
}

// The run is read back whole, whether the process that wrote it had numbers for its entries or not, also over two kills. Reading changes
// nothing, so that a kill in the middle of it leaves all as it was. What the store then gets, it gets once.
func TestUntoldRunReadsBackFromTheDevice(t *testing.T) {
	for _, c := range []struct {
		name string
		// whether the app that begins the chat had its network as it started, and whether it is killed after each entry
		startsOnline, isKilledBetween bool
		// the keys of the entries that have their numbers
		numbered string
	}{
		{name: "in the journal", startsOnline: true, numbered: "abc"},
		{name: "in the spool", startsOnline: false},
		{name: "in both", startsOnline: true, isKilledBetween: true, numbered: "a"},
	} {
		t.Log(c.name)
		world := newTestUntoldWorld(t)
		world.streams.cut(errTestUntoldNoRoute)
		if !c.startsOnline {
			world.restart()
		}
		world.note()
		world.say("a", "")
		for _, key := range []string{"b", "c"} {
			if c.isKilledBetween {
				world.restart()
			}
			world.say(key, map[string]string{"b": "a", "c": "b"}[key])
		}
		waiting := world.device.spool.waitingCount()
		if (waiting == 0) != (c.numbered == "abc") {
			t.Fatalf("%d entries are in the spool", waiting)
		}

		world.restart()
		before := world.files()
		run := world.wantRead("a", "b", "c")
		if (run.FirstSeq == 0) != (c.numbered == "") || (run.FirstSeq < run.LastSeq) != (1 < len(c.numbered)) {
			t.Errorf("the run's coverage goes on from %d to %d", run.FirstSeq, run.LastSeq)
		}
		if world.device.spool.waitingCount() != waiting || !maps.EqualFunc(before, world.files(), bytes.Equal) {
			t.Fatal("reading changed what the device holds")
		}
		for key, want := range map[string]bool{"b": true, "d": false} {
			if found, err := sidecar.HasSessionNodeForTest(t.Context(), world.record, world.run.RunId, key); found != want || err != nil {
				t.Errorf("%s on record: %t, %v", key, found, err)
			}
		}

		world.streams.cut(nil)
		if err := world.record.DrainSpool(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.say("d", "c")
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.wantStored("a", "b", "c", "d")
		if world.read() != nil {
			t.Fatal("still read from the device alone")
		}
		world.restart()
		if world.read() != nil {
			t.Fatal("the next process reads it from the device alone")
		}
	}
}

// Without an answer nothing of the run goes, and it stays the device's own however often that is tried. The first request that may carry
// any of it comes after its note is gone, whatever its answer is or becomes.
func TestUntoldRunIsToldBeforeAnythingGoes(t *testing.T) {
	refused := &sidecar.EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
	for _, c := range []struct {
		name               string
		listErr, appendErr error
		loses              bool
	}{
		{name: "taken"},
		{name: "taken, and the answer lost", loses: true},
		{name: "no answer to the entries alone", appendErr: errTestUntoldNoRoute},
		{name: "refused", listErr: refused, appendErr: refused},
	} {
		t.Log(c.name)
		world := newTestUntoldWorld(t)
		world.streams.cut(errTestUntoldNoRoute)
		world.note()
		world.say("a", "")
		for range 3 {
			if err := world.record.Flush(t.Context()); !errors.Is(err, errTestUntoldNoRoute) {
				t.Fatal("sent without a network:", err)
			}
		}
		if world.streams.appendCount != 0 {
			t.Fatal("a request with the run's entries went without a network")
		}
		world.wantRead("a")

		world.streams.listErr, world.streams.appendErr, world.streams.losesNext = c.listErr, c.appendErr, c.loses
		world.streams.appending = func() {
			if sidecar.IsUntoldForTest(world.record, world.run.RunId) {
				t.Error("the run's entries go while its note stands")
			}
			for path := range world.files() {
				if strings.Contains(path, "untold-runs/") {
					t.Error("a kill now would leave the note:", path)
				}
			}
		}
		err := world.record.Flush(t.Context())
		if failed := c.appendErr != nil || c.loses; (err != nil) != failed || world.streams.appendCount == 0 {
			t.Fatalf("%d requests, %v", world.streams.appendCount, err)
		}
		world.streams.cut(errTestUntoldNoRoute)
		world.restart()
		if world.read() != nil {
			t.Fatal("the next process takes the run for its own alone")
		}
		world.streams.cut(nil)
		world.restart()
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.wantStored("a")
	}
}

// A run whose note can't be taken away isn't sent, and one without a note goes as ever.
func TestUntoldRunIsNotSentWhileItsNoteStays(t *testing.T) {
	world := newTestUntoldWorld(t)
	world.streams.cut(errTestUntoldNoRoute)
	world.note()
	world.say("a", "")
	if err := world.record.Flush(t.Context()); err == nil {
		t.Fatal("sent without a network")
	}
	world.streams.cut(nil)
	world.device.files.FailWritesAfter(0)
	if err := world.record.Flush(t.Context()); !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) {
		t.Fatal("a store that takes no change:", err)
	}
	if world.streams.appendCount != 0 {
		t.Fatal("the run went while its note stands")
	}
	world.device.files.FailWritesAfter(-1)
	world.wantRead("a")
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.wantStored("a")

	// a note that failed to be written may stand
	world.device.files.FailWritesAfter(0)
	if err := sidecar.NoteUntoldForTest(world.record, world.run.RunId); !errors.Is(err, sidecartest.ErrFakeStoreWriteFailed) || !sidecar.IsUntoldForTest(world.record, world.run.RunId) {
		t.Fatal("a note that may stand is forgotten:", err)
	}
	world.device.files.FailWritesAfter(-1)
	world.say("c", "a")
	if err := world.record.Flush(t.Context()); err != nil || sidecar.IsUntoldForTest(world.record, world.run.RunId) {
		t.Fatal("the run was sent and its note may stand:", err)
	}

	other := testSessionRun()
	world.world.runs.StartRun(other.RunId)
	listed := world.streams.listCount
	if err := world.harness.ToolResult(other, "b", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if run, err := sidecar.ReadUntoldForTest(t.Context(), world.record, other.RunId); run != nil || err != nil {
		t.Fatalf("a run without a note: %v, %v", run, err)
	}
	if world.streams.listCount != listed {
		t.Error("a run without a note costs a question")
	}
}
