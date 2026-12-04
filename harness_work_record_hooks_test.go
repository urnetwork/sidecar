//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Fails materialization of the work receipt's ordinary index after append.
type testWorkReceiptIndexStore struct {
	sidecar.SidecarStore
	name string
}

// The preparation and other session indexes still write normally.
func (self *testWorkReceiptIndexStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	if name == self.name {
		return nil, errors.New("synthetic receipt index failure")
	}
	return self.SidecarStore.Create(name)
}

// Refuses a record append after the journal prepares the index.
type testWorkReceiptRefusal struct{ sidecar.SessionRecord }

// Deliberately refuses the only append.
func (self *testWorkReceiptRefusal) Writer() sidecar.RecordWriter { return self }

// The work preparation remains but contains no proof of a record.
func (self *testWorkReceiptRefusal) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	return nil, sidecar.ErrRecordDraftInvalid
}

// Holds the local chain install after the production capture has committed.
type testWorkCaptureInstallStore struct {
	sidecar.SidecarStore
	armed atomic.Bool
}

// The writer can commit its capture and spool cursor but not a chain node.
func (self *testWorkCaptureInstallStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	if self.armed.Load() && strings.HasPrefix(name, "journal/") {
		return nil, errors.New("synthetic capture install failure")
	}
	return self.SidecarStore.Create(name)
}

// A native result node for exercising the ordinary session journal's receipt path.
func testWorkReceipt(t *testing.T, now time.Time) (*sidecar.SessionRun, *sidecar.SessionNode, sidecar.SidecarStore) {
	t.Helper()
	runId, agentId, key := sidecar.NewId(), sidecar.NewId(), sidecar.NewHarnessPiEntryId()
	message := sidecar.NewHarnessPiToolResultMessage("report", sidecar.AgentToolWorkPlan,
		[]*sidecar.HarnessPiBlock{sidecar.NewHarnessPiTextBlock("Work plan updated.")}, []byte(`{"revision":1}`), false, now.UnixMilli())
	run, node, err := sidecar.SessionNodeOfHarness(&sidecar.HarnessJournalNode{
		RunId: runId, AgentId: agentId, Entry: sidecar.NewHarnessPiMessageEntry(key, "", now, message),
	}, &sidecar.SessionToolResult{Name: sidecar.AgentToolWorkPlan, BuiltIn: true})
	if err != nil {
		t.Fatal(err)
	}
	store := &testWorkReceiptIndexStore{SidecarStore: testSessionStore(t),
		name: "runs/" + hex.EncodeToString(runId.Bytes()) + "/node-" + hex.EncodeToString([]byte(key))}
	return run, node, store
}

// Starts a fresh session journal process view over the same local indexes.
func testWorkReceiptJournal(t *testing.T, world *testRecordWorld, record sidecar.SessionRecord, store sidecar.SidecarStore) *sidecar.SessionJournal {
	t.Helper()
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x53}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := sidecar.NewSessionJournal(&sidecar.SessionJournalArgs{
		Record: record, Store: store, Redactor: redactor, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return journal
}

// A real spool receipt moves into the record chain between the pending scan
// and vault read. The ambiguous attempt must refuse rather than create a
// second receipt; the next attempt finds the exact signed local node.
func TestHarnessWorkRecordSpoolHandoffCannotProveAbsence(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	run, node, store := testWorkReceipt(t, world.clock.Now())
	device.setLocked(true)
	written, err := testWorkReceiptJournal(t, world, record, store).Journal(t.Context(), run, node)
	if err != nil || len(written) != 1 || written[0].Entry != nil || device.spool.waitingCount() != 1 {
		t.Fatalf("the real writer did not spool the receipt: %d results, %d spooled, %v", len(written), device.spool.waitingCount(), err)
	}
	device.setLocked(false)
	scanned, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	hold := sync.OnceFunc(func() { close(scanned); <-release })
	t.Cleanup(unblock)
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "session_journal.work_check.after_pending" && key == run.RunId.String() {
			hold()
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	reopened := testWorkReceiptJournal(t, world, record, store)
	outcome := make(chan error, 1)
	go func() {
		_, err := reopened.Journal(t.Context(), run, node)
		outcome <- err
	}()
	<-scanned
	if err := record.DrainSpool(t.Context()); err != nil || device.spool.waitingCount() != 0 || device.tap.pushCount() != 0 {
		t.Fatalf("the receipt did not hand off locally: %v", err)
	}
	unblock()
	if err := <-outcome; !errors.Is(err, sidecar.ErrHarnessWorkHistory) {
		t.Fatalf("the transition allowed a definite answer or duplicate: %v", err)
	}
	if id, _, ok := reopened.Node(run.RunId, node.Key); !ok || id != written[0].NodeId {
		t.Fatalf("the pending record did not confirm the original receipt: %v, %v", id, ok)
	}
	if _, err := reopened.Journal(t.Context(), run, node); !errors.Is(err, sidecar.ErrSessionNodeRefused) {
		t.Fatalf("the confirmed key was reused: %v", err)
	}
}

// An actual verified reader can return a successful partial sync on a future
// pin. That partial view cannot authorize reusing an unconfirmed key.
func TestHarnessWorkRecordPartialVaultCannotProveAbsence(t *testing.T) {
	world := newTestRecordWorld(t)
	device, peer := world.device(true), world.device(true)
	record := device.open()
	older := world.auth.Tip()
	run, node, store := testWorkReceipt(t, world.clock.Now())
	refusal := &testWorkReceiptRefusal{SessionRecord: record}
	if _, err := testWorkReceiptJournal(t, world, refusal, store).Journal(t.Context(), run, node); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Fatalf("the initial record append did not fail: %v", err)
	}
	world.clock.Advance(time.Second)
	world.publish()
	peerRecord := peer.open()
	peerJournal := testWorkReceiptJournal(t, world, peerRecord, testSessionStore(t))
	if _, err := peerJournal.Journal(t.Context(), &sidecar.SessionRun{RunId: sidecar.NewId()}, &sidecar.SessionNode{
		Key: "future", Type: sidecar.SessionNodeMessage, Item: []byte(`{"kind":"ordinary session node"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := peerRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	record.Bind(nil, func() sidecar.RecordAuthView { return older })
	reopened := testWorkReceiptJournal(t, world, record, store)
	if _, err := reopened.Journal(t.Context(), run, node); !errors.Is(err, sidecar.ErrHarnessWorkHistory) {
		t.Fatalf("a partial vault read authorized a retry: %v", err)
	}
	if _, complete := record.Reader().Streams(world.vaultId); complete {
		t.Fatal("the fixture did not hold a future verified pin")
	}
	record.Bind(nil, world.auth.Tip)
	if _, err := reopened.Journal(t.Context(), run, node); err != nil {
		t.Fatalf("a complete view could not admit the legitimate retry: %v", err)
	}
}

// A durable capture can outlive the spool cursor before its signed entries
// are installed. Neither an empty spool nor an empty vault proves absence.
func TestHarnessWorkRecordPendingCaptureCannotProveAbsence(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	install := &testWorkCaptureInstallStore{SidecarStore: device.store}
	device.store = install
	record := device.open()
	run, node, store := testWorkReceipt(t, world.clock.Now())
	device.setLocked(true)
	written, err := testWorkReceiptJournal(t, world, record, store).Journal(t.Context(), run, node)
	if err != nil || len(written) != 1 || written[0].Entry != nil || device.spool.waitingCount() != 1 {
		t.Fatalf("work receipt did not spool: %d results, %d spooled, %v", len(written), device.spool.waitingCount(), err)
	}
	device.setLocked(false)
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "record.capture.commit.after" {
			install.armed.Store(true)
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	if err := record.DrainSpool(t.Context()); err != nil || !install.armed.Load() || device.spool.waitingCount() != 0 {
		t.Fatalf("the durable capture did not outlive its spool record: %v", err)
	}
	reopened := testWorkReceiptJournal(t, world, record, store)
	if _, err := reopened.Journal(t.Context(), run, node); !errors.Is(err, sidecar.ErrHarnessWorkHistory) {
		t.Fatalf("pending capture was judged absent: %v", err)
	}
	install.armed.Store(false)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if id, _, ok := reopened.Node(run.RunId, node.Key); !ok || id != written[0].NodeId {
		t.Fatalf("capture recovery lost the original receipt: %v, %v", id, ok)
	}
}
