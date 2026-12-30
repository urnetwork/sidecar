//go:build !ios_extension && !sidecar_http

// The Harness's journal and recorder for the external suites, which run them over a record of their own.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A Harness's two ways to one record: its journal's nodes and its recorder's entries, as an agent at work writes them.
type HarnessRecordForTest struct {
	t        *testing.T
	journal  *harnessSessionJournal
	recorder *harnessRecorder
}

func NewHarnessRecordForTest(t *testing.T, record *SidecarRecord, sessions *SessionJournal) *HarnessRecordForTest {
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	recorder := newHarnessRecorder(&harnessRecorderArgs{Writer: func() (RecordWriter, error) { return record.Writer(), nil }}, journal)
	return &HarnessRecordForTest{t: t, journal: journal, recorder: recorder}
}

// Journals the read tool's result as node key under parentKey, "" for none.
func (self *HarnessRecordForTest) ToolResult(run *SessionRun, key string, parentKey string, text string) error {
	message := NewHarnessPiToolResultMessage("call-"+key, "read", []*HarnessPiBlock{NewHarnessPiTextBlock(text)}, nil, false, 1)
	return self.journal.Journal(self.t.Context(), &HarnessJournalNode{RunId: run.RunId, AgentId: *run.AgentId,
		Entry: NewHarnessPiMessageEntry(key, parentKey, time.UnixMilli(1), message)})
}

// Adds an entry of the run to its queue, which goes to the record once release is closed.
func (self *HarnessRecordForTest) Queue(run *SessionRun, draft *RecordDraft, release <-chan struct{}) {
	self.recorder.enqueue(run.RunId, *run.AgentId, func(held *harnessRecordRun) {
		<-release
		self.recorder.append(context.Background(), run.RunId, held, draft)
	})
}

// Whether someone waits for the run's queue.
func (self *HarnessRecordForTest) Waited(run *SessionRun) bool {
	queue := self.recorder.heldRun(run.RunId).queue
	queue.stateLock.Lock()
	defer queue.stateLock.Unlock()
	return queue.changed != nil
}

// Waits until the run's entries so far are recorded.
func (self *HarnessRecordForTest) Wait(run *SessionRun) error {
	return self.recorder.wait(self.t.Context(), run.RunId)
}

// The positions the run's coverage would name.
func (self *HarnessRecordForTest) Seqs(run *SessionRun) (first uint64, last uint64) {
	if err := self.Wait(run); err != nil {
		self.t.Fatal(err)
	}
	held := self.recorder.heldRun(run.RunId)
	return held.firstSeq, held.lastSeq
}

// Answers nil once every entry the run recorded before this call is in the vault.
func (self *HarnessRecordForTest) Sent(ctx context.Context, run *SessionRun) error {
	return self.journal.runSent(ctx, run.RunId)
}

type harnessRecordForTestReader struct {
	HarnessRunReader
	record *SidecarRecord
}

func (self *harnessRecordForTestReader) runUnsent(runId Id) (bool, error) {
	return self.record.runUnsent(runId)
}

// What a device does before it reads a run of its own back from the vault: an error where the run is to be read later.
func (self *HarnessRecordForTest) SendBeforeRead(ctx context.Context, record *SidecarRecord, run *SessionRun) error {
	harness := &Harness{runReader: &harnessRecordForTestReader{record: record}, journal: self.journal, clock: RealClock{}, settings: DefaultHarnessSettings()}
	return harness.sendRun(ctx, run.RunId)
}

// err as the store's client gives it for a call that failed on its way.
func StoreUnreachedForTest(err error) error {
	return fmt.Errorf("evs append: %w", storeTransportFailure{error: err})
}

// Notes that the store was told nothing of the run, as its start without an answer does.
func NoteUntoldForTest(record *SidecarRecord, runId Id) error {
	return record.writer.untold.note(runId)
}

// Whether the run's note stands.
func IsUntoldForTest(record *SidecarRecord, runId Id) bool {
	runIds, err := record.writer.untold.among([]Id{runId})
	return err == nil && 0 < len(runIds)
}

// A run of which the store was told nothing, as its device reads it back.
type UntoldRunForTest struct {
	Keys  []string
	Texts []string
	// what the run's coverage goes on from
	FirstSeq, LastSeq uint64
	CallCount         int
}

// Reads the run back from record's device, nil where the store may know something of it.
func ReadUntoldForTest(ctx context.Context, record *SidecarRecord, runId Id) (*UntoldRunForTest, error) {
	untold, err := record.untoldRun(ctx, runId)
	if err != nil || untold == nil {
		return nil, err
	}
	run := &UntoldRunForTest{FirstSeq: untold.recorded.firstSeq, LastSeq: untold.recorded.lastSeq, CallCount: len(untold.recorded.calls)}
	for _, node := range untold.nodes {
		run.Keys, run.Texts = append(run.Keys, node.Entry.Id()), append(run.Texts, node.Entry.Message().Text())
	}
	return run, nil
}

// Whether the run has a node of key's, as a device looks before it repeats work that may be on record.
func HasSessionNodeForTest(ctx context.Context, record *SidecarRecord, runId Id, key string) (bool, error) {
	return record.findRecordedSessionNode(ctx, runId, func(header *protocol.RecordHeader, body *protocol.SessionEntryBody) (bool, error) {
		return sessionContinueEntryOf(body.GetItem()).Id() == key, nil
	}, func(view *SessionRunView, writerId Id) (bool, error) {
		return view != nil && slices.ContainsFunc(view.Nodes, func(node *SessionReadNode) bool {
			return node.Body != nil && sessionContinueEntryOf(node.Body.GetItem()).Id() == key
		}), nil
	}, nil)
}

// Frees the run as its agent's close does.
func (self *HarnessRecordForTest) Forget(run *SessionRun) {
	self.journal.forget(run.RunId)
}
