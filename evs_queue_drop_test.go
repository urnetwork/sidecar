//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a deletion of old versions takes from the write queue of the device that made it (evs_queue_drop.go; owner decision
// 1469): the kept version and the older waiting write of a file that is deleted, once evs reports the drop done and past a
// restart; and what stays: a write made after it, everything where the drop was cancelled, and where the file stands.

package sidecar

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A queue's writer that may drop history, its store another device's.
type evsQueueTestDropWriter struct {
	*evsQueueTestWriter
	drops   *evsTestDropServer
	capture *evsTestDropCapture
}

func newEvsQueueTestDropWriter(t *testing.T) *evsQueueTestDropWriter {
	t.Helper()
	writer, server, capture := newEvsTestDropPusher(t)
	holder := &evsQueueTestHolder{next: &evsTestTransport{handler: capture}, holderId: evsTestId("holder"), genesis: [32]byte{1}}
	queueWriter := &evsQueueTestWriter{evsTestWriter: writer, holder: holder}
	queueWriter.hold(t)
	return &evsQueueTestDropWriter{evsQueueTestWriter: queueWriter, drops: server, capture: capture}
}

// restart, the new client reading format 2 as the first does.
func (self *evsQueueTestDropWriter) restartAll(t *testing.T) {
	t.Helper()
	self.restart(t)
	self.test.client.SetFormat2Source(func() bool { return true })
	self.test.client.EnableFormat2Reader()
}

// The store refuses the next push for good.
func (self *evsQueueTestDropWriter) refuseNext() {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = append(self.server.pushRefusals, &evsTestRefusal{
		status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
	})
}

// Writes content to path with the holder away and has the store refuse it: this device keeps it.
func (self *evsQueueTestDropWriter) keep(t *testing.T, path string, content string) Id {
	t.Helper()
	self.holder.goAway()
	queueId := self.queue(t, path, []byte(content), 1, nil)
	self.holder.comeBack()
	self.refuseNext()
	if err := self.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	return queueId
}

// The contents this device keeps for the person to decide on, by path, one a path.
func (self *evsQueueTestDropWriter) kept(t *testing.T) map[string]string {
	t.Helper()
	changes, err := self.test.client.UnsettledChanges(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	for _, change := range changes {
		out := &bytes.Buffer{}
		if err := self.test.client.ReadUnsettledChange(t.Context(), change.QueueId, EvsConflictMine, 0, 0, out); err != nil {
			t.Fatal(err)
		}
		contents[change.Path] += out.String()
	}
	return contents
}

// evs's word on drop, and a look at it: a round after the interval.
func (self *evsQueueTestDropWriter) look(t *testing.T, drop *EvsDropHistoryResult, state protocol.EvsDropState) {
	t.Helper()
	self.drops.stateLock.Lock()
	self.drops.drops = []*protocol.EvsDropStatus{self.dropStatus(drop, state)}
	self.drops.stateLock.Unlock()
	self.test.clock.advance(evsQueueDropInterval + time.Minute)
	if err := self.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// How many drops this device's queue still waits for.
func (self *evsQueueTestDropWriter) requireNotes(t *testing.T, count int) {
	t.Helper()
	store, err := self.test.client.writeQueue().store()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := store.List(evsQueueDropPrefix)
	if err != nil || len(entries) != count {
		t.Fatalf("%d drops waited for, not %d: %v", len(entries), count, err)
	}
}

// What was kept of a deleted file goes with the file's old versions, once evs is done and not before, a restart between; a
// version written after the deletion stays.
func TestEvsDropTakesTheKeptVersionOfADeletedFile(t *testing.T) {
	writer := newEvsQueueTestDropWriter(t)
	writer.commit(t, "docs/plan.md", []byte("first"))
	writer.commit(t, "docs/other.md", []byte("first"))
	writer.keep(t, "docs/plan.md", "older")
	writer.keep(t, "docs/other.md", "other")
	writer.commit(t, "docs/plan.md", nil)
	writer.drops.expectPath(t, "docs/plan.md")
	preview, err := writer.repo.DropHistoryPreview(t.Context(), &EvsDropPreviewArgs{Paths: []string{"docs/plan.md"}})
	if err != nil || preview.UnsentCount != 1 {
		t.Fatalf("the dry run says that %d changes here go: %v", preview.UnsentCount, err)
	}
	drop := writer.drop(t, writer.drops, "docs/plan.md", true)
	writer.requireNotes(t, 1)
	writer.keep(t, "docs/plan.md", "newer")

	writer.look(t, drop, protocol.EvsDropState_EVS_DROP_PENDING)
	writer.requireConflicts(t, 3)
	writer.restartAll(t)
	writer.look(t, drop, protocol.EvsDropState_EVS_DROP_EXECUTING)
	writer.requireConflicts(t, 3)
	writer.requireNotes(t, 1)

	writer.look(t, drop, protocol.EvsDropState_EVS_DROP_DONE)
	if kept := writer.kept(t); len(kept) != 2 || kept["docs/plan.md"] != "newer" || kept["docs/other.md"] != "other" {
		t.Fatalf("after the deletion this device keeps %v", kept)
	}
	if usage, err := writer.test.client.CacheUsage(); err != nil || usage.QueuedByteCount != int64(2*evsQueueChunkPrefixByteCount+len("newer")+len("other")) {
		t.Fatalf("the content kept: %+v, %v", usage, err)
	}
	writer.requireNotes(t, 0)
	writer.restartAll(t)
	writer.requireConflicts(t, 2)
}

// The running core looks by itself, as its evs component is attached: nobody asks for a round.
func TestEvsDropIsCarriedOutByTheRunningComponent(t *testing.T) {
	writer := newEvsQueueTestDropWriter(t)
	writer.commit(t, "docs/plan.md", []byte("first"))
	writer.keep(t, "docs/plan.md", "older")
	writer.commit(t, "docs/plan.md", nil)
	drop := writer.drop(t, writer.drops, "docs/plan.md", true)
	writer.requireConflicts(t, 1)
	writer.drops.stateLock.Lock()
	writer.drops.drops = []*protocol.EvsDropStatus{writer.dropStatus(drop, protocol.EvsDropState_EVS_DROP_DONE)}
	writer.drops.stateLock.Unlock()
	writer.test.clock.advance(evsQueueDropInterval + time.Minute)
	writer.restartAll(t)

	ctx, cancel := context.WithCancel(t.Context())
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	component := NewEvsComponent(writer.test.client)
	defer func() {
		cancel()
		queue.closeAndWait()
		component.Close()
	}()
	if err := component.Attach(&SidecarEnv{Ctx: ctx, queue: queue}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		state := &SidecarStorageState{}
		writer.test.client.fillQueueStatus(state)
		if state.Conflicts == 0 {
			break
		}
	}
	writer.requireConflicts(t, 0)
}

// An older write that still waits goes too, and is never sent after.
func TestEvsDropTakesAnOlderWaitingWriteOfADeletedFile(t *testing.T) {
	writer := newEvsQueueTestDropWriter(t)
	writer.commit(t, "docs/plan.md", []byte("first"))
	writer.commit(t, "docs/plan.md", nil)
	writer.holder.goAway()
	queueId := writer.queue(t, "docs/plan.md", []byte("older"), 1, nil)
	writer.holder.comeBack()
	drop := writer.drop(t, writer.drops, "docs/plan.md", true)
	writer.requireNotes(t, 1)

	writer.drops.stateLock.Lock()
	writer.drops.drops = []*protocol.EvsDropStatus{writer.dropStatus(drop, protocol.EvsDropState_EVS_DROP_DONE)}
	writer.drops.stateLock.Unlock()
	writer.test.clock.advance(evsQueueDropInterval + time.Minute)
	func() {
		// a store that can't take pushes now, so the write is still here when the drop is looked at
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		for range writer.test.client.settings.PushRetryCount + 1 {
			writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
				status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL},
			})
		}
	}()
	if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
		t.Fatal("the round delivered past the store's refusals")
	}
	client := writer.test.client
	if entry := writer.entry(t, queueId); entry.State != EvsQueueRefused || entry.Code != EvsQueueCodeDropped || client.QueueCount() != 0 {
		t.Fatalf("the older write: %+v, %d waiting", entry, client.QueueCount())
	}
	writer.requireConflicts(t, 0)
	if status, err := client.QueueStatus(); err != nil || status.Refused != 0 {
		t.Fatalf("the queue's status: %+v, %v", status, err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount != 0 {
		t.Fatalf("content kept after the deletion: %+v, %v", usage, err)
	}
	writer.requireNotes(t, 0)
	pushes := writer.holder.pushCount()
	writer.restartAll(t)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil || writer.holder.pushCount() != pushes {
		t.Fatalf("%d pushes after the deletion, %v", writer.holder.pushCount()-pushes, err)
	}
}

// A cancelled drop takes nothing, nor does one of a file that stands, when it is made or when it is carried out.
func TestEvsDropLeavesWhatItDidNotDelete(t *testing.T) {
	writer := newEvsQueueTestDropWriter(t)
	paths := []string{"cancelled.txt", "again.txt", "stands.txt"}
	for _, path := range paths {
		writer.commit(t, path, []byte("first"))
		writer.commit(t, path, []byte("second"))
		writer.keep(t, path, "kept")
	}
	writer.commit(t, "cancelled.txt", nil)
	writer.commit(t, "again.txt", nil)

	cancelled := writer.drop(t, writer.drops, "cancelled.txt", false)
	writer.requireNotes(t, 1)
	writer.test.clock.advance(8 * 24 * time.Hour)
	writer.look(t, cancelled, protocol.EvsDropState_EVS_DROP_CANCELLED)
	writer.requireNotes(t, 0)

	again := writer.drop(t, writer.drops, "again.txt", true)
	writer.requireNotes(t, 1)
	writer.commit(t, "again.txt", []byte("made again"))
	writer.look(t, again, protocol.EvsDropState_EVS_DROP_DONE)
	writer.requireNotes(t, 0)

	stands := writer.drop(t, writer.drops, "stands.txt", true)
	writer.requireNotes(t, 0)
	writer.look(t, stands, protocol.EvsDropState_EVS_DROP_DONE)

	kept := writer.kept(t)
	for _, path := range paths {
		if kept[path] != "kept" {
			t.Errorf("%s: this device keeps %q", path, kept[path])
		}
	}
}

// A drop whose answer was lost is found again by its dry run, and one that never reached evs is forgotten.
func TestEvsDropWhoseAnswerWasLostTakesTheKeptVersion(t *testing.T) {
	writer := newEvsQueueTestDropWriter(t)
	writer.commit(t, "a.txt", []byte("first"))
	writer.keep(t, "a.txt", "kept")
	writer.commit(t, "a.txt", nil)
	drop := func() {
		writer.drops.expectPath(t, "a.txt")
		preview, err := writer.repo.DropHistoryPreview(t.Context(), &EvsDropPreviewArgs{Paths: []string{"a.txt"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.repo.DropHistory(t.Context(), &EvsDropHistoryArgs{
			PreviewId: preview.PreviewId, ConfirmPath: "a.txt", Now: true, ConfirmNow: EvsDropConfirmNow,
		}); err == nil {
			t.Fatal("a drop with no answer succeeded")
		}
		writer.requireNotes(t, 1)
	}
	writer.refuseNext()
	drop()
	writer.test.clock.advance(evsQueueDropCommitBound + time.Hour)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireNotes(t, 0)
	writer.requireConflicts(t, 1)

	writer.holder.dropAfterApplying(1)
	drop()
	writer.holder.comeBack()
	writer.restartAll(t)
	posted := writer.capture.drops(t)
	history := posted[len(posted)-1].Drop.History
	version, _ := writer.world.head()
	writer.drops.stateLock.Lock()
	writer.drops.drops = []*protocol.EvsDropStatus{{
		DropId: history.GetDropId(), RefId: writer.world.refId.Bytes(), PushId: posted[len(posted)-1].Statement.Push.GetPushId(), Version: version,
		NotBeforeMs: history.GetNotBeforeMs(), State: protocol.EvsDropState_EVS_DROP_DONE, PreviewId: history.GetPreviewId(),
	}}
	writer.drops.stateLock.Unlock()
	writer.test.clock.advance(evsQueueDropInterval + time.Minute)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireNotes(t, 0)
	writer.requireConflicts(t, 0)
}

// Another device's drop takes nothing here: only the device the person deleted on names what goes.
func TestEvsDropOfAnotherDeviceLeavesTheKeptVersion(t *testing.T) {
	writer := newEvsQueueTestDropWriter(t)
	writer.commit(t, "a.txt", []byte("first"))
	queueId := writer.keep(t, "a.txt", "kept")
	writer.commit(t, "a.txt", nil)
	drop := writer.drop(t, writer.drops, "a.txt", true)
	// the note is what makes it this device's
	store, err := writer.test.client.writeQueue().store()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(evsQueueDropName(drop.Pushes[0].PreviewId)); err != nil {
		t.Fatal(err)
	}
	writer.look(t, drop, protocol.EvsDropState_EVS_DROP_DONE)
	if _, err := writer.test.client.SettleChange(t.Context(), queueId, EvsConflictDelete, nil); err != nil {
		t.Fatalf("the kept version after another device's drop: %v", err)
	}
}
