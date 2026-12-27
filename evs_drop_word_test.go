//go:build !ios_extension

package sidecar

// A drop on the device that asked for it, before evs has it in its table (evs_drop_word.go).

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evs answers a DROP before its drop table has it, so the list a person asks for next would miss the file they just
// erased: this device lists it from its own commit, once, and reads the table as soon as that says it (STORE-4).
func TestEvsFileEraseIsListedBeforeEvsWritesItsTable(t *testing.T) {
	writer, server, capture := newEvsTestFileEraser(t)
	if _, err := writer.write(t, "secret.txt", []byte("one")); err != nil {
		t.Fatal(err)
	}
	erased, err := evsTestEraseFile(t, writer, "secret.txt", func() {})
	if err != nil {
		t.Fatal(err)
	}
	listed := func(when string, want string) {
		t.Helper()
		// the drops Erasures lists: the test's server answers no other device's syncs
		erasures, err := writer.repo.fileEraseDrops(context.Background())
		if err != nil || len(erasures) != 1 {
			t.Fatalf("%s: %d erasures: %v", when, len(erasures), err)
		}
		if erasure := erasures[0].erasure; erasure.ErasureId != erased.ErasureId || erasure.Path != "secret.txt" || erasure.State != want {
			t.Fatalf("%s: %+v", when, erasure)
		}
	}
	listed("no table yet", SidecarErasureRewriting)
	head, _ := writer.world.head()
	dropped := capture.drops(t)[0]
	table := func(state protocol.EvsDropState) {
		server.stateLock.Lock()
		defer server.stateLock.Unlock()
		server.drops = []*protocol.EvsDropStatus{{
			DropId: dropped.Drop.History.GetDropId(), RefId: writer.world.refId.Bytes(), PushId: dropped.Statement.Push.GetPushId(), Version: head,
			NotBeforeMs: dropped.Drop.History.GetNotBeforeMs(), State: state,
		}}
	}
	table(protocol.EvsDropState_EVS_DROP_PENDING)
	listed("in the table", SidecarErasureRewriting)
	table(protocol.EvsDropState_EVS_DROP_DONE)
	listed("done in the table", SidecarErasureDone)
	server.stateLock.Lock()
	server.drops = nil
	server.stateLock.Unlock()
	if drops, err := writer.repo.Drops(context.Background(), &EvsDropsArgs{}); err != nil || len(drops) != 0 {
		t.Fatalf("%d drops the table has listed and let go: %v", len(drops), err)
	}
}

// A drop can be cancelled at once too, before the table has it, and the list says so while the table still has it pending
// or lacks it. Past the time evs takes to append a DROP whose append was lost, the table's silence is the answer.
func TestEvsDropIsCancelledBeforeEvsWritesItsTable(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	evsTestDropHistory(t, writer, server, "old.txt", 500, 3)
	ctx := context.Background()
	preview, err := writer.repo.DropHistoryPreview(ctx, &EvsDropPreviewArgs{Paths: []string{"old.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := writer.repo.DropHistory(ctx, &EvsDropHistoryArgs{PreviewId: preview.PreviewId, ConfirmPath: "old.txt"})
	if err != nil {
		t.Fatal(err)
	}
	pushed := result.Pushes[0]
	listed := func(when string, count int, state protocol.EvsDropState) *protocol.EvsDropStatus {
		t.Helper()
		drops, err := writer.repo.Drops(ctx, &EvsDropsArgs{})
		if err != nil || len(drops) != count {
			t.Fatalf("%s: %d drops: %v", when, len(drops), err)
		}
		if count == 0 {
			return nil
		}
		if status := drops[0].Status; Id(status.GetDropId()) != pushed.DropId || status.GetVersion() != pushed.Version || status.GetState() != state {
			t.Fatalf("%s: %v", when, status)
		}
		return drops[0].Status
	}
	pending := listed("no table yet", 1, protocol.EvsDropState_EVS_DROP_PENDING)
	if evsTime(pending.GetNotBeforeMs()) != pushed.NotBefore {
		t.Fatalf("the drop's window ends %s, not %s", evsTime(pending.GetNotBeforeMs()), pushed.NotBefore)
	}
	if _, err := writer.repo.CancelDrop(ctx, &EvsCancelDropArgs{DropId: pushed.DropId}); err != nil {
		t.Fatalf("cancel a drop the table lacks: %v", err)
	}
	listed("cancelled, no table yet", 1, protocol.EvsDropState_EVS_DROP_CANCELLED)
	server.stateLock.Lock()
	server.drops = []*protocol.EvsDropStatus{pending}
	server.stateLock.Unlock()
	listed("cancelled, pending in the table", 1, protocol.EvsDropState_EVS_DROP_CANCELLED)
	server.stateLock.Lock()
	server.drops = nil
	server.stateLock.Unlock()
	listed("cancelled, out of the table", 1, protocol.EvsDropState_EVS_DROP_CANCELLED)
	writer.test.clock.advance(writer.test.client.settings.DropWordKeepDuration)
	listed("past what evs takes to append a drop", 0, 0)
}
