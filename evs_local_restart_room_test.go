//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"bytes"
	"fmt"
	"sync/atomic"
	"syscall"
	"testing"
)

// A mount's state on a disk that another program may fill: it takes no new file while it is full.
type evsTestRoomStore struct {
	SidecarStore
	full atomic.Bool
}

func (self *evsTestRoomStore) Create(name string) (SidecarStoreWriter, error) {
	if self.full.Load() {
		return nil, syscall.ENOSPC
	}
	return self.SidecarStore.Create(name)
}

// A daemon that starts on a full disk cannot end the restart of a ref whose interrupted push it must take back. The
// push another ref had accepted goes out all the same, and the ref left over is ended by the queue once there is room,
// without touching a push that git has begun meanwhile.
func TestEvsLocalReceiveRestartGoesOnPastAFullDisk(t *testing.T) {
	ctx := t.Context()
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	clock, client := publisher.writer.test.clock, publisher.writer.test.client
	kept := string(EvsOwnedRefName(client.args.Identity().SidecarId, "kept"))
	dir := receiver.clone()
	tip := receiver.commit(dir, map[string]string{"a.txt": "accepted before the restart\n"})
	if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+kept); !ok {
		t.Fatalf("the push: %s", out)
	}
	keptId := publisher.ref(kept).refId
	// a ref whose restart comes before the accepted push's
	interrupted, interruptedId := "", Id{}
	for i := 0; i < 64 && interrupted == ""; i += 1 {
		name := fmt.Sprintf("interrupted-%d", i)
		if refId := publisher.ref(name).refId; bytes.Compare(refId[:], keptId[:]) < 0 {
			interrupted, interruptedId = name, refId
		}
	}
	if interrupted == "" {
		t.Fatal("no ref comes before the accepted push's")
	}
	state := receiver.mount.sync.state
	journal := &EvsJournalRef{RefName: []byte(interrupted), HoldCode: "TIP", HoldLocal: evsOidText(nil)}
	journal.add(nil, &tip, EvsJournalReceived, EvsJournalKindReceive, clock.Now())
	if err := state.writeJournal(interruptedId, journal); err != nil {
		t.Fatal(err)
	}

	disk := &evsTestRoomStore{SidecarStore: state.store}
	state.store = disk
	restarted := newEvsGitReceiver(receiver.mounts, receiver.mount)
	disk.full.Store(true)
	if err := restarted.Start(ctx); !storeDiskFull(err) {
		t.Fatalf("a restart on a full disk: %v", err)
	}
	if !evsTestQueued(restarted, keptId) || evsTestQueued(restarted, interruptedId) {
		t.Fatal("the accepted push waits for the ref that could not be ended")
	}
	disk.full.Store(false)
	next := restarted.queueRound(ctx)
	if version := receiver.headVersion(kept); version != 1 {
		t.Fatalf("the accepted push is at version %d", version)
	}
	if due := clock.Now().Add(client.settings.QueueRetryInterval); next.IsZero() || next.After(due) {
		t.Fatalf("the queue's next round is at %s, want by %s", next, due)
	}
	// git begins a push of the same ref
	journal, err := state.journal(interruptedId)
	if err != nil || len(journal.Updates) != 1 {
		t.Fatalf("before there was room: %+v, %v", journal, err)
	}
	begun := journal.add(nil, &tip, EvsJournalReceived, EvsJournalKindReceive, clock.Now())
	if err := state.writeJournal(interruptedId, journal); err != nil {
		t.Fatal(err)
	}
	clock.advance(client.settings.QueueRetryInterval)
	restarted.queueRound(ctx)
	journal, err = state.journal(interruptedId)
	if err != nil || len(journal.Updates) != 1 || journal.Updates[0].Seq != begun.Seq {
		t.Fatalf("with room again the ref's journal holds %+v, %v, want the push git has begun alone", journal, err)
	}
	if due, at := restarted.recoverDue(); due || !at.IsZero() {
		t.Fatalf("a restart that ended is tried again at %s", at)
	}
}
