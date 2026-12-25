//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"errors"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A mount's state on a disk that fails for a time: a journal does not read, the journals are not listed, or no file is
// written, as fails says.
type evsTestFailingMountStore struct {
	SidecarStore
	fails string
}

func (self *evsTestFailingMountStore) Open(name string) (io.ReadCloser, error) {
	if self.fails == "read" && strings.Contains(name, "/"+string(EvsLocalJournals)+"/") {
		return nil, syscall.EIO
	}
	return self.SidecarStore.Open(name)
}

func (self *evsTestFailingMountStore) List(prefix string) ([]SidecarStoreEntry, error) {
	if self.fails == "list" && strings.HasSuffix(prefix, "/"+string(EvsLocalJournals)+"/") {
		return nil, syscall.EIO
	}
	return self.SidecarStore.List(prefix)
}

func (self *evsTestFailingMountStore) Create(name string) (SidecarStoreWriter, error) {
	if self.fails == "write" {
		return nil, syscall.EIO
	}
	return self.SidecarStore.Create(name)
}

// What a daemon's start could not do for an interrupted push it does once the disk goes on, whether the journal did not
// read, was not listed or could not be written, and it leaves alone the push git has begun meanwhile, which has the
// interrupted one's number where the journal had been emptied.
func TestEvsLocalReceiveRestartTriesAgainOnWhatItFound(t *testing.T) {
	ctx := t.Context()
	for _, fails := range []string{"read", "list", "write"} {
		publisher := newEvsTestPublisher(t)
		receiver := newEvsTestReceiver(t, publisher)
		clock, client := publisher.writer.test.clock, publisher.writer.test.client
		tip := receiver.commit(receiver.clone(), map[string]string{"a.txt": "interrupted\n"})
		refId := publisher.ref("interrupted").refId
		state := receiver.mount.sync.state
		newJournal := func() *EvsJournalRef {
			return &EvsJournalRef{RefName: []byte("interrupted"), HoldCode: "TIP", HoldLocal: evsOidText(nil)}
		}
		journal := newJournal()
		interrupted := journal.add(nil, &tip, EvsJournalReceived, EvsJournalKindReceive, clock.Now())
		if err := state.writeJournal(refId, journal); err != nil {
			t.Fatal(err)
		}
		clock.advance(time.Second)
		disk := &evsTestFailingMountStore{SidecarStore: state.store, fails: fails}
		state.store = disk
		restarted := newEvsGitReceiver(receiver.mounts, receiver.mount)
		if err := restarted.Start(ctx); !errors.Is(err, syscall.EIO) {
			t.Errorf("%s: the restart on a failing disk: %v", fails, err)
			continue
		}
		disk.fails = ""
		clock.advance(time.Second)
		if fails == "write" {
			// a try whose last step alone failed had ended the interrupted push, and with it the journal
			journal = newJournal()
		}
		begun := journal.add(nil, &tip, EvsJournalReceived, EvsJournalKindReceive, clock.Now())
		if reused := begun.Seq == interrupted.Seq; reused != (fails == "write") {
			t.Fatalf("%s: the push begun has number %d", fails, begun.Seq)
		}
		if err := state.writeJournal(refId, journal); err != nil {
			t.Fatal(err)
		}
		clock.advance(client.settings.QueueRetryInterval)
		restarted.queueRound(ctx)
		journal, err := state.journal(refId)
		if err != nil || len(journal.Updates) != 1 || journal.Updates[0].ReceivedMs != begun.ReceivedMs {
			t.Errorf("%s: after the next try the journal holds %+v, %v, want the push begun alone", fails, journal, err)
		}
		if due, at := restarted.recoverDue(); due || !at.IsZero() {
			t.Errorf("%s: a restart that ended is tried again at %s", fails, at)
		}
	}
}
