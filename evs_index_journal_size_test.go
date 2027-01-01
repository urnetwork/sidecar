//go:build !ios_extension

// The size limit covers the stored files, including their framing. Exercise
// the ordinary sealed store and a failure after a successful replacement.

package sidecar

import (
	"errors"
	"io"
	"testing"
)

// Count how much of the backlog each append reads.
type testJournalCountStore struct {
	SidecarStore
	entries   int
	opened    int
	interrupt bool
}

// Count returned entries, including those a repeated listing sees again.
func (self *testJournalCountStore) List(prefix string) ([]SidecarStoreEntry, error) {
	entries, err := self.SidecarStore.List(prefix)
	self.entries += len(entries)
	return entries, err
}

// An already stripped prefix should be visited at most once per open.
func (self *testJournalCountStore) Open(name string) (io.ReadCloser, error) {
	self.opened++
	return self.SidecarStore.Open(name)
}

// Interrupt just the next commit.
func (self *testJournalCountStore) Create(name string) (SidecarStoreWriter, error) {
	w, err := self.SidecarStore.Create(name)
	if err != nil || !self.interrupt {
		return w, err
	}
	self.interrupt = false
	return &testJournalUncertain{SidecarStoreWriter: w}, nil
}

// Models a store that can lose the acknowledgement of a completed write.
type testJournalUncertain struct{ SidecarStoreWriter }

// The rename succeeded but the caller did not get a definitive answer.
func (self *testJournalUncertain) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// A growing backlog of already stripped pushes must not cause any scan.
func TestIndexJournalAppendCost(t *testing.T) {
	world := newTestCompanionWorld(t)
	world.settings.JournalByteCount = 1
	journal := world.journal
	counted := &testJournalCountStore{SidecarStore: journal.store}
	journal.store = counted
	const units = 128
	for i := range units {
		unit := &indexJournalUnit{refId: world.content.refId, version: uint64(i + 1), stripped: true}
		if err := journal.Committed(unit); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d appends, %d entries and %d reads", units, counted.entries, counted.opened)
	if counted.entries > units || counted.opened > units {
		t.Fatal("appends rescanned the backlog")
	}
}

// Reopening after an uncertain commit must keep the file that did reach
// the store. The next append must not reuse its sequence number.
func TestIndexJournalInterruptedCommit(t *testing.T) {
	world := newTestCompanionWorld(t)
	journal := world.journal
	journal.store = &testJournalCountStore{SidecarStore: journal.store, interrupt: true}
	first := &indexJournalUnit{refId: world.content.refId, version: 1, stripped: true}
	if err := journal.Committed(first); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("missing interruption %v", err)
	}
	second := &indexJournalUnit{refId: world.content.refId, version: 2, stripped: true}
	if err := journal.Committed(second); err != nil {
		t.Fatal(err)
	}
	world.restart(t)
	all, err := world.journal.units()
	if err != nil || len(all) != 2 || all[0].version != 1 || all[1].version != 2 {
		t.Fatalf("recovered %d entries after the interruption, want both in order, error %v", len(all), err)
	}
}

// Compare the running bound with a fresh listing after every kind of
// mutation. The estimate includes the sealed header.
func TestIndexJournalStoredSizes(t *testing.T) {
	world := newTestCompanionWorld(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		entries, err := world.journal.store.List(world.journal.prefix())
		if err != nil {
			t.Fatal(err)
		}
		var total int64
		for _, entry := range entries {
			total += entry.ByteCount
		}
		if got, err := world.journal.ByteCount(); err != nil || got != total {
			t.Fatalf("journal bytes %d, want %d, error %v", got, total, err)
		}
	}
	_, unit := world.commit(t, world.writer, "story.txt", []byte("one ship at dusk\n"), false)
	check(world.journal.Committed(unit))
	other := &indexJournalUnit{refId: world.content.refId, version: 2, stripped: true, documents: []*indexJournalDocument{
		{key: [indexIdByteCount]byte(evsTestId("another")), whole: true, name: "other.txt"},
	}}
	check(world.journal.Committed(other))
	check(world.journal.setState([]uint64{unit.seq}, indexJournalSent, evsTestId("sent")))
	world.restart(t)
	check(nil)
	check(world.journal.setState([]uint64{unit.seq}, indexJournalCommitted, Id{}))
	_, err := world.journal.stripBelow(1)
	check(err)
	check(world.journal.published([]uint64{other.seq}, map[[indexIdByteCount]byte]bool{other.documents[0].key: true}, nil))
	check(world.journal.ApplyErase([][indexIdByteCount]byte{unit.documents[0].key}))
	check(world.journal.remove([]uint64{other.seq}))
	if got, _ := world.journal.ByteCount(); got != 0 {
		t.Fatalf("drained journal holds %d bytes", got)
	}
}
