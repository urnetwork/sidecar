//go:build !ios_extension && !sidecar_http

// Publication ordering is per repository. A blocked file replacement must
// not prevent an unrelated repository from scheduling its companion push.

package sidecar

import (
	"sync"
	"testing"
	"time"
)

// Stall one repository before its replacement, outside the underlying store.
type testPausedJournal struct {
	SidecarStore
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// Only the first writer waits.
func (self *testPausedJournal) Create(name string) (SidecarStoreWriter, error) {
	self.once.Do(func() {
		close(self.entered)
		<-self.release
	})
	return self.SidecarStore.Create(name)
}

// The second journal finishes while the first file is still waiting.
func TestRepoIndexIndependentAppends(t *testing.T) {
	world := newTestCompanionWorld(t)
	first, second := world.journal.repoId, evsTestId("other repo")
	other, err := newIndexJournal(world.cache.instance.Store(&world.cache.networkId), second, world.settings, world.format)
	if err != nil {
		t.Fatal(err)
	}
	host := &repoIndexHost{
		args: &repoIndexArgs{clock: RealClock{}, search: world.settings},
		wake: make(chan struct{}, 1), repos: map[Id]*repoIndexRepo{first: {journal: world.journal}, second: {journal: other}},
	}
	appendUnit := func(repoId Id, version uint64) error {
		return host.appendJournal(repoId, &indexJournalUnit{refId: world.content.refId, version: version, stripped: true})
	}
	for i := range 64 {
		if err := appendUnit(first, uint64(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	paused := &testPausedJournal{SidecarStore: world.journal.store, entered: make(chan struct{}), release: make(chan struct{})}
	world.journal.store = paused
	release := sync.OnceFunc(func() { close(paused.release) })
	defer release()
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() { firstDone <- appendUnit(first, 65) }()
	select {
	case <-paused.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first writer did not enter its store")
	}
	start := time.Now()
	go func() { secondDone <- appendUnit(second, 1) }()
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("other repository committed in %v during the blocked append", time.Since(start))
	case <-time.After(10 * time.Second):
		t.Fatal("a different repository waited on this journal")
	}
	release()
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if host.nextOf(first, false).IsZero() || host.nextOf(second, false).IsZero() {
		t.Fatal("a committed push was not scheduled")
	}
}
