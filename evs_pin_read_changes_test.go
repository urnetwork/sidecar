package sidecar

// The pins' read records kept as changes beside their whole file (state_document.go), and evicted past the bound.

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

var errEvsPinTestCommit = errors.New("the commit's answer was lost")

// A store with no log that answers the next lostCount commits with an error though they stand.
type evsPinCommitStore struct {
	SidecarStore
	lostCount int
}

// A writer that loses a commit's answer after the bytes are in while the store has any to lose.
type evsPinCommitWriter struct {
	SidecarStoreWriter
	store *evsPinCommitStore
}

// A writer whose commit's answer may be lost.
func (self *evsPinCommitStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &evsPinCommitWriter{SidecarStoreWriter: writer, store: self}, nil
}

// Commits, and loses the answer while the store has any to lose.
func (self *evsPinCommitWriter) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	if 0 < self.store.lostCount {
		self.store.lostCount -= 1
		return errEvsPinTestCommit
	}
	return nil
}

// A pin store of one repo's records, and what another process would read of them from its files.
type evsPinReadWorld struct {
	t      *testing.T
	store  SidecarStore
	pins   *EvsPinStore
	repoId Id
	refId  Id
	at     time.Time
}

// That pin store over store, empty, one repo and ref to read.
func newEvsPinReadWorld(t *testing.T, store SidecarStore, settings *EvsSettings) *evsPinReadWorld {
	t.Helper()
	return &evsPinReadWorld{
		t: t, store: store, pins: NewEvsPinStore(store, settings), repoId: evsTestId("repo"), refId: evsTestId("ref"),
		at: time.Date(2026, time.November, 8, 0, 0, 0, 0, time.UTC),
	}
}

// One over a network's log, which keeps changes beside a whole file, and the log's instance.
func newEvsPinReadLogWorld(t *testing.T) (*evsPinReadWorld, *SidecarInstance) {
	t.Helper()
	disk, keyStore := newNetworkLogTestDisk(t)
	instance := openNetworkLogTestInstance(t, disk, keyStore)
	return newEvsPinReadWorld(t, storeOf(t, instance, testNetworkId, evsComponentName), DefaultEvsSettings()), instance
}

// One over a store in memory alone, which has no log, and its instance.
func newEvsPinReadMemoryWorld(t *testing.T) (*evsPinReadWorld, *SidecarInstance) {
	t.Helper()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), NewSidecarMemoryKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	if SidecarStoreIsAtomic(store) {
		t.Fatal("a store in memory has a log")
	}
	return newEvsPinReadWorld(t, store, DefaultEvsSettings()), instance
}

// How many files hold the read records: the whole one and its changes.
func (self *evsPinReadWorld) fileCount() int {
	self.t.Helper()
	entries, err := self.store.List(evsReadDirectory)
	if err != nil {
		self.t.Fatal(err)
	}
	return len(entries)
}

// Raises path's read record, a second after the one before.
func (self *evsPinReadWorld) raise(path string, entryVersion uint64) error {
	self.at = self.at.Add(time.Second)
	return self.pins.RaiseReadRecords(self.repoId, []*EvsReadRecord{{
		RefId: self.refId, Path: path, EntryVersion: entryVersion, PinVersion: entryVersion, UsedAt: self.at,
	}})
}

// Each path's entry version as a store holds it.
func (self *evsPinReadWorld) held(pins *EvsPinStore) map[string]uint64 {
	self.t.Helper()
	if err := pins.load(); err != nil {
		self.t.Fatal(err)
	}
	pins.stateLock.Lock()
	defer pins.stateLock.Unlock()
	pathVersions := map[string]uint64{}
	for key, record := range pins.repoWithLock(self.repoId).reads {
		pathVersions[key.path] = record.EntryVersion
	}
	return pathVersions
}

// Checks that the store and a process started on its files now both hold want.
func (self *evsPinReadWorld) check(step string, want map[string]uint64) {
	self.t.Helper()
	restarted := NewEvsPinStore(self.store, self.pins.settings)
	for name, pins := range map[string]*EvsPinStore{"the store": self.pins, "after a restart": restarted} {
		if held := self.held(pins); !maps.Equal(held, want) {
			self.t.Errorf("%s, %s: %v, not %v", step, name, held, want)
		}
	}
}

// A read's record goes beside the whole file until there are DocumentChangeCount changes, and a restart at any point
// finds them all, a path raised twice at its newer version.
func TestEvsReadRecordsRaisedBesideTheWholeFile(t *testing.T) {
	testEvsReadRecordsRaisedBesideTheWholeFile(t, newEvsPinReadLogWorld)
}

// So it is in memory alone, where a Go app's run and an ephemeral sidecar keep it: with the whole file written at each
// read, the first look at a folder of 10,000 files took minutes (WASM-15).
func TestEvsReadRecordsRaisedBesideTheWholeFileInMemory(t *testing.T) {
	testEvsReadRecordsRaisedBesideTheWholeFile(t, newEvsPinReadMemoryWorld)
}

func testEvsReadRecordsRaisedBesideTheWholeFile(t *testing.T, newWorld func(t *testing.T) (*evsPinReadWorld, *SidecarInstance)) {
	t.Helper()
	world, instance := newWorld(t)
	instance.settings.DocumentChangeCount = 4
	want := map[string]uint64{}
	for index := range 11 {
		path := fmt.Sprintf("mail/%02d", index)
		want[path] = uint64(index + 1)
		if err := world.raise(path, want[path]); err != nil {
			t.Fatal(err)
		}
		world.check(path, want)
		// the first, the sixth and the eleventh write all
		if count := world.fileCount(); count != 1+index%5 {
			t.Errorf("%s: %d files hold the read records", path, count)
		}
	}
	for _, version := range []uint64{20, 21} {
		want["mail/03"] = version
		if err := world.raise("mail/03", version); err != nil {
			t.Fatal(err)
		}
		world.check("mail/03 again", want)
	}

	instance.settings.DocumentChangeCount = 0
	// the changes left from before hold mail/03 at its older versions, and are not laid over what is written after them
	for _, path := range []string{"mail/04", "mail/03"} {
		want[path] = 30
		if err := world.raise(path, 30); err != nil {
			t.Fatal(err)
		}
		world.check("with no change kept, "+path, want)
		if count := world.fileCount(); count != 1 {
			t.Errorf("with no change kept, %s: %d files hold the read records", path, count)
		}
	}
}

// A record that a drop took stays gone after a restart, also where the drop leaves the very file the changes were over,
// and a forgotten repo leaves no file.
func TestEvsReadRecordsDroppedOutOfTheChanges(t *testing.T) {
	world, _ := newEvsPinReadLogWorld(t)
	for path, version := range map[string]uint64{"kept": 1} {
		if err := world.raise(path, version); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := world.raise("dropped", 2); err != nil {
			t.Fatal(err)
		}
		world.check("raised", map[string]uint64{"kept": 1, "dropped": 2})
		if err := world.pins.DropReadRecords(world.repoId, []*EvsReadRecord{{RefId: world.refId, Path: "dropped", EntryVersion: 2, PinVersion: 2}}); err != nil {
			t.Fatal(err)
		}
		world.check("dropped", map[string]uint64{"kept": 1})
	}
	if err := world.raise("last", 3); err != nil {
		t.Fatal(err)
	}
	if err := world.pins.Forget(world.repoId); err != nil {
		t.Fatal(err)
	}
	world.check("forgotten", map[string]uint64{})
	if count := world.fileCount(); count != 0 {
		t.Errorf("%d files of read records are kept", count)
	}
}

// After a write whose outcome is unknown the next raise stands on its own, whatever that write left.
func TestEvsReadRecordsAfterAnUnknownWrite(t *testing.T) {
	store := &evsPinCommitStore{SidecarStore: newEvsTestStore(t)}
	world := newEvsPinReadWorld(t, store, DefaultEvsSettings())
	want := map[string]uint64{}
	for index := range 9 {
		path := fmt.Sprintf("mail/%02d", index)
		store.lostCount = 1
		if err := world.raise(path, 1); !errors.Is(err, errEvsPinTestCommit) {
			t.Fatalf("%s: %v", path, err)
		}
		if err := world.raise(path, 1); err != nil {
			t.Fatal(err)
		}
		want[path] = 1
		world.check(path, want)
	}
}

// The records one read raises past the bound take out as many, the least recently used, and no more.
func TestEvsReadRecordsEvictedSeveralAtOnce(t *testing.T) {
	for _, each := range []struct {
		recordCount, raiseCount, atOnceCount int
		first                                int
	}{
		{recordCount: 32, raiseCount: 32, atOnceCount: 0, first: 0},
		{recordCount: 32, raiseCount: 32, atOnceCount: 1, first: 1},
		{recordCount: 32, raiseCount: 32, atOnceCount: 3, first: 3},
		{recordCount: 32, raiseCount: 30, atOnceCount: 3, first: 1},
		{recordCount: 8, raiseCount: 0, atOnceCount: 11, first: 3},
	} {
		settings := DefaultEvsSettings()
		settings.HeadReadRecordCount = each.recordCount
		world := newEvsPinReadWorld(t, newEvsTestStore(t), settings)
		for index := range each.raiseCount {
			if err := world.raise(fmt.Sprintf("mail/%02d", index), 1); err != nil {
				t.Fatal(err)
			}
		}
		records := []*EvsReadRecord{}
		for index := range each.atOnceCount {
			records = append(records, &EvsReadRecord{RefId: world.refId, Path: fmt.Sprintf("mail/%02d", each.raiseCount+index),
				EntryVersion: 1, PinVersion: 1, UsedAt: world.at.Add(time.Second)})
		}
		if err := world.pins.RaiseReadRecords(world.repoId, records); err != nil {
			t.Fatal(err)
		}
		paths := slices.Sorted(maps.Keys(world.held(world.pins)))
		if len(paths) != each.recordCount || paths[0] != fmt.Sprintf("mail/%02d", each.first) {
			t.Errorf("%+v: holds %d from %s", each, len(paths), paths[0])
		}
	}
}
