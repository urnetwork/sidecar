package sidecar

// The pins' read records kept beside their whole file (evs_pin_read_changes.go).

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

var errEvsPinTestCommit = errors.New("the commit's answer was lost")

// A store that counts the commits of each directory's files, and answers the next lostCount of them with an error
// though they stand.
type evsPinCommitStore struct {
	SidecarStore
	directoryCommits map[string]int
	lostCount        int
}

// A writer that counts its directory's commits, and loses a commit's answer after the bytes are in while the store has
// any to lose.
type evsPinCommitWriter struct {
	SidecarStoreWriter
	store     *evsPinCommitStore
	directory string
}

// A writer that counts its commit under the name's first directory.
func (self *evsPinCommitStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	directory, _, _ := strings.Cut(name, "/")
	return &evsPinCommitWriter{SidecarStoreWriter: writer, store: self, directory: directory}, nil
}

// Commits, counts it, and loses the answer while the store has any to lose.
func (self *evsPinCommitWriter) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	self.store.directoryCommits[self.directory] += 1
	if 0 < self.store.lostCount {
		self.store.lostCount -= 1
		return errEvsPinTestCommit
	}
	return nil
}

// A pin store of one repo's records, and what another process would read of them from its files.
type evsPinReadWorld struct {
	t      *testing.T
	store  *evsPinCommitStore
	pins   *EvsPinStore
	repoId Id
	refId  Id
	at     time.Time
}

// That pin store, empty, one repo and ref to read.
func newEvsPinReadWorld(t *testing.T, settings *EvsSettings) *evsPinReadWorld {
	t.Helper()
	store := &evsPinCommitStore{SidecarStore: newEvsTestStore(t), directoryCommits: map[string]int{}}
	return &evsPinReadWorld{
		t: t, store: store, pins: NewEvsPinStore(store, settings), repoId: evsTestId("repo"), refId: evsTestId("ref"),
		at: time.Date(2026, time.November, 8, 0, 0, 0, 0, time.UTC),
	}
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
	restarted.evsPinAuthority = newEvsPinAuthority()
	restarted.bound.Store(true)
	for name, pins := range map[string]*EvsPinStore{"the store": self.pins, "after a restart": restarted} {
		if held := self.held(pins); !maps.Equal(held, want) {
			self.t.Errorf("%s, %s: %v, not %v", step, name, held, want)
		}
	}
}

// A read's record goes beside the whole file until there are HeadReadChangeCount of them, and a restart at any point
// finds them all, a path raised twice at its newer version.
func TestEvsReadRecordsRaisedBesideTheWholeFile(t *testing.T) {
	settings := DefaultEvsSettings()
	settings.HeadReadChangeCount = 4
	world := newEvsPinReadWorld(t, settings)
	want := map[string]uint64{}
	for index := range 11 {
		path := fmt.Sprintf("mail/%02d", index)
		want[path] = uint64(index + 1)
		if err := world.raise(path, want[path]); err != nil {
			t.Fatal(err)
		}
		world.check(path, want)
	}
	// the first, the sixth and the eleventh write all
	if whole, changes := world.store.directoryCommits["reads"], world.store.directoryCommits["read-changes"]; whole != 3 || changes != 8 {
		t.Errorf("%d writes of all the records and %d of the changes", whole, changes)
	}
	for _, version := range []uint64{20, 21} {
		want["mail/03"] = version
		if err := world.raise("mail/03", version); err != nil {
			t.Fatal(err)
		}
		world.check("mail/03 again", want)
	}

	settings.HeadReadChangeCount = 0
	before := world.store.directoryCommits["read-changes"]
	// the change file left from before holds mail/03 at its older version, and is not laid over what is written after it
	for _, path := range []string{"mail/04", "mail/03"} {
		want[path] = 30
		if err := world.raise(path, 30); err != nil {
			t.Fatal(err)
		}
		world.check("with no change file, "+path, want)
	}
	if changes := world.store.directoryCommits["read-changes"]; changes != before {
		t.Errorf("%d writes of the changes with none kept", changes-before)
	}
}

// A record that a drop took stays gone after a restart, also where the drop leaves the very file the changes were over,
// and a forgotten repo leaves neither file.
func TestEvsReadRecordsDroppedOutOfTheChanges(t *testing.T) {
	world := newEvsPinReadWorld(t, DefaultEvsSettings())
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
	for _, directory := range []string{evsReadDirectory, evsReadChangeDirectory} {
		if entries, err := world.store.List(directory); err != nil || len(entries) != 0 {
			t.Errorf("%s keeps %v, %v", directory, entries, err)
		}
	}
}

// After a write whose outcome is unknown the next raise stands on its own, whichever file that write left.
func TestEvsReadRecordsAfterAnUnknownWrite(t *testing.T) {
	settings := DefaultEvsSettings()
	settings.HeadReadChangeCount = 2
	world := newEvsPinReadWorld(t, settings)
	want := map[string]uint64{}
	for index := range 9 {
		path := fmt.Sprintf("mail/%02d", index)
		world.store.lostCount = 1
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

// An eviction makes room for the next reads' records too, the least recently used gone, and a small bound evicts the
// excess alone.
func TestEvsReadRecordsEvictedSeveralAtOnce(t *testing.T) {
	for _, each := range []struct {
		recordCount, evictCount, raiseCount int
		first, count                        int
	}{
		{recordCount: 32, evictCount: 1024, raiseCount: 32, first: 0, count: 32},
		{recordCount: 32, evictCount: 1024, raiseCount: 33, first: 3, count: 30},
		{recordCount: 32, evictCount: 1, raiseCount: 33, first: 2, count: 31},
		{recordCount: 32, evictCount: 0, raiseCount: 33, first: 1, count: 32},
		{recordCount: 8, evictCount: 1024, raiseCount: 9, first: 1, count: 8},
	} {
		settings := DefaultEvsSettings()
		settings.HeadReadRecordCount, settings.HeadReadEvictCount = each.recordCount, each.evictCount
		world := newEvsPinReadWorld(t, settings)
		for index := range each.raiseCount {
			if err := world.raise(fmt.Sprintf("mail/%02d", index), 1); err != nil {
				t.Fatal(err)
			}
		}
		paths := slices.Sorted(maps.Keys(world.held(world.pins)))
		if len(paths) != each.count || paths[0] != fmt.Sprintf("mail/%02d", each.first) {
			t.Errorf("%+v: holds %d from %s", each, len(paths), paths[0])
		}
	}
}
