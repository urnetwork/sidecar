// The pins and read records on their network's log (DESIGN-COMPUTE §53.2, A3; §53.7): a read that finds the head where
// its pin is writes nothing, a change appends what it changes, the records go out in the order of their use without a
// sort, and what a caller was told of is there after any cut.

package sidecar

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// A pin store on a disk whose power can be cut, one repo and ref in it.
type testPinLog struct {
	t        *testing.T
	disk     *testDisk
	keyStore *fakeKeyStore
	settings *EvsSettings
	pins     *EvsPinStore
	repoId   Id
	refId    Id
	at       time.Time
}

func newTestPinLog(t *testing.T) *testPinLog {
	t.Helper()
	disk, keyStore := newNetworkLogTestDisk(t)
	self := &testPinLog{t: t, disk: disk, keyStore: keyStore, settings: DefaultEvsSettings(), repoId: NewId(), refId: NewId(),
		at: time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)}
	self.open()
	return self
}

// A new process's store over the disk.
func (self *testPinLog) open() {
	self.t.Helper()
	self.pins = NewEvsPinStore(storeOf(self.t, openNetworkLogTestInstance(self.t, self.disk, self.keyStore), testNetworkId, "evs"), self.settings)
}

func (self *testPinLog) chain(version uint64) [sha256.Size]byte {
	return sha256.Sum256([]byte(fmt.Sprint("the synthetic history at ", version)))
}

// A read of path that found the head at version, a second after the one before.
func (self *testPinLog) read(path string, version uint64) error {
	self.at = self.at.Add(time.Second)
	chain := self.chain(version)
	if err := self.pins.Raise(&EvsPin{RepoId: self.repoId, RefId: self.refId, Version: version, Chain: chain, PinnedAt: self.at}); err != nil {
		return err
	}
	return self.pins.RaiseReadRecords(self.repoId, []*EvsReadRecord{{
		RefId: self.refId, Path: path, EntryVersion: version, CommitVersion: version, PinVersion: version, PinChain: &chain, UsedAt: self.at,
	}})
}

// The paths whose records are held.
func (self *testPinLog) paths(candidates []string) []string {
	self.t.Helper()
	held := []string{}
	for _, path := range candidates {
		if _, ok, err := self.pins.ReadRecord(self.repoId, self.refId, path); err != nil {
			self.t.Fatal(err)
		} else if ok {
			held = append(held, path)
		}
	}
	return held
}

// A read again at the same head makes no step at the disk, though it is the one used last from then on: its time goes
// with the record's next change. A new head writes the pin and the record in a sync each.
func TestEvsPinReadOfTheSameHeadWritesNothing(t *testing.T) {
	world := newTestPinLog(t)
	if err := world.read("notes.md", 1); err != nil {
		t.Fatal(err)
	}
	steps := world.disk.steps
	for range 10 {
		if err := world.read("notes.md", 1); err != nil {
			t.Fatal(err)
		}
	}
	if made := world.disk.steps - steps; made != 0 {
		t.Errorf("ten reads of the same head made %d steps at the disk", made)
	}
	if record, ok, err := world.pins.ReadRecord(world.repoId, world.refId, "notes.md"); err != nil || !ok || !record.UsedAt.Equal(world.at) {
		t.Errorf("the record was last used at %v, want %v: %v", record.UsedAt, world.at, err)
	}
	syncs := world.disk.syncCount()
	if err := world.read("notes.md", 2); err != nil {
		t.Fatal(err)
	}
	if made := world.disk.syncCount() - syncs; made != 2 {
		t.Errorf("a read of a new head made %d syncs", made)
	}
	world.disk.reboot(testDiskCutAll)
	world.open()
	record, ok, err := world.pins.ReadRecord(world.repoId, world.refId, "notes.md")
	if err != nil || !ok || record.EntryVersion != 2 || !record.UsedAt.Equal(world.at) {
		t.Errorf("after a restart: %+v, %v", record, err)
	}
}

// Past the bound the least recently used record goes, a read that wrote nothing counting as a use, and the order is
// read back at a start.
func TestEvsPinRecordsGoInTheOrderOfTheirUse(t *testing.T) {
	world := newTestPinLog(t)
	world.settings.HeadReadRecordCount = 3
	paths := []string{"a", "b", "c", "d", "e"}
	for _, path := range paths[:3] {
		if err := world.read(path, 1); err != nil {
			t.Fatal(err)
		}
	}
	// a is used again, so b is the first to go
	for _, path := range []string{"a", "d"} {
		if err := world.read(path, 1); err != nil {
			t.Fatal(err)
		}
	}
	if held, want := world.paths(paths), []string{"a", "c", "d"}; !slices.Equal(held, want) {
		t.Errorf("held %q, want %q", held, want)
	}
	world.disk.reboot(testDiskCutAll)
	world.open()
	if held, want := world.paths(paths), []string{"a", "c", "d"}; !slices.Equal(held, want) {
		t.Errorf("after a restart held %q, want %q", held, want)
	}
	if err := world.read("e", 1); err != nil {
		t.Fatal(err)
	}
	if held := world.paths(paths); len(held) != 3 || !slices.Contains(held, "d") || !slices.Contains(held, "e") {
		t.Errorf("after a read past the bound held %q", held)
	}
}

// Reads at once share syncs: with one held, every other's change is appended and one more covers them.
func TestEvsPinReadsShareASync(t *testing.T) {
	world := newTestPinLog(t)
	if err := world.read("first", 1); err != nil {
		t.Fatal(err)
	}
	const readCount = 40
	appended := 0
	allAppended := make(chan struct{})
	world.disk.stateLock.Lock()
	world.disk.onAppended = func() {
		world.disk.stateLock.Lock()
		defer world.disk.stateLock.Unlock()
		if appended += 1; appended == readCount {
			close(allAppended)
		}
	}
	world.disk.onAppendSync = func() { <-allAppended }
	world.disk.stateLock.Unlock()
	syncs := world.disk.syncCount()
	chain := world.chain(1)
	var reads sync.WaitGroup
	for i := range readCount {
		reads.Go(func() {
			if err := world.pins.RaiseReadRecords(world.repoId, []*EvsReadRecord{{
				RefId: world.refId, Path: fmt.Sprint(i), EntryVersion: 1, CommitVersion: 1, PinVersion: 1, PinChain: &chain, UsedAt: world.at,
			}}); err != nil {
				t.Error(err)
			}
		})
	}
	reads.Wait()
	if made := world.disk.syncCount() - syncs; 2 < made {
		t.Errorf("%d reads made %d syncs", readCount, made)
	}
}

// A pin another call raised is no one's answer before it is durable: Pin waits for its sync, what reads memory alone
// gets the pin before it, and a sync that fails takes the raise back.
func TestEvsPinIsNotToldBeforeItIsDurable(t *testing.T) {
	world := newTestPinLog(t)
	if err := world.read("notes.md", 1); err != nil {
		t.Fatal(err)
	}
	syncing, release := make(chan struct{}), make(chan struct{})
	world.disk.stateLock.Lock()
	world.disk.onAppendSync = sync.OnceFunc(func() {
		close(syncing)
		<-release
	})
	// the append, then the sync, which fails
	world.disk.faultAt = world.disk.steps + 2
	world.disk.stateLock.Unlock()
	raised := make(chan error, 1)
	go func() {
		raised <- world.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: world.refId, Version: 2, Chain: world.chain(2), PinnedAt: world.at})
	}()
	<-syncing
	if pins := world.pins.loadedPins(); len(pins) != 1 || pins[0].Version != 1 {
		t.Errorf("memory alone tells %d pins, the first at %d", len(pins), pins[0].Version)
	}
	told := make(chan uint64, 1)
	go func() {
		pin, _, err := world.pins.Pin(world.repoId, world.refId)
		if err != nil {
			t.Error(err)
			told <- 0
			return
		}
		told <- pin.Version
	}()
	close(release)
	if err := <-raised; err == nil {
		t.Error("a raise whose sync failed was answered")
	}
	if version := <-told; version != 1 {
		t.Errorf("told of a pin at %d, whose sync failed", version)
	}
	if err := world.read("notes.md", 2); err != nil {
		t.Errorf("the raise again: %v", err)
	}
}

// MANY-2 for the pins: the power cut at every step of reads, an eviction, a fold and a repo's Forget. After the restart
// the pin and the records are at or past what their callers were told, and never fork.
func TestEvsPinLogSurvivesACutAtEveryStep(t *testing.T) {
	enrolled := newTestPinLog(t)
	run := func(disk *testDisk, dieAfter int) (*testPinLog, uint64) {
		world := *enrolled
		world.disk = disk
		settings := *enrolled.settings
		settings.HeadReadRecordCount = 2
		world.settings = &settings
		world.open()
		if dieAfter != 0 {
			disk.dieAt = disk.steps + dieAfter
		}
		told := uint64(0)
		for version := uint64(1); version <= 5; version += 1 {
			if version == 4 && world.pins.fold() != nil {
				return &world, told
			}
			if world.read(fmt.Sprint(version%3), version) != nil {
				return &world, told
			}
			told = version
		}
		return &world, told
	}
	whole := enrolled.disk.clone()
	before := whole.steps
	run(whole, 0)
	steps := whole.steps - before
	for dieAfter := 1; dieAfter <= steps; dieAfter += 1 {
		disk := enrolled.disk.clone()
		world, told := run(disk, dieAfter)
		for _, cut := range testDiskCuts {
			restarted := disk.clone()
			restarted.reboot(cut)
			world.disk = restarted
			world.open()
			pin, ok, err := world.pins.Pin(world.repoId, world.refId)
			if err != nil {
				t.Fatalf("died after %d steps, cut %d: %v", dieAfter, cut, err)
			}
			if told != 0 && !ok || ok && (pin.Version < told || told+1 < pin.Version || pin.Chain != world.chain(pin.Version)) {
				t.Fatalf("died after %d steps, cut %d: the pin is %+v, its caller told %d", dieAfter, cut, pin, told)
			}
			if told == 0 {
				continue
			}
			record, ok, err := world.pins.ReadRecord(world.repoId, world.refId, fmt.Sprint(told%3))
			if err != nil || !ok || record.EntryVersion < told {
				t.Fatalf("died after %d steps, cut %d: the record told at %d is %+v, %v", dieAfter, cut, told, record, err)
			}
		}
	}
}

// A repo forgotten leaves nothing of it: not in memory, not in the files, not in the log's segments, through a cut.
func TestEvsPinForgetLeavesNoSegment(t *testing.T) {
	world := newTestPinLog(t)
	if err := world.read("notes.md", 1); err != nil {
		t.Fatal(err)
	}
	if world.disk.logByteCount() == 0 {
		t.Fatal("the read is not in the log")
	}
	if err := world.pins.Forget(world.repoId); err != nil {
		t.Fatal(err)
	}
	if count := world.disk.logByteCount(); count != 0 {
		t.Errorf("%d bytes of the log are left", count)
	}
	world.disk.reboot(testDiskCutAll)
	world.open()
	if _, ok, err := world.pins.Pin(world.repoId, world.refId); ok || err != nil {
		t.Errorf("a forgotten repo's pin: %t, %v", ok, err)
	}
	for path := range world.disk.files {
		if slices.Contains([]string{"evs/pins/" + world.repoId.String(), "evs/reads/" + world.repoId.String()}, pathOfNetwork(path)) {
			t.Errorf("%s is left", path)
		}
	}
}
