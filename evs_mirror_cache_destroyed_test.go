//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// What the cache of a device that is not its store's holder lets go of once an ERASE or a DROP destroyed content
// (evs_mirror_cache_destroyed.go). Synthetic values only.

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A reader whose store another device holds, and that holder.
type evsCacheDestroyedTest struct {
	t      *testing.T
	world  *evsTestWorld
	holder *storageCurrentRemoteTestHolder
	device *Sidecar
	reader *evsTestClient
	handle *StorageStoreHandle
}

// The world behind handler, the world itself for nil.
func newEvsCacheDestroyedTest(t *testing.T, world *evsTestWorld, handler http.Handler) *evsCacheDestroyedTest {
	t.Helper()
	if handler == nil {
		handler = world
	}
	holder := newStorageCurrentRemoteTestHolder(t, handler)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	return &evsCacheDestroyedTest{t: t, world: world, holder: holder, device: device, reader: reader,
		handle: storageCurrentRemoteTestUse(t, reader, device)}
}

func (self *evsCacheDestroyedTest) read(client *EvsClient, path string) ([]byte, error) {
	out := &bytes.Buffer{}
	_, err := client.Repo(self.world.repoId).ReadHead(self.t.Context(), &EvsReadArgs{Path: path, NoWait: true}, out)
	return out.Bytes(), err
}

func (self *evsCacheDestroyedTest) expect(client *EvsClient, path string, content []byte) {
	self.t.Helper()
	if got, err := self.read(client, path); err != nil || !bytes.Equal(got, content) {
		self.t.Fatalf("%s: %d bytes, %v", path, len(got), err)
	}
}

// path answers for the holder alone, with nothing of its content.
func (self *evsCacheDestroyedTest) expectWithheld(client *EvsClient, path string) {
	self.t.Helper()
	got, err := self.read(client, path)
	evsReadOfflineTestRequireOffline(self.t, path, err, self.holder)
	if len(got) != 0 {
		self.t.Fatalf("%s: %d bytes shown", path, len(got))
	}
}

func (self *evsCacheDestroyedTest) goAway() {
	self.holder.goAway()
	storageCurrentRemoteTestCloseIdle(self.handle)
}

func (self *evsCacheDestroyedTest) comeBack() {
	self.t.Helper()
	self.holder.comeBack()
	if err := self.device.RetryStoreHolder(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The files the repo's cache holds under prefix, those of one kind in its index too.
func (self *evsCacheDestroyedTest) files(prefix string) []string {
	self.t.Helper()
	cache := self.reader.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	store, err := cache.repoStore(self.world.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	entries, err := store.List(prefix)
	if err != nil {
		self.t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	indexed := 0
	for page := range cache.pages {
		pageEntries, err := cache.readPage(page)
		if err != nil {
			self.t.Fatal(err)
		}
		for _, entry := range pageEntries {
			if entry.repoId == self.world.repoId && strings.HasPrefix(entry.name, prefix) {
				indexed += 1
			}
		}
	}
	if prefix != "" && indexed != len(names) {
		self.t.Fatalf("%s: %d files, %d in the index", prefix, len(names), indexed)
	}
	return names
}

// The names the cache's index holds of the repo.
func (self *evsCacheDestroyedTest) indexed() []string {
	self.t.Helper()
	cache := self.reader.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	names := []string{}
	for page := range cache.pages {
		entries, err := cache.readPage(page)
		if err != nil {
			self.t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.repoId == self.world.repoId {
				names = append(names, entry.name)
			}
		}
	}
	return names
}

// The files that a version of path the cache holds names, an inline record's among them.
func (self *evsCacheDestroyedTest) filesOf(path string, version uint64) []string {
	self.t.Helper()
	cache := self.reader.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	cached, _, err := cache.versionWithLock(self.world.repoId, self.world.refId, path, version)
	if err != nil || cached == nil || len(cached.objects) == 0 {
		self.t.Fatalf("version %d of %s in the cache: %+v, %v", version, path, cached, err)
	}
	return cached.objects
}

// The verified head of the erasure ref at version, as a read that verified its ERASE pins it.
func (self *evsCacheDestroyedTest) erase(version uint64) error {
	return self.reader.client.verifier.Pin(&EvsVerifiedHead{
		RepoId: self.world.repoId, RefId: EvsErasureRefId(self.world.repoId), Version: version, Chain: [32]byte{byte(version)},
	})
}

// The ERASEs of keys the erasure ref holds after version after, as a read of the ref verified them.
func (self *evsCacheDestroyedTest) readErased(after uint64, slotIds ...Id) {
	erasures := []*EvsErasure{}
	for index, slotId := range slotIds {
		erasures = append(erasures, &EvsErasure{Version: after + uint64(index) + 1, ErasureId: evsTestId("an erasure"), Keys: []*EvsErasedKey{{SlotId: slotId}}})
	}
	version := after + uint64(len(slotIds))
	ask, err := self.reader.client.pins.ask(self.world.repoId, EvsErasureRefId(self.world.repoId))
	if err != nil {
		self.t.Fatal(err)
	}
	head := &EvsVerifiedHead{
		RepoId: self.world.repoId, RefId: EvsErasureRefId(self.world.repoId), Version: version, Chain: [32]byte{byte(version)},
		FromVersion: after, ask: ask, fromChain: [32]byte{byte(after)},
	}
	evsErasuresCache(self.reader.client.Repo(self.world.repoId))(head, after, erasures)
}

// The key an ERASE destroyed leaves the slot copy a device's cache holds, and another file's stays; a read that began
// before the ERASE brings none back; and a device that learned of an ERASE nobody read asks for it at its next read.
func TestEvsCacheLetsErasedKeysGo(t *testing.T) {
	world := newEvsTestWorld(t)
	slotIds := []Id{evsTestId("the erased file's slot"), evsTestId("the other file's slot")}
	world.push(&evsTestChange{path: "erased.txt", content: []byte("keyed in a slot"), segment: true, slotId: &slotIds[0]})
	world.push(&evsTestChange{path: "other.txt", content: []byte("keyed in another"), segment: true, slotId: &slotIds[1]})
	erasureRefId := EvsErasureRefId(world.repoId)
	var asked atomic.Int64
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if bytes.Equal(read.GetRefId(), erasureRefId.Bytes()) {
			asked.Add(1)
		}
	}
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	test.expect(client, "erased.txt", []byte("keyed in a slot"))
	test.expect(client, "other.txt", []byte("keyed in another"))
	if slots := test.files(evsCacheSlotDirectory); len(slots) != 2 || asked.Load() != 0 {
		t.Fatalf("the slot copies the reads kept: %v, the erasure ref asked for %d times", slots, asked.Load())
	}
	if err := test.erase(1); err != nil {
		t.Fatal(err)
	}
	test.expect(client, "other.txt", []byte("keyed in another"))
	if asked.Load() == 0 {
		t.Fatal("a read past an ERASE nobody read did not ask for it")
	}
	test.readErased(0, slotIds[0])
	left := []string{evsCacheSlotName(slotIds[1].Bytes())}
	if slots := test.files(evsCacheSlotDirectory); !slices.Equal(slots, left) {
		t.Fatalf("the slot copies past the ERASE: %v", slots)
	}
	before := asked.Load()
	test.reader.clock.advance(client.settings.QueueRetryInterval)
	test.expect(client, "other.txt", []byte("keyed in another"))
	if asked.Load() != before {
		t.Fatal("a read asked again for an ERASE that is applied")
	}

	out := &bytes.Buffer{}
	writer := evsReadOfflineTestWriter(func(p []byte) (int, error) {
		if err := test.erase(2); err != nil {
			return 0, err
		}
		return out.Write(p)
	})
	if _, err := client.Repo(world.repoId).ReadHead(t.Context(), &EvsReadArgs{Path: "erased.txt"}, writer); err != nil || out.String() != "keyed in a slot" {
		t.Fatalf("a read an ERASE overtook: %q, %v", out.String(), err)
	}
	if slots := test.files(evsCacheSlotDirectory); !slices.Equal(slots, left) {
		t.Fatalf("the slot copies after a read an ERASE overtook: %v", slots)
	}
	runtime.KeepAlive(test.device)
}

// A device that applied two ERASEs, and whose store then came back from an export that held neither.
func newEvsCacheErasedThenImportedTest(t *testing.T, slotIds []Id) *evsCacheDestroyedTest {
	t.Helper()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "erased.txt", content: []byte("keyed in a slot"), segment: true, slotId: &slotIds[0]})
	world.push(&evsTestChange{path: "other.txt", content: []byte("keyed in another"), segment: true, slotId: &slotIds[1]})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	test.expect(client, "erased.txt", []byte("keyed in a slot"))
	test.expect(client, "other.txt", []byte("keyed in another"))
	if err := test.erase(2); err != nil {
		t.Fatal(err)
	}
	test.readErased(0, slotIds[0], evsTestId("a slot this device never read"))
	if slots := test.files(evsCacheSlotDirectory); !slices.Equal(slots, []string{evsCacheSlotName(slotIds[1].Bytes())}) {
		t.Fatalf("the slot copies past the ERASEs: %v", slots)
	}
	test.expect(client, "other.txt", []byte("keyed in another"))
	erasureRefId := EvsErasureRefId(world.repoId)
	fell := &EvsPin{RepoId: world.repoId, RefId: erasureRefId, Chain: EvsChainStart(world.repoId, erasureRefId)}
	if err := client.pins.lowerByReseed(fell, evsTestId("the import").Bytes(), test.reader.clock.Now(), 1); err != nil {
		t.Fatal(err)
	}
	return test
}

// The store in use numbers its ERASEs from where the export ended, so one stands under a number this device applied before
// the import, and is applied all the same.
func TestEvsCacheLetsAKeyGoThatIsErasedAfterAnImport(t *testing.T) {
	slotIds := []Id{evsTestId("the erased file's slot"), evsTestId("the other file's slot")}
	test := newEvsCacheErasedThenImportedTest(t, slotIds)
	// the first of three is the other file's, and the ref is past where it stood before the import
	if err := test.erase(3); err != nil {
		t.Fatal(err)
	}
	test.readErased(0, slotIds[1], slotIds[0], evsTestId("a slot this device never read"))
	if slots := test.files(evsCacheSlotDirectory); len(slots) != 0 {
		t.Fatalf("the slot copies past the ERASE after the import: %v", slots)
	}
	runtime.KeepAlive(test.device)
}

// The ERASEs noted before an import do not make every read after it one that began before them: a file read since is there
// while the holder is away.
func TestEvsCacheKeepsWhatIsReadAfterAnImport(t *testing.T) {
	test := newEvsCacheErasedThenImportedTest(t, []Id{evsTestId("the erased file's slot"), evsTestId("the other file's slot")})
	client := test.reader.client
	test.expect(client, "other.txt", []byte("keyed in another"))
	test.goAway()
	test.expect(client, "other.txt", []byte("keyed in another"))
	runtime.KeepAlive(test.device)
}

// The erasure ref as ReadErasures hands it on, read from its first version, where it holds erasures alone, at versions 1
// on.
func (self *evsCacheDestroyedTest) readWhole(erasures ...*EvsErasure) {
	refId := EvsErasureRefId(self.world.repoId)
	ask, err := self.reader.client.pins.ask(self.world.repoId, refId)
	if err != nil {
		self.t.Fatal(err)
	}
	head := &EvsVerifiedHead{RepoId: self.world.repoId, RefId: refId, ask: ask, fromChain: EvsChainStart(self.world.repoId, refId)}
	for index, erasure := range erasures {
		head.Version, head.Chain = uint64(index)+1, [32]byte{byte(index + 1)}
		head.Statements = append(head.Statements, &EvsVerifiedStatement{Version: head.Version, Chain: head.Chain})
		erasure.Version, erasure.ErasureId = head.Version, evsTestId("an erasure")
	}
	evsErasuresCache(self.reader.client.Repo(self.world.repoId))(head, 0, erasures)
}

// The indexes of the keys the cache's copy of the slot holds, nil for no copy.
func (self *evsCacheDestroyedTest) slotKeys(slotId Id) []uint32 {
	self.t.Helper()
	store, err := self.reader.client.mirrorCache().repoStore(self.world.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	reader, err := store.Open(evsCacheSlotName(slotId.Bytes()))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		self.t.Fatal(err)
	}
	defer reader.Close()
	held, err := io.ReadAll(reader)
	if err != nil {
		self.t.Fatal(err)
	}
	slot, err := EvsDecodeSlotObject(held)
	if err != nil {
		self.t.Fatal(err)
	}
	keyIndexes := []uint32{}
	for _, key := range slot.GetKeys() {
		keyIndexes = append(keyIndexes, key.GetKeyIndex())
	}
	return keyIndexes
}

// A slot copy goes whole with one of its keys, and what was read with it. The next read of a file whose key stands takes
// the slot as the holder has it, without the erased key and with every other.
func TestEvsCacheTakesASlotCopysOtherKeysAnew(t *testing.T) {
	world := newEvsTestWorld(t)
	slotId := evsTestId("a slot of three keys")
	world.push(&evsTestChange{path: "a.txt", content: []byte("keyed in a slot"), segment: true, slotId: &slotId})
	slot, err := EvsDecodeSlotObject(world.slots[string(slotId.Bytes())])
	if err != nil {
		t.Fatal(err)
	}
	for _, keyIndex := range []uint32{1, 2} {
		key := proto.Clone(slot.GetKeys()[0]).(*protocol.EvsSlotKey)
		key.KeyIndex = keyIndex
		slot.Keys = append(slot.Keys, key)
	}
	held, err := EvsEncodeSlotObject(slot)
	if err != nil {
		t.Fatal(err)
	}
	world.slots[string(slotId.Bytes())] = held
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	test.expect(client, "a.txt", []byte("keyed in a slot"))
	if keys := test.slotKeys(slotId); !slices.Equal(keys, []uint32{0, 1, 2}) {
		t.Fatalf("the slot copy the read kept holds keys %v", keys)
	}
	left, removedCount, err := EvsSlotWithoutKeys(held, []uint32{1})
	if err != nil || removedCount != 1 {
		t.Fatalf("the holder took %d keys out of its slot: %v", removedCount, err)
	}
	world.slots[string(slotId.Bytes())] = left
	test.readWhole(&EvsErasure{Keys: []*EvsErasedKey{{SlotId: slotId, KeyIndex: 1}}})
	if keys, versions := test.slotKeys(slotId), test.files(evsCacheVersionDirectory); keys != nil || len(versions) != 0 {
		t.Fatalf("past the ERASE of its second key the cache holds the slot's keys %v and the versions %v", keys, versions)
	}
	test.expect(client, "a.txt", []byte("keyed in a slot"))
	if keys := test.slotKeys(slotId); !slices.Equal(keys, []uint32{0, 2}) {
		t.Fatalf("the slot copy read anew holds keys %v", keys)
	}
	runtime.KeepAlive(test.device)
}

// An ERASE that nothing shows was an admin's takes no copy, and holds back the record of how far the ERASEs are applied:
// one that counts beside it takes its own slot, no read asks for the ref again for the one that doesn't, and once that
// one counts, its slot goes too.
func TestEvsCacheKeepsWhatAnUncheckedEraseNames(t *testing.T) {
	world := newEvsTestWorld(t)
	slotIds := []Id{evsTestId("the slot nobody vouches for"), evsTestId("the erased file's slot"), evsTestId("the third slot")}
	paths := []string{"kept.txt", "erased.txt", "third.txt"}
	for i, path := range paths {
		world.push(&evsTestChange{path: path, content: []byte("the content of " + path), segment: true, slotId: &slotIds[i]})
	}
	erasureRefId := EvsErasureRefId(world.repoId)
	var asked atomic.Int64
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if bytes.Equal(read.GetRefId(), erasureRefId.Bytes()) {
			asked.Add(1)
		}
	}
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	for _, path := range paths {
		test.expect(client, path, []byte("the content of "+path))
	}
	erasures := func(unchecked ...bool) []*EvsErasure {
		made := []*EvsErasure{}
		for i, is := range unchecked {
			made = append(made, &EvsErasure{Unchecked: is, Keys: []*EvsErasedKey{{SlotId: slotIds[i]}}})
		}
		return made
	}
	expect := func(when string, applied *evsCacheErased, held ...bool) {
		t.Helper()
		for i, holds := range held {
			if keys := test.slotKeys(slotIds[i]); (keys != nil) != holds {
				t.Fatalf("%s: the cache holds the keys %v of %s's slot", when, keys, paths[i])
			}
		}
		through := client.mirrorCache().erasedThrough(world.repoId)
		if (through == nil) != (applied == nil) || through != nil && *through != *applied {
			t.Fatalf("%s: the ERASEs are applied through %+v, not %+v", when, through, applied)
		}
	}
	if err := test.erase(2); err != nil {
		t.Fatal(err)
	}
	test.readWhole(erasures(true, false)...)
	expect("with the first unchecked", nil, true, false, true)
	before := asked.Load()
	test.expect(client, "kept.txt", []byte("the content of kept.txt"))
	if asked.Load() != before {
		t.Fatal("a read asked again for an ERASE that counts for nothing")
	}
	test.readWhole(erasures(false, true)...)
	expect("with the second unchecked", &evsCacheErased{Version: 1, Chain: [32]byte{1}}, false, false, true)
	test.readWhole(erasures(false, false, false)...)
	expect("with all of them counted", &evsCacheErased{Version: 3, Chain: [32]byte{3}}, false, false, false)
	runtime.KeepAlive(test.device)
}

// A person drops a file's earlier versions, and a device that had read one learns of it as it reads another file: what it
// kept of the version goes, with a segment it wrote and never read back, while the other file and a write that still waits
// for the holder stay, and away from the holder the old version is not shown.
func TestEvsCacheLetsGoOfWhatADropLists(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	secret, beside := evsTestContent("secret", 300*1024), evsTestContent("beside", 300*1024)
	world.push(&evsTestChange{path: "a.txt", content: secret, segment: true}, &evsTestChange{path: "b.txt", content: beside, segment: true})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	test.expect(client, "a.txt", secret)
	test.expect(client, "b.txt", beside)
	writtenId, written := evsMirrorCacheTestSegment("written", 1000)
	evsMirrorCacheTestPut(t, test.reader, world.repoId, writtenId, written, 0)
	queuedId, queued := evsMirrorCacheTestSegment("queued", 1000)
	evsMirrorCacheTestPut(t, test.reader, world.repoId, queuedId, queued, EvsCachePinQueued)
	dropped, kept := test.filesOf("a.txt", 1), test.filesOf("b.txt", 1)

	world.drop("a.txt", "what stays")
	test.expect(client, "b.txt", beside)
	held := map[string]bool{}
	for _, name := range test.files("") {
		held[name] = true
	}
	for _, name := range append(dropped, evsCacheSegmentName(writtenId)) {
		if held[name] {
			t.Fatalf("%s is still in the cache", name)
		}
	}
	for _, name := range append(kept, evsCacheSegmentName(queuedId)) {
		if !held[name] {
			t.Fatalf("%s left the cache with the DROP", name)
		}
	}
	test.goAway()
	test.expectWithheld(client, "a.txt")
	test.expect(client, "b.txt", beside)
	runtime.KeepAlive(test.device)
}

// A device that has learned of a DROP and not yet read what it lists shows nothing it read before, a device started again
// included, until a read of the holder tells it.
func TestEvsCacheHoldsBackWhatADropMayList(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	secret, beside := evsTestContent("secret", 300*1024), evsTestContent("beside", 300*1024)
	world.push(&evsTestChange{path: "a.txt", content: secret, segment: true}, &evsTestChange{path: "b.txt", content: beside, segment: true})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	test.expect(client, "a.txt", secret)
	test.expect(client, "b.txt", beside)
	world.drop("a.txt", "what stays")
	if _, err := client.Repo(world.repoId).readHeadAlone(t.Context(), world.refId, true); err != nil {
		t.Fatal(err)
	}
	test.goAway()
	test.expectWithheld(client, "a.txt")
	test.expectWithheld(client, "b.txt")
	restarted, err := NewEvsClient(client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	restarted.EnableFormat2Reader()
	if err := restarted.SetStoreEndpoint(test.handle.Evs()); err != nil {
		t.Fatal(err)
	}
	test.expectWithheld(restarted, "a.txt")
	test.expectWithheld(restarted, "b.txt")
	test.comeBack()
	test.expect(restarted, "b.txt", beside)
	test.goAway()
	test.expect(restarted, "b.txt", beside)
	test.expectWithheld(restarted, "a.txt")
	runtime.KeepAlive(test.device)
}

// What a DROP lists stays while its window stands open, is held back from the moment it ends, and is shown again once a
// cancel took the DROP back.
func TestEvsCacheKeepsWhatADropListsUntilItsWindowEnds(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	draft, beside := evsTestContent("draft", 300*1024), evsTestContent("beside", 300*1024)
	world.push(&evsTestChange{path: "a.txt", content: draft, segment: true}, &evsTestChange{path: "b.txt", content: beside, segment: true})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	// a minute after the world's pushes
	test.reader.clock.advance(time.Date(2026, time.January, 1, 0, 1, 0, 0, time.UTC).Sub(test.reader.clock.Now()))
	test.expect(client, "a.txt", draft)
	windowMs := DefaultEvsFormatSettings().DropWindowMs()
	version, dropId := world.dropAfter("a.txt", "what stays", windowMs)
	test.expect(client, "b.txt", beside)
	test.goAway()
	test.expect(client, "a.txt", draft)
	test.reader.clock.advance(time.Duration(windowMs) * time.Millisecond)
	test.expectWithheld(client, "a.txt")
	test.expect(client, "b.txt", beside)
	test.comeBack()
	world.cancelDrop(dropId, version)
	test.expect(client, "b.txt", beside)
	test.goAway()
	test.expect(client, "a.txt", draft)
	runtime.KeepAlive(test.device)
}

// A device that read a file before a DROP of it, and whose mirror then took the DROP and its cancel in one sync, shows the
// file away from the holder once the DROP's window passed: neither lists anything. A device started again shows it too.
func TestEvsCacheShowsWhatADropItsMirrorSawTakenBackListed(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	draft := evsTestContent("draft", 300*1024)
	world.push(&evsTestChange{path: "a.txt", content: draft, segment: true})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	// a minute after the world's pushes
	test.reader.clock.advance(time.Date(2026, time.January, 1, 0, 1, 0, 0, time.UTC).Sub(test.reader.clock.Now()))
	test.expect(client, "a.txt", draft)
	windowMs := DefaultEvsFormatSettings().DropWindowMs()
	version, dropId := world.dropAfter("a.txt", "what stays", windowMs)
	world.cancelDrop(dropId, version)
	mirror, err := NewEvsMirror(client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(t.Context()); err != nil || result.MissingCount != 0 {
		t.Fatalf("the mirror's sync past the cancel: %+v, %v", result, err)
	}
	test.goAway()
	test.reader.clock.advance(time.Duration(windowMs) * time.Millisecond)
	test.expect(client, "a.txt", draft)
	restarted, err := NewEvsClient(client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	restarted.EnableFormat2Reader()
	if err := restarted.SetStoreEndpoint(test.handle.Evs()); err != nil {
		t.Fatal(err)
	}
	test.expect(restarted, "a.txt", draft)
	runtime.KeepAlive(test.device)
}

// The same where a merge moved the ref past both: the mirror places the DROP and its cancel by the EvsMoved above them,
// though this store admits their signer no more.
func TestEvsCacheShowsWhatAMovedDropTakenBackListed(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	draft := evsTestContent("draft", 300*1024)
	world.push(&evsTestChange{path: "a.txt", content: draft, segment: true})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	// a minute after the world's pushes
	test.reader.clock.advance(time.Date(2026, time.January, 1, 0, 1, 0, 0, time.UTC).Sub(test.reader.clock.Now()))
	test.expect(client, "a.txt", draft)
	windowMs := DefaultEvsFormatSettings().DropWindowMs()
	version, dropId := world.dropAfter("a.txt", "what stays", windowMs)
	world.cancelDrop(dropId, version)
	headVersion, _ := world.head()
	admin := evsMovedTestAdmin(world)
	evsMovedTestUnadmit(world)
	evsMovedTestAccept(t, world, admin, test.reader, headVersion)
	mirror, err := NewEvsMirror(client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := mirror.Sync(t.Context()); err != nil || result.MissingCount != 0 {
		t.Fatalf("the mirror's sync of the moved history: %+v, %v", result, err)
	}
	test.goAway()
	test.reader.clock.advance(time.Duration(windowMs) * time.Millisecond)
	test.expect(client, "a.txt", draft)
	runtime.KeepAlive(test.device)
}

// A device that was gone for longer than its catch-up budget is sent no statement of the DROP: it asks the repo's drop
// table, and what the DROP lists goes.
func TestEvsCacheAsksForTheDropsOfAGap(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	secret, beside := evsTestContent("secret", 300*1024), evsTestContent("beside", 300*1024)
	world.push(&evsTestChange{path: "a.txt", content: secret, segment: true}, &evsTestChange{path: "b.txt", content: beside, segment: true})
	statuses := []*protocol.EvsDropStatus{}
	test := newEvsCacheDestroyedTest(t, world, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/drops") {
			world.ServeHTTP(writer, request)
			return
		}
		body, err := proto.Marshal(&protocol.EvsDropsReply{Drops: statuses})
		if err != nil {
			t.Error(err)
		}
		writer.WriteHeader(http.StatusOK)
		io.Copy(writer, bytes.NewReader(body))
	}))
	client := test.reader.client
	test.expect(client, "a.txt", secret)
	test.expect(client, "b.txt", beside)
	dropped := test.filesOf("a.txt", 1)
	version, dropId := world.drop("a.txt", "what stays")
	statuses = append(statuses, &protocol.EvsDropStatus{
		DropId: dropId.Bytes(), RefId: world.refId.Bytes(), Version: version, PushId: world.commits[version-1].parsed.Push.GetPushId(),
	})
	evsTestPushOthers(world, "f", 40)
	world.window = 4
	// room for the statements the head comes with and not for the walk past the 40 pushes
	client.settings.CatchUpByteCount = 8 * 1024
	test.expect(client, "b.txt", beside)
	if gaps := test.reader.eventsOf(SidecarEventEvsGap); len(gaps) != 1 {
		t.Fatalf("the gap events: %v", gaps)
	}
	for _, name := range test.files("") {
		for _, gone := range dropped {
			if name == gone {
				t.Fatalf("%s is still in the cache", name)
			}
		}
	}
	test.goAway()
	test.expectWithheld(client, "a.txt")
	runtime.KeepAlive(test.device)
}

// A walk read a page at a time keeps no statement but its DROPs, which the cache learns of from the head it raises.
func TestEvsWalkTrailKeepsItsDrops(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("alpha")})
	version, _ := world.drop("a.txt", "what stays")
	reader := world.reader(t, evsTestId("reader"))
	verified := evsTestVerifiedHistory(t, reader, world)
	for _, floor := range []uint64{0, version} {
		trail := newEvsWalkTrail(&evsPinAsk{pin: &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: floor}})
		trail.start(0, EvsChainStart(world.repoId, world.refId))
		trail.add(verified.Statements)
		drops := trail.head(verified).walkDrops
		if floor == 0 && (len(drops) != 1 || drops[0].Version != version) || floor == version && len(drops) != 0 {
			t.Fatalf("the DROPs of a walk from %d: %v", floor, drops)
		}
	}
}

// A repo this device may read no longer leaves the cache whole, so nothing of it is shown while the holder is away; a
// queued write's file stays for the queue, and what another store's log rules is left to that log.
func TestEvsCacheLetsGoOfARepoItMayNotRead(t *testing.T) {
	world := newEvsTestWorld(t)
	slotId := evsTestId("a slot")
	world.push(&evsTestChange{path: "a.txt", content: []byte("keyed in a slot"), segment: true, slotId: &slotId})
	world.push(&evsTestChange{path: "b.txt", content: []byte("inline")})
	test := newEvsCacheDestroyedTest(t, world, nil)
	client := test.reader.client
	test.expect(client, "a.txt", []byte("keyed in a slot"))
	test.expect(client, "b.txt", []byte("inline"))
	test.goAway()
	genesis := test.holder.genesis
	for _, stays := range []struct {
		genesis  []byte
		readable map[Id]bool
	}{
		{genesis: genesis[:], readable: map[Id]bool{world.repoId: true}},
		{genesis: bytes.Repeat([]byte{7}, len(genesis)), readable: map[Id]bool{}},
	} {
		if err := client.cacheDropUnread(stays.genesis, stays.readable); err != nil {
			t.Fatal(err)
		}
		test.expect(client, "a.txt", []byte("keyed in a slot"))
		test.expect(client, "b.txt", []byte("inline"))
	}
	segments := test.files(evsCacheSegmentDirectory)
	if len(segments) == 0 {
		segments = test.files(evsCacheRangeDirectory)
	}
	if len(segments) == 0 {
		t.Fatal("nothing of the segment is cached")
	}
	cache := client.mirrorCache()
	func() {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		if err := cache.pinWithLock(world.repoId, segments, EvsCachePinQueued); err != nil {
			t.Fatal(err)
		}
	}()
	if err := client.cacheDropUnread(genesis[:], map[Id]bool{}); err != nil {
		t.Fatal(err)
	}
	test.expectWithheld(client, "a.txt")
	test.expectWithheld(client, "b.txt")
	for _, entry := range test.indexed() {
		if !slices.Contains(segments, entry) {
			t.Fatalf("%s is still in the cache", entry)
		}
	}
	left := test.files("")
	for _, name := range segments {
		if !slices.Contains(left, name) {
			t.Fatalf("the queued write's file %s went: %v", name, left)
		}
	}
	runtime.KeepAlive(test.device)
}

// A repo lost while a file and a folder of it are being read: both began before the cache let the repo go, so they are
// answered and keep nothing. The reads after the repo is granted again are kept.
func TestEvsCacheKeepsNothingOfAReadItsRepoWasLostIn(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "notes", children: []string{"a.txt"}}, &evsTestChange{path: "notes/a.txt", content: []byte("inline")})
	var losing atomic.Pointer[func()]
	test := newEvsCacheDestroyedTest(t, world, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if lose := losing.Load(); lose != nil {
			(*lose)()
		}
		world.ServeHTTP(writer, request)
	}))
	client, genesis := test.reader.client, test.holder.genesis
	lookAt := func(readable map[Id]bool) {
		if err := client.cacheDropUnread(genesis[:], readable); err != nil {
			t.Error(err)
		}
	}
	read := func() {
		t.Helper()
		test.expect(client, "notes/a.txt", []byte("inline"))
		if listing, err := client.Repo(world.repoId).List(t.Context(), &EvsReadArgs{Path: "notes", Fresh: true}); err != nil || evsTestListedNames(listing) != "a.txt" {
			t.Fatalf("the folder: %+v %v", listing, err)
		}
	}
	lose := func() { lookAt(map[Id]bool{}) }
	losing.Store(&lose)
	read()
	losing.Store(nil)
	if entries := test.indexed(); len(entries) != 0 {
		t.Fatalf("of a repo lost meanwhile the cache holds %v", entries)
	}
	lookAt(map[Id]bool{world.repoId: true})
	read()
	if entries := test.indexed(); len(entries) == 0 {
		t.Fatal("the cache keeps nothing of a repo granted again")
	}
	runtime.KeepAlive(test.device)
}

// Dana's grant to a repo ends while her laptop's index cache cannot open, as with a locked keychain: the cache of the
// other device's store is told at once which repos she still reads, and again at each look until the index went too.
func TestALostReadReachesTheEvsCacheWithoutTheIndex(t *testing.T) {
	net := newTestConfigNet(t)
	dana, laptop := net.consentedMember("dana")
	repoId := testConfigId("a repo")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	locked := errors.New("the keychain is locked")
	told := []bool{}
	lost := &searchLostReads{
		state: net.log.State, clock: newTestConfigClock(), log: NewNoopLogger(), self: laptop.sidecarId, wake: make(chan struct{}, 1),
		cache: func() (*SearchCache, error) { return nil, locked },
		unread: func(genesis []byte, readable map[Id]bool) error {
			if !bytes.Equal(genesis, net.log.State().GenesisSha256()) {
				t.Errorf("judged by the log of %x", genesis)
			}
			told = append(told, readable[repoId])
			return nil
		},
	}
	look := func(want ...bool) {
		t.Helper()
		if err := lost.look(t.Context()); !errors.Is(err, locked) || !slices.Equal(told, want) {
			t.Fatalf("the evs cache was told %v, want %v: %v", told, want, err)
		}
	}
	look(true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes()})
	look(true, false)
	look(true, false, false)
}
