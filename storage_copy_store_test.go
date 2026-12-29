//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A full copy's passes (storage_copy_store.go): what the holder has is what the copy has, whatever kills it on the way.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A snapshot of a store that never was.
type storageCopyTestSource struct {
	networkId Id
	genesis   []byte
	tip       *bridge.AuthPin
	taken     time.Time
	contents  map[string]string
	// what was asked for
	opened []string
	// what a key's bytes come as in place of its own
	broken map[string]string
	// the keys whose header, and those whose bytes, the holder's disk doesn't give
	headerless map[string]bool
	unread     map[string]bool
}

func newStorageCopyTestSource(contents map[string]string) *storageCopyTestSource {
	genesis, chain := sha256.Sum256([]byte("a genesis")), sha256.Sum256([]byte("a tip"))
	return &storageCopyTestSource{
		networkId: testConfigId("a copied network"), genesis: genesis[:], tip: &bridge.AuthPin{Version: 7, Chain: chain[:]},
		taken: time.UnixMilli(1_800_000_000_000), contents: maps.Clone(contents),
	}
}

func (self *storageCopyTestSource) NetworkId() Id         { return self.networkId }
func (self *storageCopyTestSource) GenesisSha256() []byte { return self.genesis }
func (self *storageCopyTestSource) Tip() *bridge.AuthPin  { return self.tip }
func (self *storageCopyTestSource) Time() time.Time       { return self.taken }

func (self *storageCopyTestSource) object(key string) *StorageObject {
	content, found := self.contents[key]
	if !found {
		return nil
	}
	sum := sha256.Sum256([]byte(content))
	return &StorageObject{Key: key, ByteCount: int64(len(content)), Sha256: sum[:]}
}

// Two objects a page, so that every walk crosses pages.
func (self *storageCopyTestSource) List(ctx context.Context, keyPrefix string, after string, limit int) ([]*StorageObject, string, bool, error) {
	objects := []*StorageObject{}
	for _, key := range slices.Sorted(maps.Keys(self.contents)) {
		if key <= after || !strings.HasPrefix(key, keyPrefix) {
			continue
		}
		if len(objects) == min(limit, 2) {
			return objects, after, true, nil
		}
		if self.headerless[key] {
			return objects, key, true, &storageUnreadableError{key: key, err: ErrStorageDamaged}
		}
		objects, after = append(objects, self.object(key)), key
	}
	return objects, after, false, nil
}

func (self *storageCopyTestSource) Stat(ctx context.Context, key string) (*StorageObject, error) {
	if self.headerless[key] {
		return nil, &storageUnreadableError{key: key, err: ErrStorageDamaged}
	}
	return self.object(key), nil
}

// What the holder says once it read the object by itself: bytes that came as others only broke on their way.
func (self *storageCopyTestSource) Reads(ctx context.Context, key string) (bool, error) {
	return !self.headerless[key] && !self.unread[key], nil
}

func (self *storageCopyTestSource) Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error) {
	self.opened = append(self.opened, object.Key)
	content, found := self.contents[object.Key]
	if !found {
		return nil, ErrBlobNotFound
	}
	if broken, isBroken := self.broken[object.Key]; isBroken {
		content = broken
	}
	if self.unread[object.Key] {
		// as over a connection: it breaks off, and doesn't say why
		return io.NopCloser(io.MultiReader(strings.NewReader(content[:len(content)/2]), iotest.ErrReader(io.ErrUnexpectedEOF))), nil
	}
	return io.NopCloser(strings.NewReader(content)), nil
}

func (self *storageCopyTestSource) listSha256(t *testing.T) []byte {
	t.Helper()
	list := sha256.New()
	for _, key := range slices.Sorted(maps.Keys(self.contents)) {
		line, err := StorageExportListLine(self.object(key))
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(list, line)
	}
	return list.Sum(nil)
}

type storageCopyTestDisk struct {
	t         *testing.T
	directory string
	settings  *StorageCopySettings
	// real time where none is given
	clock Clock
}

func newStorageCopyTestDisk(t *testing.T) *storageCopyTestDisk {
	t.Helper()
	settings := DefaultStorageCopySettings()
	// a journal of several pages, and an object that goes in at once
	settings.JournalPageByteCount, settings.DirectMinByteCount, settings.PageCount, settings.FreeMinByteCount = 100, 4096, 3, 0
	return &storageCopyTestDisk{t: t, directory: t.TempDir(), settings: settings}
}

func (self *storageCopyTestDisk) open() *storageCopy {
	self.t.Helper()
	storageFs, err := NewStorageOsFs(self.directory)
	if err != nil {
		self.t.Fatal(err)
	}
	copied, err := openStorageCopy(self.t.Context(), storageFs, "copy", clockOrReal(self.clock), self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return copied
}

func (self *storageCopyTestDisk) close(copied *storageCopy) {
	self.t.Helper()
	if err := copied.Close(); err != nil {
		self.t.Fatal(err)
	}
}

// What the copy holds, by key.
func (self *storageCopyTestDisk) contents(copied *storageCopy) map[string]string {
	self.t.Helper()
	cluster, err := copied.backend.BlobStore().FirstCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	contents, objects := map[string]string{}, newStorageObjectPager(self.t.Context(), copied.page)
	for {
		object, err := objects.next()
		if err != nil {
			self.t.Fatal(err)
		}
		if object == nil {
			return contents
		}
		opened, err := cluster.Get(self.t.Context(), object.Key)
		if err != nil {
			self.t.Fatal(err)
		}
		content, err := io.ReadAll(opened.Body)
		if err := errors.Join(err, opened.Body.Close()); err != nil {
			self.t.Fatal(err)
		}
		contents[object.Key] = string(content)
	}
}

// Fails unless the copy is source, whole, and its record says so.
func (self *storageCopyTestDisk) is(when string, copied *storageCopy, source *storageCopyTestSource) {
	self.t.Helper()
	if contents := self.contents(copied); !maps.Equal(contents, source.contents) {
		self.t.Fatalf("%s: the copy holds %q in place of %q", when, slices.Sorted(maps.Keys(contents)), slices.Sorted(maps.Keys(source.contents)))
	}
	state, err := copied.state(self.t.Context())
	if err != nil || state == nil {
		self.t.Fatalf("%s: no record: %v", when, err)
	}
	if state.ObjectCount != int64(len(source.contents)) || !bytes.Equal(state.ListSha256, source.listSha256(self.t)) ||
		!equalConfigAdoptionPin(state.pin(), source.tip) || !state.takenAt().Equal(source.taken) {
		self.t.Fatalf("%s: the record says %+v", when, state)
	}
	repoIds, err := copied.repoIds(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	want := []Id{}
	for _, key := range slices.Sorted(maps.Keys(source.contents)) {
		if repoId, isRepo := storageCopyKeyRepo(key); isRepo && key == EvsRepoObjectKeyPrefix+EvsKeyId(repoId) {
			want = append(want, repoId)
		}
	}
	if !slices.Equal(repoIds, want) {
		self.t.Fatalf("%s: the copy says it holds %v in place of %v", when, repoIds, want)
	}
}

func storageCopyTestContents() map[string]string {
	contents := map[string]string{"log/entry-1": "one", "log/entry-2": "two", "blob/large": strings.Repeat("a large one ", 500)}
	for _, name := range []string{"one", "two", "three"} {
		repoId := testConfigId("a copied repo " + name)
		contents[EvsRepoObjectKeyPrefix+EvsKeyId(repoId)] = "the state of " + name
	}
	return contents
}

// The next day: something new of both sizes, something changed, something longer than a journal's page and something gone.
func storageCopyTestNextDay(source *storageCopyTestSource) *storageCopyTestSource {
	next := newStorageCopyTestSource(source.contents)
	chain := sha256.Sum256([]byte("a later tip"))
	next.tip, next.taken = &bridge.AuthPin{Version: 9, Chain: chain[:]}, source.taken.Add(24*time.Hour)
	next.contents["log/entry-3"] = "three"
	next.contents["log/entry-2"] = strings.Repeat("two again ", 40)
	next.contents["blob/new"] = strings.Repeat("new and large ", 500)
	delete(next.contents, "blob/large")
	delete(next.contents, EvsRepoObjectKeyPrefix+EvsKeyId(testConfigId("a copied repo two")))
	return next
}

// The log of the next day deleted one repo.
func storageCopyTestStands(repoId Id) bool {
	return repoId != testConfigId("a copied repo two")
}

// A first pass that a kill ends at any object is no copy, and the next one asks for nothing twice.
func TestStorageCopyFirstPassGoesOnAfterAKill(t *testing.T) {
	killed := errors.New("killed")
	for kill := 1; kill <= len(storageCopyTestContents()); kill += 1 {
		disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
		copied, count := disk.open(), 0
		copied.barrier = func(at string) error {
			if at == "object" {
				if count += 1; count == kill {
					return killed
				}
			}
			return nil
		}
		if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); !errors.Is(err, killed) {
			t.Fatalf("a kill at object %d: %v", kill, err)
		}
		if state, err := copied.state(t.Context()); err != nil || state != nil {
			t.Fatalf("a kill at object %d left a copy: %+v %v", kill, state, err)
		}
		if _, err := copied.release(t.Context()); !errors.Is(err, ErrStorageCopyUnfinished) {
			t.Fatalf("a copy that never ended opens: %v", err)
		}
		disk.close(copied)

		copied = disk.open()
		last := storageCopyProgress{}
		if _, err := copied.pass(t.Context(), source, storageCopyTestStands, func(progress storageCopyProgress) { last = progress }); err != nil {
			t.Fatal(err)
		}
		disk.is(fmt.Sprintf("after a kill at object %d", kill), copied, source)
		slices.Sort(source.opened)
		if len(slices.Compact(slices.Clone(source.opened))) != len(source.opened) || last.DoneByteCount != last.ByteCount {
			t.Fatalf("asked for %q, done %+v", source.opened, last)
		}
		disk.close(copied)
	}
}

// A kill in a later pass leaves the last whole copy, or gives the new one at the next open without the holder.
func TestStorageCopyLaterPassIsWholeOrNotThere(t *testing.T) {
	killed := errors.New("killed")
	for _, kill := range []struct {
		at    string
		count int
		isNew bool
	}{
		{at: "object", count: 1, isNew: false}, {at: "object", count: 3, isNew: false}, {at: "journal", count: 1, isNew: false}, {at: "commit", count: 1, isNew: true}, {at: "apply", count: 1, isNew: true}, {at: "apply", count: 3, isNew: true}, {at: "state", count: 1, isNew: true},
	} {
		name := fmt.Sprintf("%s %d", kill.at, kill.count)
		disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
		copied := disk.open()
		if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		next, count := storageCopyTestNextDay(source), 0
		copied.barrier = func(at string) error {
			if at == kill.at {
				if count += 1; count == kill.count {
					return killed
				}
			}
			return nil
		}
		if _, err := copied.pass(t.Context(), next, storageCopyTestStands, nil); !errors.Is(err, killed) {
			t.Fatalf("%s: %v", name, err)
		}
		disk.close(copied)

		copied = disk.open()
		if kill.isNew {
			disk.is(name, copied, next)
		} else {
			// large objects that nothing names may have come already
			contents := disk.contents(copied)
			delete(contents, "blob/new")
			if !maps.Equal(contents, source.contents) {
				t.Fatalf("%s: a mixture stands: %q", name, slices.Sorted(maps.Keys(contents)))
			}
			if state, err := copied.state(t.Context()); err != nil || !equalConfigAdoptionPin(state.pin(), source.tip) {
				t.Fatalf("%s: %+v %v", name, state, err)
			}
		}
		if _, err := copied.pass(t.Context(), next, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		disk.is(name+", at the next pass", copied, next)
		names, _, err := copied.backend.MigrateControls(t.Context(), "", 100)
		if err != nil || slices.ContainsFunc(names, func(name string) bool {
			return strings.HasPrefix(name, storageCopyJournalPrefix) || name == storageCopyCommitName
		}) {
			t.Fatalf("%s: left behind: %q %v", name, names, err)
		}
		disk.close(copied)
	}
}

// Another log's store, a holder that went back to an earlier day, bytes that aren't what the list says and a full disk
// leave the copy as it is.
func TestStorageCopyRefusesWhatIsNotItsStore(t *testing.T) {
	disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
	copied := disk.open()
	defer disk.close(copied)
	if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	otherGenesis, otherChain := sha256.Sum256([]byte("another genesis")), sha256.Sum256([]byte("another tip"))
	for name, test := range map[string]struct {
		change func(next *storageCopyTestSource)
		free   int64
		err    error
	}{
		"another log":         {change: func(next *storageCopyTestSource) { next.genesis = otherGenesis[:] }, free: 0, err: errStorageCopyOther},
		"another network":     {change: func(next *storageCopyTestSource) { next.networkId = testConfigId("another network") }, free: 0, err: errStorageCopyOther},
		"an earlier day":      {change: func(next *storageCopyTestSource) { next.tip = &bridge.AuthPin{Version: 6, Chain: otherChain[:]} }, free: 0, err: ErrStorageExportInvalid},
		"a fork of the log":   {change: func(next *storageCopyTestSource) { next.tip = &bridge.AuthPin{Version: 7, Chain: otherChain[:]} }, free: 0, err: ErrStorageExportInvalid},
		"other bytes":         {change: func(next *storageCopyTestSource) { next.broken = map[string]string{"log/entry-3": "eerht"} }, free: 0, err: ErrStorageDamaged},
		"too few bytes":       {change: func(next *storageCopyTestSource) { next.broken = map[string]string{"log/entry-3": "thr"} }, free: 0, err: ErrStorageDamaged},
		"a disk that is full": {change: func(next *storageCopyTestSource) {}, free: 1 << 62, err: ErrStorageCopyRoom},
	} {
		next := storageCopyTestNextDay(source)
		test.change(next)
		copied.settings.FreeMinByteCount = test.free
		if _, err := copied.pass(t.Context(), next, storageCopyTestStands, nil); !errors.Is(err, test.err) {
			t.Fatalf("%s: %v", name, err)
		}
		copied.settings.FreeMinByteCount = 0
		contents := disk.contents(copied)
		delete(contents, "blob/new")
		if !maps.Equal(contents, source.contents) {
			t.Fatalf("%s: the copy changed: %q", name, slices.Sorted(maps.Keys(contents)))
		}
	}
}

// What doesn't read any more is named by the check, and the next pass fetches it alone.
func TestStorageCopyFetchesWhatRotted(t *testing.T) {
	disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
	copied := disk.open()
	if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	if whole, err := copied.check(t.Context()); err != nil || !whole {
		t.Fatalf("a whole copy: %t %v", whole, err)
	}
	disk.close(copied)
	rotted := 0
	if err := filepath.WalkDir(disk.directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(content, []byte("a large one ")) {
			return err
		}
		rotted += 1
		return os.WriteFile(path, bytes.Replace(content, []byte("a large one "), []byte("a harge one "), 1), 0o600)
	}); err != nil || rotted != 1 {
		t.Fatalf("%d files rotted: %v", rotted, err)
	}

	copied = disk.open()
	defer disk.close(copied)
	if whole, err := copied.check(t.Context()); err != nil || whole {
		t.Fatalf("a rotted copy: %t %v", whole, err)
	}
	state, err := copied.state(t.Context())
	if err != nil || !slices.Equal(state.Damaged, []string{"blob/large"}) || state.CheckedMs == 0 {
		t.Fatalf("%+v %v", state, err)
	}
	source.opened = nil
	if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	disk.is("after the rotted one came again", copied, source)
	if state, err = copied.state(t.Context()); err != nil || len(state.Damaged) != 0 || !slices.Equal(source.opened, []string{"blob/large"}) {
		t.Fatalf("%+v %q %v", state, source.opened, err)
	}
	if whole, err := copied.check(t.Context()); err != nil || !whole {
		t.Fatalf("the mended copy: %t %v", whole, err)
	}
}
