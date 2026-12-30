//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What the holder's disk, or the copy's own, doesn't give any more ends no pass of a full copy (storage_unreadable.go).

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The same store on a later day, with a disk that begins to fail.
func (self *storageCopyTestSource) failing(headerless []string, unread []string) *storageCopyTestSource {
	next := *self
	next.contents, next.opened, next.headerless, next.unread = maps.Clone(self.contents), nil, map[string]bool{}, map[string]bool{}
	for _, key := range headerless {
		next.headerless[key] = true
	}
	for _, key := range unread {
		next.unread[key] = true
	}
	return &next
}

// A first copy is made without what doesn't read, names it, and has it as soon as the holder does.
func TestStorageCopyFirstPassGoesOnWithoutWhatDoesNotRead(t *testing.T) {
	disk, whole := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
	copied := disk.open()
	defer disk.close(copied)
	repoKey := EvsRepoObjectKeyPrefix + EvsKeyId(testConfigId("a copied repo one"))
	state, err := copied.pass(t.Context(), whole.failing([]string{repoKey}, []string{"blob/large"}), storageCopyTestStands, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := maps.Clone(whole.contents)
	delete(want, repoKey)
	delete(want, "blob/large")
	if contents := disk.contents(copied); !maps.Equal(contents, want) {
		t.Fatalf("the copy holds %q", slices.Sorted(maps.Keys(contents)))
	}
	if state.UnreadCount != 2 || len(state.Unread) != 2 || state.ObjectCount != int64(len(want)) ||
		*state.Unread[0] != (storageCopyUnread{Key: "blob/large"}) || *state.Unread[1] != (storageCopyUnread{Key: repoKey}) {
		t.Fatalf("%+v", state)
	}
	if state, err = copied.pass(t.Context(), whole, storageCopyTestStands, nil); err != nil || state.UnreadCount != 0 {
		t.Fatalf("%+v %v", state, err)
	}
	disk.is("once the holder reads it", copied, whole)
}

// A later pass brings everything else, and the copy keeps what it has of an object that the holder can't read any more.
func TestStorageCopyKeepsWhatTheHolderCannotRead(t *testing.T) {
	for name, test := range map[string]struct {
		headerless []string
		unread     []string
	}{
		"headers": {headerless: []string{"log/entry-2", "log/entry-3"}, unread: nil},
		"bytes":   {headerless: nil, unread: []string{"log/entry-2", "log/entry-3"}},
	} {
		disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
		copied := disk.open()
		if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		next := storageCopyTestNextDay(source)
		// one of 8 MiB and more is read twice, since it can't be held
		copied.settings.ReplaceMaxByteCount = 100
		state, err := copied.pass(t.Context(), next.failing(test.headerless, test.unread), storageCopyTestStands, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := maps.Clone(next.contents)
		want["log/entry-2"] = source.contents["log/entry-2"]
		delete(want, "log/entry-3")
		if contents := disk.contents(copied); !maps.Equal(contents, want) {
			t.Fatalf("%s: the copy holds %q", name, slices.Sorted(maps.Keys(contents)))
		}
		if len(state.Unread) != 2 || *state.Unread[0] != (storageCopyUnread{Key: "log/entry-2", Kept: true}) || *state.Unread[1] != (storageCopyUnread{Key: "log/entry-3"}) {
			t.Fatalf("%s: %+v", name, state)
		}
		copied.settings.ReplaceMaxByteCount = DefaultStorageCopySettings().ReplaceMaxByteCount
		if _, err := copied.pass(t.Context(), next, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		disk.is(name+", once the holder reads them", copied, next)
		disk.close(copied)
	}
}

// A holder that puts old records together into a new object deletes what it made it of. Where its disk doesn't give the new one,
// the copy keeps what it was made of, and doesn't believe the entry that says what the new one holds. Whatever a person erased
// goes all the same.
func TestStorageCopyKeepsWhatWasPutTogetherIntoWhatDoesNotRead(t *testing.T) {
	repo, other := EvsKeyId(testConfigId("a copied repo one")), EvsKeyId(testConfigId("a copied repo three"))
	ref, parcel, pack := EvsKeyId(testConfigId("a ref")), EvsKeyId(testConfigId("a parcel")), EvsKeyId(testConfigId("a pack"))
	made := map[string]string{
		"hp/" + repo + "/" + parcel: "records", "pidx/" + repo + "/" + ref + "/" + fmt.Sprintf("%020d", 1) + "-" + parcel: "what the parcel holds",
		"log/" + repo + "/" + ref + "/" + fmt.Sprintf("%020d", 0): "a page", "pb/202612280900/a/1": "a batch of several repos",
	}
	erased := map[string]string{"slot/" + repo + "/a": "an erased record", "seg/" + other + "/a": "of a repo where everything reads"}
	packKey, entryKey := "pack/"+repo+"/"+pack, "pidx/"+repo+"/"+ref+"/"+fmt.Sprintf("%020d", 1)+"-"+pack
	for _, test := range []struct{ inHeader, first bool }{{}, {inHeader: true}, {first: true}, {inHeader: true, first: true}} {
		disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
		maps.Copy(source.contents, made)
		maps.Copy(source.contents, erased)
		copied := disk.open()
		if test.first {
			// the first pass had all of it, and was cut off before its end
			copied.barrier = func(at string) error {
				if at == "journal" {
					return errors.New("cut off")
				}
				return nil
			}
		}
		if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); (err != nil) != test.first {
			t.Fatal(err)
		}
		copied.barrier = nil

		next := storageCopyTestNextDay(source)
		for key := range made {
			delete(next.contents, key)
		}
		for key := range erased {
			delete(next.contents, key)
		}
		next.contents[packKey], next.contents[entryKey] = "all of the records and the page", "what the pack holds"
		failing := next.failing(nil, []string{packKey})
		if test.inHeader {
			failing = next.failing([]string{packKey}, nil)
		}
		// so on every later day too
		for day := range 2 {
			state, err := copied.pass(t.Context(), failing, storageCopyTestStands, nil)
			if err != nil {
				t.Fatalf("%+v, day %d: %v", test, day, err)
			}
			want := maps.Clone(next.contents)
			maps.Copy(want, made)
			delete(want, packKey)
			delete(want, entryKey)
			contents := disk.contents(copied)
			if !maps.Equal(contents, want) {
				t.Fatalf("%+v, day %d: the copy holds %q in place of %q", test, day, slices.Sorted(maps.Keys(contents)), slices.Sorted(maps.Keys(want)))
			}
			if state.UnreadCount != 1 || *state.Unread[0] != (storageCopyUnread{Key: packKey}) || state.ObjectCount != int64(len(want)) {
				t.Fatalf("%+v, day %d: %+v", test, day, state)
			}
			if repoIds, err := copied.repoIds(t.Context()); err != nil || !slices.Equal(repoIds, []Id{testConfigId("a copied repo three")}) {
				t.Fatalf("%+v, day %d: held whole are %v, %v", test, day, repoIds, err)
			}
			if err := copied.ahead(t.Context(), failing, state, storageCopyTestStands); !errors.Is(err, ErrStorageCopyAhead) {
				t.Fatalf("%+v, day %d: the last good bytes would go with the copy: %v", test, day, err)
			}
		}
		if _, err := copied.pass(t.Context(), next, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		disk.is("once the new object reads", copied, next)
		disk.close(copied)
	}
}

// An object that the copy lacks and whose name tells no repo of its own leaves none that is known to be whole.
func TestStorageCopyThatLacksKeysKnowsNoWholeRepo(t *testing.T) {
	disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
	key := "gkm/" + EvsKeyId(testConfigId("a group")) + "/gen/1"
	source.contents[key] = "the keys of a repo"
	copied := disk.open()
	defer disk.close(copied)
	if _, err := copied.pass(t.Context(), source.failing(nil, []string{key}), storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	if repoIds, err := copied.repoIds(t.Context()); err != nil || len(repoIds) != 0 {
		t.Fatalf("held whole are %v, %v", repoIds, err)
	}
	if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	disk.is("once the keys read", copied, source)
}

// A copy brought over each of days, whose holders' disks don't give unread: its store.
func StorageCopyOfDaysForTest(t *testing.T, days []map[string]string, unread []string) BlobStore {
	t.Helper()
	disk := newStorageCopyTestDisk(t)
	copied := disk.open()
	t.Cleanup(func() { disk.close(copied) })
	for i, contents := range days {
		source := newStorageCopyTestSource(contents).failing(nil, unread)
		source.taken = source.taken.Add(time.Duration(i) * time.Hour)
		if _, err := copied.pass(t.Context(), source, func(repoId Id) bool { return true }, nil); err != nil {
			t.Fatal(err)
		}
	}
	return copied.backend.BlobStore()
}

// The store of a full copy that took the holder's place: contents without unread, on clock, landed called after each object that
// came in. It is marked as raw from the first of them to the end.
func StorageCopyInPlaceForTest(t *testing.T, clock Clock, contents map[string]string, unread []string, landed func()) BlobStore {
	t.Helper()
	disk := newStorageCopyTestDisk(t)
	disk.clock = clock
	copied := disk.open()
	t.Cleanup(func() { disk.close(copied) })
	copied.barrier = func(at string) error {
		if until, err := copied.backend.RawUntil(t.Context()); err != nil || until.UnixMilli() != storageRawGoing {
			t.Errorf("at %s the copy is raw until %s, %v", at, until, err)
		}
		if at == "object" || at == "apply" {
			landed()
		}
		return nil
	}
	if _, err := copied.pass(t.Context(), newStorageCopyTestSource(contents).failing(nil, unread), storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	if err := copied.backend.MarkRaw(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	return copied.backend.BlobStore()
}

// Nothing goes from a repo whose ref's newest head doesn't read at the holder: the head that the copy keeps needs it.
func TestStorageCopyKeepsTheRepoOfAHeadThatDoesNotRead(t *testing.T) {
	ref := newStorageCopyTestRef("one", 3)
	headKey := storageExportHeadKeyPrefix + ref.key()
	segmentKey := "seg/" + EvsKeyId(ref.repoId) + "/a"
	for _, inHeader := range []bool{true, false} {
		disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
		source.contents[headKey], source.contents[segmentKey] = ref.head(t, 3, 1), "what the earlier head names"
		copied := disk.open()
		if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		next := source.failing(nil, nil)
		next.contents[headKey], next.contents[segmentKey+"b"] = ref.goesOn("a push", 2).head(t, 5, 1), "what the later head names"
		delete(next.contents, segmentKey)
		failing := next.failing(nil, []string{headKey})
		if inHeader {
			failing = next.failing([]string{headKey}, nil)
		}
		state, err := copied.pass(t.Context(), failing, storageCopyTestStands, nil)
		if err != nil {
			t.Fatal(err)
		}
		contents := disk.contents(copied)
		if contents[headKey] != source.contents[headKey] || contents[segmentKey] != source.contents[segmentKey] || state.UnreadCount != 1 || !state.Unread[0].Kept {
			t.Fatalf("header %t: %q, %+v", inHeader, slices.Sorted(maps.Keys(contents)), state)
		}
		if state.ObjectCount != int64(len(contents)) {
			t.Fatalf("header %t: %d objects are counted of %d", inHeader, state.ObjectCount, len(contents))
		}
		if _, err := copied.pass(t.Context(), next, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		disk.is("once the head reads", copied, next)
		disk.close(copied)
	}
}

// A copy whose holder lost to its disk what the copy still has isn't deleted: it is the last one of it.
func TestStorageCopyOfWhatTheHolderCannotReadIsNeeded(t *testing.T) {
	disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
	copied := disk.open()
	defer disk.close(copied)
	state, err := copied.pass(t.Context(), source, storageCopyTestStands, nil)
	if err != nil {
		t.Fatal(err)
	}
	repoKey := EvsRepoObjectKeyPrefix + EvsKeyId(testConfigId("a copied repo one"))
	if err := copied.ahead(t.Context(), source, state, storageCopyTestStands); err != nil {
		t.Fatal(err)
	}
	if err := copied.ahead(t.Context(), source.failing([]string{repoKey}, nil), state, storageCopyTestStands); !errors.Is(err, ErrStorageCopyAhead) {
		t.Fatalf("%v", err)
	}
}

// A copy whose own disk doesn't give an object's header goes on: the check names the object, and a pass fetches it again.
func TestStorageCopyMendsAHeaderOfItsOwn(t *testing.T) {
	disk, source := newStorageCopyTestDisk(t), newStorageCopyTestSource(storageCopyTestContents())
	copied := disk.open()
	if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	disk.close(copied)
	damaged := 0
	if err := filepath.WalkDir(disk.directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		at := bytes.Index(content, []byte("a large one "))
		if err != nil || at < 1 || strings.Contains(path, "copy-") {
			return err
		}
		damaged += 1
		content[at-1] ^= 0xff
		return os.WriteFile(path, content, 0o600)
	}); err != nil || damaged != 1 {
		t.Fatalf("%d files damaged: %v", damaged, err)
	}

	copied = disk.open()
	defer disk.close(copied)
	if whole, err := copied.check(t.Context()); err != nil || whole {
		t.Fatalf("%t %v", whole, err)
	}
	state, err := copied.state(t.Context())
	if err != nil || !slices.Equal(state.Damaged, []string{"blob/large"}) {
		t.Fatalf("%+v %v", state, err)
	}
	// where the holder can't give it either, it stays named, and the pass goes on
	if state, err = copied.pass(t.Context(), source.failing(nil, []string{"blob/large"}), storageCopyTestStands, nil); err != nil ||
		!slices.Equal(state.Damaged, []string{"blob/large"}) || state.UnreadCount != 1 || state.Unread[0].Kept {
		t.Fatalf("%+v %v", state, err)
	}
	if _, err := copied.pass(t.Context(), source, storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	disk.is("after the header was mended", copied, source)
}
