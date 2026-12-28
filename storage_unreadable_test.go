//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What the holder's disk, or the copy's own, doesn't give any more ends no pass of a full copy (storage_unreadable.go).

package sidecar

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
