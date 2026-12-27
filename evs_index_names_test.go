//go:build !ios_extension

// Names travel through the real shard codec, versioning and manifest path.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Fix the QD-2145 layout independently of the builder. The UTF-8 path is
// measured in bytes and a recreation still differs if its version restarts.
func TestIndexNamesLegacyIdentity(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	ref := Id{1}
	path := "legacy/résumé.md"
	id := initialIndexFileIdentity(key, ref, path, 5, 19)
	if hex.EncodeToString(id[:]) != "115cd49009b6705d7b7a94ada5493a55" {
		t.Fatalf("initial identity %x", id[:])
	}
	for _, other := range []Id{
		initialIndexFileIdentity(bytes.Repeat([]byte{8}, 32), ref, path, 5, 19),
		initialIndexFileIdentity(key, Id{2}, path, 5, 19),
		initialIndexFileIdentity(key, ref, path+"x", 5, 19),
		initialIndexFileIdentity(key, ref, path, 6, 19),
		initialIndexFileIdentity(key, ref, path, 5, 20),
	} {
		if other == id || other == (Id{}) {
			t.Fatalf("other version or scope received identity %x", other[:])
		}
	}
}

// The first build writes the identity it derived. A subsequent edit retains
// it even though the path and commit versions have both changed.
func TestIndexBuildKeepsLegacyIdentity(t *testing.T) {
	world := testNewBackfillWorld(true)
	writer := evsTestId("legacy writer")
	ref := world.content.RefId()
	path := "notes.txt"
	read := func(builder Id) *FileName {
		t.Helper()
		if outcome, err := world.builderOf(t, builder).Build(t.Context()); err != nil || outcome.committed == nil {
			t.Fatalf("build failed: %v", err)
		}
		_, names, err := world.view(t).readNames(t.Context(), world.refKey)
		if err != nil {
			t.Fatal(err)
		}
		return names[indexNameKey(world.refKey, ref, path)]
	}
	first := world.commit(t, writer, nil, testContentChange{path: path, content: []byte("first")})
	id := initialIndexFileIdentity(world.refKey, ref, path, 1, first.version)
	if name := read(evsTestId("builder a")); name == nil || name.FileId != id || name.Version != 1 {
		t.Fatalf("initial name: %+v", name)
	}
	world.commit(t, writer, nil, testContentChange{path: path, content: []byte("next")})
	if name := read(evsTestId("builder b")); name == nil || name.FileId != id || name.Version != 2 {
		t.Fatalf("revised name: %+v", name)
	}
	world.commit(t, writer, nil, testContentChange{path: path})
	if name := read(evsTestId("builder a")); name != nil {
		t.Fatalf("removed name: %+v", name)
	}
	world.commit(t, writer, nil, testContentChange{path: path, content: []byte("first")})
	if name := read(evsTestId("builder b")); name == nil || name.FileId == id || name.FileId == (Id{}) {
		t.Fatalf("recreated name: %+v", name)
	}
}

// A path revision keeps identity. A deletion and fresh creation never do.
func TestIndexNamesRevisionsAndReplacement(t *testing.T) {
	ctx := context.Background()
	writer, refId := NewId(), NewId()
	key := bytes.Repeat([]byte{7}, 32)
	store := testNewIndexRef().store(writer)
	settings := DefaultIndexFormatSettings()
	read := func() *indexView {
		view, err := indexLoadView(ctx, &indexViewArgs{store: store, refId: refId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	var first Id
	for i, remove := range []bool{false, false, true, false} {
		planned := &EvsPlannedPath{Path: "paper.bin", Version: uint64(i + 1), BaseEntryVersion: uint64(i), Remove: remove, Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
		if i == 3 {
			planned.BaseEntryVersion = 0
		}
		plan := &EvsWritePlan{RefId: refId, Paths: []*EvsPlannedPath{planned}}
		changes := []*indexWriterChange{{planned: planned, write: &EvsPathWrite{Path: planned.Path, Content: bytes.NewReader([]byte{0, 1, 2})}, binary: true}}
		now := time.Unix(1700000000+int64(i), 0)
		files, removed, err := read().writeNames(ctx, plan, changes, nil, key, writer, now.UnixMilli(), testIndexNormalizer(t), testPadKey(t, 2))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Commit(ctx, store.testPush(t, now, files, removed)); err != nil {
			t.Fatal(err)
		}
		_, names, err := read().readNames(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if remove {
			if len(names) != 0 {
				t.Fatal("removed path returned")
			}
			continue
		}
		name := names[indexNameKey(key, refId, planned.Path)]
		if name == nil || !name.Binary || name.Size != 3 || name.Version != planned.Version || name.WriterId != writer || name.FileId == (Id{}) {
			t.Fatalf("revision %d: %+v", i, name)
		}
		if i == 0 {
			first = name.FileId
		} else if (i == 1) != (first == name.FileId) {
			t.Fatalf("wrong identity at revision %d", i)
		}
	}
}

// Names and content never share a key or shard, even at chunk zero.
func TestIndexNamesRejectForgedMetadata(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	ref := NewId()
	file := &FileName{FileId: NewId(), WriterId: NewId(), Path: "notes.txt", Kind: "file", Version: 1}
	doc, err := file.document(testIndexNormalizer(t), key, ref, false)
	if err != nil {
		t.Fatal(err)
	}
	other, err := indexDocKey(key, ref, []byte(file.Path), 0)
	if err != nil || doc.key == other || indexCheckNameRow(indexPathAllShard, doc.row) == nil {
		t.Fatal("content and names domains overlap")
	}
	for _, name := range []string{"../escape", ".git/config", "a/.ur-index/i1/n/m", "x\ny"} {
		doc.row.locator = name
		if indexCheckNameRow(indexPathNamesShard, doc.row) == nil {
			t.Errorf("accepted %q", name)
		}
	}
	doc.row.locator = file.Path
	doc.row.fields[8] = "binary hidden"
	if indexCheckNameRow(indexPathNamesShard, doc.row) == nil {
		t.Fatal("accepted noncanonical flags")
	}
}
