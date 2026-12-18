//go:build !ios_extension

// Names travel through the real shard codec, versioning and manifest path.
package sidecar

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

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
		files, removed, err := read().writeNames(ctx, plan, changes, key, writer, now.UnixMilli(), testIndexNormalizer(t), testPadKey(t, 2))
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
