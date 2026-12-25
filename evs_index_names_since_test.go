//go:build !ios_extension && !sidecar_http

package sidecar

// The names read from the pushes past an index's partition (evs_index_names_since.go).

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer without the partition pushes, and a reader of the ref reads the names from those pushes alone: what they
// made, what they wrote over and what they removed, none of what came before them.
func TestIndexNamesSinceReadsThePushesPastThePartition(t *testing.T) {
	writer := newEvsTestWriter(t)
	refKey := bytes.Repeat([]byte{7}, 32)
	write := func(name string, content []byte) *EvsWriteResult {
		t.Helper()
		result, err := writer.write(t, name, content)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	since := func(after uint64, through uint64) *evsNamesSince {
		t.Helper()
		out, err := writer.repo.namesSince(t.Context(), writer.world.refId, refKey, after, through, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	file := func(out *evsNamesSince, name string) *FileName {
		for _, file := range out.files {
			if file.Path == name {
				return file
			}
		}
		return nil
	}

	plan := write("notes/plan.md", []byte("the plan\n"))
	receipt := write("scans/receipt.pdf", []byte{0, 1, 2, 3, 4})
	out := since(plan.Version, receipt.Version)
	if found := file(out, "scans/receipt.pdf"); !out.complete || found == nil || found.Kind != "file" || found.Size != 5 ||
		found.Version != receipt.PathVersion || found.WriterId != writer.world.signer.sidecarId || found.FileId == (Id{}) || !out.created["scans/receipt.pdf"] {
		t.Fatalf("the pushed file: %+v in %+v", found, out)
	}
	if file(out, "notes/plan.md") != nil {
		t.Fatal("a file the partition holds was read again")
	}
	if none := since(receipt.Version, receipt.Version); !none.complete || len(none.files) != 0 {
		t.Fatalf("a partition at the head: %+v", none)
	}

	again := write("notes/plan.md", []byte("the plan, longer\n"))
	out = since(receipt.Version, again.Version)
	old := &FileName{Path: "notes/plan.md", FileId: NewId(), Version: plan.PathVersion}
	if found := file(out, "notes/plan.md"); found == nil || found.Version != again.PathVersion || out.identity(old, found) != old.FileId {
		t.Fatalf("the file written over: %+v", found)
	}

	removed := write("scans/receipt.pdf", nil)
	out = since(receipt.Version, removed.Version)
	if !out.gone("scans/receipt.pdf") || out.gone("notes/plan.md") || file(out, "scans/receipt.pdf") != nil {
		t.Fatalf("after the removal: %+v", out)
	}

	writer.test.client.settings.NamePushCount = 1
	if out = since(plan.Version, removed.Version); out.complete || !out.gone("scans/receipt.pdf") || file(out, "notes/plan.md") != nil {
		t.Fatalf("past the push bound: %+v", out)
	}
}

// A find reads a ref no writer indexed from its pushes, and says it is indexing only where there are more of them than
// one reading takes.
func TestFileNamesOfARefWithoutAPartition(t *testing.T) {
	writer := newEvsTestWriter(t)
	names := []string{"notes/plan.md", "scans/receipt-0412.pdf", "todo.md"}
	for index, name := range names {
		if _, err := writer.write(t, name, fmt.Appendf(nil, "file %d", index)); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (*FileNames, []string) {
		t.Helper()
		held, err := writer.repo.FileNames(t.Context(), nil, false)
		if err != nil {
			t.Fatal(err)
		}
		found := []string{}
		for _, file := range held.Files {
			if file.Kind == "file" {
				found = append(found, file.Path)
			}
		}
		slices.Sort(found)
		return held, found
	}
	if held, found := read(); held.Coverage != "" || !slices.Equal(found, names) {
		t.Fatalf("read %q, %q", found, held.Coverage)
	}
	writer.test.client.settings.NameChangeCount = 1
	if _, err := writer.write(t, "todo.md", []byte("a longer list")); err != nil {
		t.Fatal(err)
	}
	if held, _ := read(); held.Coverage == "" {
		t.Fatal("a reading past its bound said nothing of it")
	}
}

// A find that evs's log hides a push from is refused, since it would miss that push's file and say nothing.
func TestFileNamesRefuseALogWithAGap(t *testing.T) {
	writer := newEvsTestWriter(t)
	versions := []uint64{}
	for _, name := range []string{"one.md", "two.md", "three.md"} {
		result, err := writer.write(t, name, []byte(name))
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, result.Version)
	}
	for _, version := range versions {
		func() {
			writer.world.stateLock.Lock()
			defer writer.world.stateLock.Unlock()
			writer.world.omitVersion = version
		}()
		if names, err := writer.repo.FileNames(t.Context(), nil, false); !errors.Is(err, ErrEvsChainBroken) {
			t.Fatalf("a log without version %d gave %+v, %v", version, names, err)
		}
	}
	func() {
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		writer.world.omitVersion = 0
	}()
	if names, err := writer.repo.FileNames(t.Context(), nil, false); err != nil || len(names.Files) != len(versions) {
		t.Fatalf("the whole log gave %+v, %v", names, err)
	}
}

// A find reads a ref's names again only once the ref moved, and within the bound on what stays in memory.
func TestFileNamesAreHeldWhileTheRefStands(t *testing.T) {
	writer := newEvsTestWriter(t)
	settings := writer.test.client.settings
	// The answer's own array, made anew by each reading of the index. Its rows can also come from the pushes read before.
	read := func(want ...string) **FileName {
		t.Helper()
		names, err := writer.repo.FileNames(t.Context(), nil, false)
		if err != nil {
			t.Fatal(err)
		}
		found := []string{}
		for _, file := range names.Files {
			found = append(found, file.Path)
		}
		slices.Sort(found)
		if !slices.Equal(found, want) || names.Coverage != "" {
			t.Fatalf("read %q, %q, want %q", found, names.Coverage, want)
		}
		// a caller's own answer
		names.Coverage = "changed"
		return &names.Files[0]
	}
	if _, err := writer.write(t, "one.md", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if first := read("one.md"); read("one.md") != first {
		t.Fatal("a second find read the names of a ref that had not moved")
	}
	if _, err := writer.write(t, "two.md", []byte("two")); err != nil {
		t.Fatal(err)
	}
	read("one.md", "two.md")
	settings.NamesHeldCount = 1
	if _, err := writer.write(t, "three.md", []byte("three")); err != nil {
		t.Fatal(err)
	}
	if first := read("one.md", "three.md", "two.md"); read("one.md", "three.md", "two.md") == first {
		t.Fatal("more names stayed in memory than the bound")
	}
}

// The next writer of the partition folds in what the pushes before it changed, and leaves the partition alone where
// that is more than one reading takes.
func TestIndexNamesFoldThePushesBefore(t *testing.T) {
	writer, refId := NewId(), NewId()
	key := bytes.Repeat([]byte{7}, 32)
	store := testNewIndexRef().store(writer)
	view := func() *indexView {
		t.Helper()
		view, err := indexLoadView(t.Context(), &indexViewArgs{store: store, refId: refId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, settings: DefaultIndexFormatSettings()})
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	write := func(second int64, name string, since func(uint64) (*evsNamesSince, error)) int {
		t.Helper()
		planned := &EvsPlannedPath{Path: name, Version: 1, Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
		change := &indexWriterChange{planned: planned, write: &EvsPathWrite{Path: name, Content: bytes.NewReader([]byte("text"))}}
		now := time.Unix(1700000000+second, 0)
		files, removed, err := view().writeNames(t.Context(), &EvsWritePlan{RefId: refId, Paths: []*EvsPlannedPath{planned}}, []*indexWriterChange{change}, since, key, writer, now.UnixMilli(), testIndexNormalizer(t), testPadKey(t, 2))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 0 {
			if _, err := store.Commit(t.Context(), store.testPush(t, now, files, removed)); err != nil {
				t.Fatal(err)
			}
		}
		return len(files)
	}
	file := protocol.EvsEntryKind_EVS_ENTRY_FILE
	write(0, "kept.md", nil)
	write(1, "removed.md", nil)
	through := view().namesThrough()
	write(2, "new.md", func(after uint64) (*evsNamesSince, error) {
		if after == 0 || after != through {
			t.Errorf("asked for the pushes after %d of a partition at %d", after, through)
		}
		return &evsNamesSince{
			complete: true,
			files:    []*FileName{{Path: "pushed.pdf", Kind: "file", Version: 3, FileId: NewId(), WriterId: NewId(), Tainted: true}},
			standing: map[string]map[string]protocol.EvsEntryKind{"": {"kept.md": file, "pushed.pdf": file}},
		}, nil
	})
	_, held, err := view().readNames(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kept.md", "new.md", "pushed.pdf"} {
		if row := held[indexNameKey(key, refId, name)]; row == nil || row.Tainted != (name == "pushed.pdf") {
			t.Errorf("%s: %+v", name, row)
		}
	}
	if len(held) != 3 {
		t.Errorf("the partition holds %d names", len(held))
	}
	if count := write(3, "later.md", func(uint64) (*evsNamesSince, error) { return &evsNamesSince{}, nil }); count != 0 {
		t.Errorf("a writer that could not read every push before it wrote %d files of the partition", count)
	}
}
