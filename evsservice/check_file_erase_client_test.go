package evsservice

// Erasing a file of an ordinary general repo against this engine (§11.12's file row; STORE-4; the client's
// evs_file_erase.go), whose keys ride its segments: on check_drop_index_client_test.go's world a repo admin previews
// a.txt of three versions, types its path and the word, and the client removes the path and drops its kept versions in
// one DROP with now over the removed boundary. Once evs reads its drop table again it serves no version of it, the path is
// gone, the erasure is listed by the note the DROP sealed, naming the file, and erasing the path again says it is erased.
// Written again, a preview of it counts the new version alone. An ordinary drop of another path is no erasure.

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestFileEraseDropsAnOrdinaryFilesHistory(t *testing.T) {
	world := newDropIndexClientWorld(t)
	write := func(path string, content string) {
		t.Helper()
		if _, err := world.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: path, Content: strings.NewReader(content)}}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, content := range []string{"alpha", "beta", "gamma"} {
		write("a.txt", content)
	}
	write("b.txt", "kept")
	world.resolver.preview = &DropPreviewResolveResult{
		Paths:           []*protocol.EvsDropPreviewPath{{ListMatch: true, Count: 3, Linked: true}},
		SnapshotVersion: 4,
		InlineByteCount: 64,
	}
	preview, err := world.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: "a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Route != sidecar.EvsFileEraseHistory || preview.VersionCount != 3 || preview.SealedBytes != 64 || len(preview.Holders) != 0 {
		t.Fatalf("the preview %+v", preview)
	}
	if posted := world.dropStatusesPosted(); len(posted) != 0 {
		t.Fatalf("a preview posted %d drops", len(posted))
	}
	erased, err := world.repo.EraseFile(world.ctx, &sidecar.EvsFileEraseArgs{
		PreviewId: preview.PreviewId, ConfirmPath: "a.txt", ConfirmWord: sidecar.EvsFileEraseConfirmWord,
	})
	if err != nil {
		t.Fatal(err)
	}
	if posted := world.dropStatusesPosted(); !slices.Equal(posted, []int{http.StatusOK}) {
		t.Fatalf("evs's answers to the drops: %v", posted)
	}
	if !erased.Finish.After(world.clock.Now()) {
		t.Fatalf("the store's deletions start by %s", erased.Finish)
	}
	// evs reads the repo's drops from a table it keeps for TableCacheTtl
	world.clock.Advance(DefaultDropSettings().TableCacheTtl)
	for version := uint64(1); version <= 3; version += 1 {
		out := &bytes.Buffer{}
		if _, err := world.repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: version}, out); !errors.Is(err, sidecar.ErrEvsDropped) || out.Len() != 0 {
			t.Fatalf("version %d of the erased file: %d bytes, %v", version, out.Len(), err)
		}
	}
	if _, err := world.repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Fresh: true}, &bytes.Buffer{}); !errors.Is(err, sidecar.ErrEvsPathAbsent) {
		t.Fatalf("the erased path reads: %v", err)
	}
	if read, _ := world.read("b.txt"); string(read) != "kept" {
		t.Fatalf("the other file reads %q", read)
	}
	erasures, err := world.repo.Erasures(world.ctx)
	if err != nil || len(erasures) != 1 {
		t.Fatalf("the erasures %v: %v", erasures, err)
	}
	if listed := erasures[0]; listed.ErasureId != erased.ErasureId || listed.Path != "a.txt" || listed.State != sidecar.SidecarErasureRewriting ||
		!listed.HoldersKnown || !listed.Finish.Equal(erased.Finish) {
		t.Fatalf("the erasure as listed: %+v", listed)
	}
	if _, err := world.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: "a.txt"}); !errors.Is(err, sidecar.ErrEvsFileErased) {
		t.Fatalf("erased again: %v", err)
	}

	// written again, the path stands on its own: what was dropped is not destroyed twice
	write("a.txt", "delta")
	world.resolver.preview.Paths[0].Count = 4
	if again, err := world.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: "a.txt"}); err != nil || again.VersionCount != 1 || again.Removed {
		t.Fatalf("the path written again previews %+v: %v", again, err)
	}

	// an ordinary drop is a drop, never an erasure
	world.resolver.preview.Paths[0].Count = 1
	dry, err := world.repo.DropHistoryPreview(world.ctx, &sidecar.EvsDropPreviewArgs{Paths: []string{"b.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.repo.DropHistory(world.ctx, &sidecar.EvsDropHistoryArgs{PreviewId: dry.PreviewId, ConfirmPath: "b.txt", Now: true, ConfirmNow: sidecar.EvsDropConfirmNow}); err != nil {
		t.Fatal(err)
	}
	if erasures, err := world.repo.Erasures(world.ctx); err != nil || len(erasures) != 1 {
		t.Fatalf("the erasures after an ordinary drop %v: %v", erasures, err)
	}
}

// A removed file whose versions wait for their drop opens until its time, and any admin may cancel that drop. The engine
// takes the erasure's DROP over the waiting one: no version opens from then on, nor once the first drop is cancelled.
func TestFileEraseDropsOverAWaitingDrop(t *testing.T) {
	world := newDropIndexClientWorld(t)
	for _, content := range []string{"alpha", "beta"} {
		if _, err := world.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: "a.txt", Content: strings.NewReader(content)}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := world.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: "a.txt", Remove: true}}}); err != nil {
		t.Fatal(err)
	}
	world.resolver.preview = &DropPreviewResolveResult{Paths: []*protocol.EvsDropPreviewPath{{ListMatch: true, Count: 2, Linked: true}}, SnapshotVersion: 3}
	dry, err := world.repo.DropHistoryPreview(world.ctx, &sidecar.EvsDropPreviewArgs{Paths: []string{"a.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := world.repo.DropHistory(world.ctx, &sidecar.EvsDropHistoryArgs{PreviewId: dry.PreviewId, ConfirmPath: "a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	// evs reads the repo's drops from a table it keeps for TableCacheTtl
	world.clock.Advance(DefaultDropSettings().TableCacheTtl)
	read := func(version uint64) (int, error) {
		out := &bytes.Buffer{}
		_, err := world.repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: version}, out)
		return out.Len(), err
	}
	if count, err := read(2); err != nil || count != len("beta") {
		t.Fatalf("a version whose drop waits: %d bytes, %v", count, err)
	}
	preview, err := world.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: "a.txt"})
	if err != nil || !preview.Removed || preview.VersionCount != 2 {
		t.Fatalf("the preview while the drop waits: %+v, %v", preview, err)
	}
	if _, err := world.repo.EraseFile(world.ctx, &sidecar.EvsFileEraseArgs{
		PreviewId: preview.PreviewId, ConfirmPath: "a.txt", ConfirmWord: sidecar.EvsFileEraseConfirmWord,
	}); err != nil {
		t.Fatal(err)
	}
	if posted := world.dropStatusesPosted(); !slices.Equal(posted, []int{http.StatusOK, http.StatusOK}) {
		t.Fatalf("evs's answers to the drops: %v", posted)
	}
	requireErased := func(when string) {
		t.Helper()
		world.clock.Advance(DefaultDropSettings().TableCacheTtl)
		for version := uint64(1); version <= 2; version += 1 {
			if count, err := read(version); !errors.Is(err, sidecar.ErrEvsDropped) || count != 0 {
				t.Fatalf("%s: version %d: %d bytes, %v", when, version, count, err)
			}
		}
		if _, err := world.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: "a.txt"}); !errors.Is(err, sidecar.ErrEvsFileErased) {
			t.Fatalf("%s: erased again: %v", when, err)
		}
	}
	requireErased("erased")
	if _, err := world.repo.CancelDrop(world.ctx, &sidecar.EvsCancelDropArgs{DropId: waiting.Pushes[0].DropId}); err != nil {
		t.Fatal(err)
	}
	requireErased("the first drop cancelled")
}
