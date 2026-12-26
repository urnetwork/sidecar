//go:build sidecar_e2e

package cli

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon's own search cache over real engines: it holds an index file of the member's vault under a slot key, the
// erasure set a note's erasure left, and an admin's signed ERASE destroys that key. Once the device hears of the ERASE,
// the file goes from its cache with the wrapped key, with no search and no `ur search sync` asked for it. On the code
// before, nothing in the daemon applied an ERASE to that cache.
func TestDaemonSearchDropsTheIndexFilesAnEraseNames(t *testing.T) {
	world, running, evs, record, vault, ref := hostedRecordNote(t, true)
	for {
		_, changed := world.net.Clock().WatchTimers()
		if on, known := evs.Format2Gate(); known && on {
			break
		}
		select {
		case <-changed:
		case <-world.ctx.Done():
			t.Fatalf("waiting for the daemon's format-2 gate: %v", world.ctx.Err())
		}
	}
	result, err := record.Eraser().Erase(world.ctx, &sidecar.RecordEraseArgs{
		LogId: vault, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || result.Index == nil || !result.Index.Fenced {
		t.Fatalf("the note's erasure left no erasure set in the vault's index: %+v, %v", result, err)
	}
	if err := record.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(&sidecar.DaemonSearchSyncParams{Repo: vault.String()})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sidecar.DaemonSearchSyncMethods()[0].Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running, Params: params})
	if err != nil {
		t.Fatal(err)
	}
	if reply := raw.(*sidecar.DaemonSearchSyncReply); len(reply.Failed) != 0 {
		t.Fatalf("the vault's index was not synced: %+v", reply)
	}

	cache, err := running.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	slotKeyed := func() []sidecar.SearchCacheFile {
		t.Helper()
		refIds, err := cache.RefIds(vault)
		if err != nil {
			t.Fatal(err)
		}
		files := []sidecar.SearchCacheFile{}
		for _, refId := range refIds {
			held, err := cache.Ref(vault, refId)
			if err != nil {
				t.Fatal(err)
			}
			if held != nil {
				files = append(files, held.Files...)
			}
		}
		return slices.DeleteFunc(files, func(file sidecar.SearchCacheFile) bool { return !file.SlotKeyed })
	}
	before := slotKeyed()
	if len(before) == 0 {
		t.Fatal("the daemon caches no index file under a slot key")
	}
	target := before[0]
	repo := evs.Repo(vault)
	erased, err := repo.Erase(world.ctx, &sidecar.EvsEraseArgs{
		ErasureId: sidecar.NewId(), Keys: []*sidecar.EvsErasedKey{{SlotId: target.SlotId, KeyIndex: target.KeyIndex}},
	})
	if err != nil || erased.Version == 0 {
		t.Fatalf("the ERASE of the index file's key: %+v, %v", erased, err)
	}
	// the device hears of it: any read of the vault's erasure ref does
	if _, err := repo.ReadErasures(world.ctx, erased.Version-1); err != nil {
		t.Fatal(err)
	}
	for slices.ContainsFunc(slotKeyed(), func(file sidecar.SearchCacheFile) bool {
		return file.SlotId == target.SlotId && file.KeyIndex == target.KeyIndex
	}) {
		select {
		case <-world.ctx.Done():
			t.Fatal("the index file under the destroyed key stays in the daemon's cache")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
