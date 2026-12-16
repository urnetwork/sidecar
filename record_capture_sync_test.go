//go:build !sidecar_http && !ios_extension

// RECORD's capture at the boundary between the file rename and directory sync.

package sidecar_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The identities assigned before the sync fault, read from the sealed file through authenticated EOF.
func testCaptureIdentities(t *testing.T, store sidecar.SidecarStore) []sidecar.Id {
	t.Helper()
	reader, err := store.Open("capture")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	decoder := json.NewDecoder(reader)
	var header struct {
		EntryCount int `json:"entry_count"`
	}
	if err := decoder.Decode(&header); err != nil || header.EntryCount != 3 {
		t.Fatalf("capture header: %v, %v", header, err)
	}
	var ids []sidecar.Id
	for range header.EntryCount {
		var entry sidecar.RecordSealedEntry
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, entry.EntryId)
		entry.Clear()
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		t.Fatalf("capture trailer: %v", err)
	}
	return ids
}

// A retained rename must survive a second sync fault before any destination can appear. A power cut
// can instead lose the rename, leaving only the original spool record, if any.
func TestRecordCaptureResolvesFailedDirectorySync(t *testing.T) {
	for _, spooled := range []bool{false, true} {
		for _, life := range []string{"same", "reopen", "powerCut"} {
			func(t *testing.T) {
				t.Logf("case %s/spooled=%t", life, spooled)
				world := newTestTeamWorld(t)
				device := world.memberDevice(true)
				admin := world.adminDevice()
				store, failSync, powerCut := sidecar.RecordCaptureStoreForTest(t)
				device.store = store
				record := device.open()
				runId := sidecar.NewId()
				world.runs.StartRun(runId)
				drafts := testTeamRunDrafts(&runId)
				waiting := 0
				if spooled {
					device.setLocked(true)
					if ref := testRecordAppend(t, record, drafts[0]); !ref.Spooled {
						t.Fatal("locked capture did not spool")
					}
					device.setLocked(false)
					waiting = 1
				}
				failSync()
				var err error
				if spooled {
					err = record.DrainSpool(t.Context())
				} else {
					var refs []*sidecar.RecordEntryRef
					refs, err = record.Writer().Append(drafts[0])
					if len(refs) != 0 {
						t.Fatal("failed sync acknowledged a capture")
					}
				}
				if !errors.Is(err, sidecar.ErrSidecarStoreFailed) || device.spool.waitingCount() != waiting {
					t.Fatalf("sync error %v, waiting %d", err, device.spool.waitingCount())
				}
				ids := testCaptureIdentities(t, device.store)
				if life == "powerCut" {
					device.store = powerCut()
					reader, err := device.store.Open("capture")
					if err == nil {
						reader.Close()
					}
					if !errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
						t.Fatalf("unsynced rename after power cut: %v", err)
					}
					record = device.open()
				} else {
					if life == "reopen" {
						record = device.cold()
					}
					failSync()
					if err := record.PrepareDirectWrites(t.Context()); !errors.Is(err, sidecar.ErrSidecarStoreFailed) {
						t.Fatalf("recovery passed an unresolved sync: %v", err)
					}
				}
				chain := sidecar.NewRecordChainStore(device.store, device.sidecarId)
				if logs, err := chain.PendingLogIds(); err != nil || len(logs) != 0 {
					t.Fatalf("premature installation: %v, %v", logs, err)
				}
				if life == "reopen" {
					if err := record.PrepareDirectWrites(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				if spooled {
					if err := record.DrainSpool(t.Context()); err != nil {
						t.Fatal(err)
					}
					device.spool.rewind(1)
					record = device.open()
					if err := record.DrainSpool(t.Context()); err != nil || device.spool.waitingCount() != 0 {
						t.Fatalf("cursor replay: %v, waiting %d", err, device.spool.waitingCount())
					}
				}
				// Only the power cut with no original spool record lost the first draft.
				first := life != "powerCut" || spooled
				start := uint64(1)
				if first {
					start = 3
				}
				refs, err := record.Writer().Append(drafts[1])
				if err != nil || len(refs) != 3 || refs[0].Seq != start || refs[2].Seq != start+1 {
					t.Fatalf("next capture: %v, %v", refs, err)
				}
				if err := record.Flush(t.Context()); err != nil {
					t.Fatal(err)
				}
				vault := world.storedEntries(device.sidecarId)
				team := world.teamDeposits(device.sidecarId, admin.sidecarId)
				if len(vault) != int(start+1) || len(team)*2 != len(vault) {
					t.Fatalf("vault %d, team %d", len(vault), len(team))
				}
				if life != "powerCut" {
					for i, header := range []*protocol.RecordHeader{vault[0].header, team[0].header.Header, vault[1].header} {
						if !bytes.Equal(header.GetEntryId(), ids[i][:]) {
							t.Fatalf("destination %d changed identity", i)
						}
					}
				}
			}(t)
		}
	}
}

// A failed commit before the rename still allows the ordinary spool fallback.
func TestRecordCaptureSpoolsOnlyBeforeRename(t *testing.T) {
	world := newTestTeamWorld(t)
	device := world.memberDevice(true)
	admin := world.adminDevice()
	record := device.open()
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	device.files.FailWritesAfter(0)
	if ref := testRecordAppend(t, record, testTeamRunDrafts(&runId)[0]); !ref.Spooled || device.spool.waitingCount() != 1 {
		t.Fatal("missing pre-rename fallback")
	}
	device.files.FailWritesAfter(-1)
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(world.storedEntries(device.sidecarId)) != 2 || len(world.teamDeposits(device.sidecarId, admin.sidecarId)) != 1 {
		t.Fatal("pre-rename fallback lost or repeated a destination")
	}
}
