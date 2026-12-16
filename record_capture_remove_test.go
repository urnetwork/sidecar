//go:build !sidecar_http && !ios_extension

// The capture is fully installed, but syncing the directory after unlink fails.

package sidecar_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Arm the backend at removal so the commit of the same path still succeeds.
type testRecordCaptureRemoval struct {
	sidecar.SidecarStore
	failSync func()
	armed    atomic.Bool
	conflict atomic.Bool
}

// The vault copy is the last destination, at sequence 2. Return the same signed header, body and
// opening with a different local spool cursor, leaving the underlying journal intact.
func (self *testRecordCaptureRemoval) Open(name string) (io.ReadCloser, error) {
	reader, err := self.SidecarStore.Open(name)
	if err != nil || !self.conflict.Load() || !strings.HasPrefix(name, "journal/") || !strings.HasSuffix(name, "2") {
		return reader, err
	}
	var first [1]byte
	if _, err := io.ReadFull(reader, first[:]); err != nil || first[0] != '{' {
		reader.Close()
		return nil, errors.New("missing journal object")
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(strings.NewReader(`{"capture_id":"AQ==",`), reader), reader}, nil
}

func (self *testRecordCaptureRemoval) Remove(name string) error {
	if name == "capture" && self.armed.Swap(false) {
		self.failSync()
	}
	return self.SidecarStore.Remove(name)
}

// Removal is retriable with the original queue entries. A restarted writer reads the same journals,
// whether it finds the unlink visible or a power cut has brought the capture back.
func TestRecordCaptureRetriesRemovalBeforeQueueHandoff(t *testing.T) {
	for _, spooled := range []bool{false, true} {
		for _, life := range []string{"same", "reopen", "powerCut"} {
			func(t *testing.T) {
				t.Logf("case %s/spooled=%t", life, spooled)
				world := newTestTeamWorld(t)
				device := world.memberDevice(true)
				admin := world.adminDevice()
				store, failSync, powerCut := sidecar.RecordCaptureStoreForTest(t)
				medium := &testRecordCaptureRemoval{SidecarStore: store, failSync: failSync}
				device.store = medium
				record := device.open()
				runId := sidecar.NewId()
				world.runs.StartRun(runId)
				drafts := testTeamRunDrafts(&runId)
				var refs []*sidecar.RecordEntryRef
				medium.armed.Store(true)
				if spooled {
					device.setLocked(true)
					if ref := testRecordAppend(t, record, drafts[0]); !ref.Spooled {
						t.Fatal("locked capture did not spool")
					}
					device.setLocked(false)
					if err := record.DrainSpool(t.Context()); err != nil || device.spool.waitingCount() != 0 {
						t.Fatalf("durable capture lost its spool cursor: %v", err)
					}
					device.spool.rewind(1)
				} else {
					var err error
					refs, err = record.Writer().Append(drafts[0])
					if err != nil || len(refs) != 3 {
						t.Fatalf("durable capture lost its references: %v, %v", refs, err)
					}
				}
				reader, err := medium.Open("capture")
				if err == nil {
					reader.Close()
				}
				if medium.armed.Load() || !errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
					t.Fatalf("capture was not unlinked: %v", err)
				}
				chain := sidecar.NewRecordChainStore(medium, device.sidecarId)
				pending := func(logId sidecar.Id, count int) []sidecar.Id {
					t.Helper()
					entries, err := chain.Pending(logId)
					if err != nil || len(entries) != count {
						t.Fatalf("installed destinations: %d, %v", len(entries), err)
					}
					var ids []sidecar.Id
					for _, entry := range entries {
						ids = append(ids, entry.EntryId)
						entry.Clear()
					}
					return ids
				}
				vaultIds := pending(world.vaultId, 2)
				teamIds := pending(world.teamRecordId, 1)
				if life == "powerCut" {
					medium.SidecarStore = powerCut()
				}
				if life != "same" {
					record = device.cold()
				} else {
					medium.conflict.Store(true)
					err := record.PrepareDirectWrites(t.Context())
					medium.conflict.Store(false)
					if !errors.Is(err, sidecar.ErrRecordChainCorrupt) {
						t.Fatalf("changed last journal passed recovery: %v", err)
					}
				}
				medium.armed.Store(true)
				if spooled {
					if err := record.PrepareDirectWrites(t.Context()); !errors.Is(err, sidecar.ErrSidecarStoreFailed) {
						t.Fatalf("unresolved removal passed startup: %v", err)
					}
				} else if err := record.Land(t.Context(), refs); !errors.Is(err, sidecar.ErrRecordNotLanded) {
					t.Fatalf("unresolved removal released a write-ahead act: %v", err)
				}
				if medium.armed.Load() || len(world.storedEntries(device.sidecarId)) != 0 ||
					len(world.teamDeposits(device.sidecarId, admin.sidecarId)) != 0 {
					t.Fatal("capture removal was skipped or a destination was delivered early")
				}
				if err := record.PrepareDirectWrites(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := record.DrainSpool(t.Context()); err != nil || device.spool.waitingCount() != 0 {
					t.Fatalf("cursor recovery: %v", err)
				}
				next, err := record.Writer().Append(drafts[1])
				if err != nil || len(next) != 3 || next[0].Seq != 3 || next[1].Seq != 2 || next[2].Seq != 4 {
					t.Fatalf("next capture: %v, %v", next, err)
				}
				if err := record.Land(t.Context(), append(refs, next...)); err != nil {
					t.Fatal(err)
				}
				if err := device.open().Flush(t.Context()); err != nil {
					t.Fatal(err)
				}
				vault := world.storedEntries(device.sidecarId)
				team := world.teamDeposits(device.sidecarId, admin.sidecarId)
				if len(vault) != 4 || len(team) != 2 ||
					!bytes.Equal(vault[0].header.GetEntryId(), vaultIds[0][:]) ||
					!bytes.Equal(vault[1].header.GetEntryId(), vaultIds[1][:]) ||
					!bytes.Equal(team[0].header.Header.GetEntryId(), teamIds[0][:]) {
					t.Fatalf("capture lost, changed or repeated: %d vault and %d team entries", len(vault), len(team))
				}
			}(t)
		}
	}
}
