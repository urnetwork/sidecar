//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"math"
	"reflect"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestCommunitySessionCapUsesIslandDuringPendingUpgrade(t *testing.T) {
	sidecar, deviceId := newStorageCurrentTestSidecar(t)
	genesis := storageCurrentTestGenesis("session store")
	sidecar.SetCurrentStoreGenesis(genesis)
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})

	status, err := sidecar.sessionStoreStatus(t.Context())
	if status == nil || status.StoreMode != StorageModeIsland || status.HolderId != deviceId ||
		!bytes.Equal(status.StoreGenesisSha256, genesis) || !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("the unopened island in use during an upgrade: %+v, %v", status, err)
	}

	sidecar.CompleteStoreMove()
	if status, err := sidecar.sessionStoreStatus(t.Context()); status != nil || err != nil {
		t.Fatalf("the hosted store after the move: %+v, %v", status, err)
	}
}

// Returning to the same ref after a change does not revalidate a check taken before the move.
func TestCommunitySessionCapSelectionChanges(t *testing.T) {
	sidecar, _ := newStorageCurrentTestSidecar(t)
	first := storageCurrentTestGenesis("first status")
	sidecar.SetCurrentStoreGenesis(first)
	mode, selection := sidecar.sessionStoreSelection()
	caps := &SessionCaps{sources: &SessionCapSources{storeSelection: sidecar.sessionStoreSelection}}
	state := &SessionCapState{selection: selection, StoreSize: SessionStoreSizeCap}
	if mode != StorageModeIsland || !caps.active(state) || caps.active(nil) {
		t.Fatalf("first selection %s %d", mode, selection)
	}
	sidecar.SetCurrentStoreGenesis(storageCurrentTestGenesis("second status"))
	sidecar.SetCurrentStoreGenesis(first)
	if caps.active(state) {
		t.Fatal("reused a status across two changes of store")
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	sidecar.CompleteStoreMove()
	if caps.active(state) || !caps.active(&SessionCapState{}) {
		t.Fatal("hosted store kept a previous holder's check")
	}
}

// Large padded sizes in the listing must not wrap a run or group behind a smaller one in the warning.
func TestCommunitySessionCapLargeHistorySizes(t *testing.T) {
	vaultId := Id{1}
	log := &recordReadLog{}
	reader := &RecordReader{logs: map[Id]*recordReadLog{vaultId: log}}
	add := func(run, group byte, kind RecordKind, size uint64) {
		log.ordered = append(log.ordered, &RecordReadEntry{
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(kind), RunId: Id{run}.Bytes(), AgentId: Id{group}.Bytes(),
				WriterSidecarId: Id{group}.Bytes(), TimeMillis: int64(run),
			}},
			BodyApart: true, State: RecordEntryDeferred,
			Copies: []*RecordEntryCopy{{BodyVersion: 1, BodyByteCount: size}},
		})
	}
	for _, kind := range []RecordKind{RecordKindSessionEntry, RecordKindSessionBlob} {
		add(1, 9, kind, math.MaxInt64-1)
		add(1, 9, kind, 2)
		add(2, 9, kind, 5)
		add(3, 8, kind, 10)
	}
	totals, err := sessionVaultTotals(reader, vaultId)
	if err != nil {
		t.Fatal(err)
	}
	history, vault := totals.history, totals.vault
	settings := DefaultSessionSettings()
	settings.WarningRunCount = 1
	storage := &SessionStorage{record: &SidecarRecord{reader: reader}, settings: settings}
	state := &SessionCapState{StoreSize: SessionStoreSizeCap, MemberShare: 1, MemberUsed: history, NetworkUsed: vault}
	caps := &SessionCaps{settings: settings}
	caps.setCaps(state, math.MaxInt64)
	sizes := &SessionSizes{LogId: vaultId, Caps: state}
	storage.sizeRuns(sizes, &SessionSizesFilter{})
	if history != math.MaxInt64 || vault != history || sizes.VaultByteCount != vault || sizes.NodeByteCount != history || sizes.BlobByteCount != history {
		t.Fatalf("vault %d, nodes %d, blobs %d, want %d each", sizes.VaultByteCount, sizes.NodeByteCount, sizes.BlobByteCount, history)
	}
	if len(sizes.Runs) != 3 || sizes.Runs[0].RunId != (Id{3}) || sizes.Runs[0].ByteCount() != 20 ||
		len(sizes.Largest) != 1 || sizes.Largest[0].RunId != (Id{1}) {
		t.Fatalf("newest and largest runs %+v", sizes)
	}
	largest := sizes.Largest[0]
	if largest.NodeByteCount != history || largest.BlobByteCount != history || largest.ByteCount() != history {
		t.Fatalf("largest run %+v", largest)
	}
	for _, groups := range [][]*SessionSizeGroup{sizes.ByAgent, sizes.ByDevice} {
		if len(groups) != 2 || groups[0].Id != (Id{9}) || groups[0].RunCount != 2 ||
			groups[0].NodeByteCount != history || groups[0].BlobByteCount != history {
			t.Fatalf("groups %+v", groups)
		}
	}
	// A tied run sorts by id. The warning and group totals still cover runs outside the filter.
	add(4, 9, RecordKindSessionBlob, math.MaxInt64)
	filtered := &SessionSizes{LogId: vaultId, Caps: state}
	runId := Id{3}
	storage.sizeRuns(filtered, &SessionSizesFilter{BySize: true, RunId: &runId})
	if len(filtered.Runs) != 1 || filtered.Runs[0].RunId != runId || len(filtered.Largest) != 1 ||
		filtered.Largest[0].RunId != (Id{1}) || len(filtered.ByAgent) != 2 || filtered.ByAgent[0].RunCount != 3 ||
		filtered.VaultByteCount != vault {
		t.Fatalf("filtered view %+v", filtered)
	}
}

// The oldest blobs may be anywhere in the reader's order. Equal push times break by id.
// New entries discovered during the expiry are outside the person's confirmed selection.
func TestCommunitySessionCapExpiryBatches(t *testing.T) {
	vaultId := NewId()
	log := &recordReadLog{}
	reader := &RecordReader{logs: map[Id]*recordReadLog{vaultId: log}}
	add := func(id byte, push int64, kind RecordKind) {
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{id}, PushTimeMillis: push, Body: make([]byte, id),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind)}},
		})
	}
	add(7, 50, RecordKindSessionBlob)
	add(5, 10, RecordKindSessionBlob)
	add(3, 10, RecordKindSessionBlob)
	add(2, 1, RecordKindSessionEntry)
	add(1, 11, RecordKindSessionBlob)
	add(6, 25, RecordKindSessionBlob)
	window := sessionExpiryWindow{}
	for i, want := range [][]byte{{3, 5}, {1, 6}, {7}, {}} {
		page := window.next(reader, vaultId, 2)
		if len(page) != len(want) {
			t.Fatalf("page %d: %+v, want %v", i, page, want)
		}
		for j, id := range want {
			if page[j].entryId != (Id{id}) || page[j].size != int64(id) {
				t.Fatalf("page %d: %+v, want %v", i, page, want)
			}
		}
		add(10+byte(i), 15, RecordKindSessionBlob)
	}
}

// The vault holds eight MiB of signed headers before the measurement. A copy of every entry,
// as Entries made before each cap check and selection, would exceed the budget.
func TestCommunitySessionCapVaultWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	vaultId := NewId()
	log := &recordReadLog{}
	reader := &RecordReader{logs: map[Id]*recordReadLog{vaultId: log}}
	const count = 16 * 1024
	for i := range count {
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{byte(i >> 8), byte(i)}, SignedBytes: make([]byte, 512),
			PushTimeMillis: int64(count - i), Body: []byte{1},
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindSessionBlob)}},
		})
	}
	valid := true
	growth := evsHeapGrowthWhile(t, func() {
		for range 8 {
			totals, err := sessionVaultTotals(reader, vaultId)
			history, vault := totals.history, totals.vault
			window := sessionExpiryWindow{}
			page := window.next(reader, vaultId, 64)
			valid = valid && err == nil && history == count*513 && vault == history && len(page) == 64 && page[0].pushed == 1 && page[63].pushed == 64
		}
	})
	runtime.KeepAlive(reader)
	if !valid || growth > evsTestWorkingSetByteCount {
		t.Fatalf("count and oldest page valid %v, heap growth %d", valid, growth)
	}
}

// StatusUnavailable must stop the public size view even when Check
// returns a non-nil state. A verified count permits the same vault.
func TestSessionSizesHolderCount(t *testing.T) {
	_, record, streams := testPinFetch(t, StorageModeIsland)
	counted := false
	caps, err := NewSessionCaps(&SessionCapsArgs{
		Record: record,
		Sources: &SessionCapSources{
			StorageLimit: func(context.Context) (int64, error) {
				return 0, errors.New("unexpected hosted limit")
			},
			StoreStatus: func(context.Context) (*SessionStoreStatus, error) {
				return &SessionStoreStatus{CapBytes: 1 << 30, StoreCounted: counted}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	storage, err := NewSessionStorage(&SessionStorageArgs{Record: record, Caps: caps})
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := storage.Sizes(t.Context(), nil); !errors.Is(err, ErrSessionStoreCounting) || rows != nil || !caps.Capped() {
		t.Fatalf("unverified count exposed sizes: %+v, %v", rows, err)
	}
	counted = true
	rows, err := storage.Sizes(t.Context(), nil)
	want := int64(len(streams.notes[0].Signed) + len(streams.notes[1].Signed) + 2*4096)
	if err != nil || rows == nil || rows.Caps == nil || rows.Caps.StatusUnavailable || caps.Capped() ||
		rows.VaultByteCount != want || rows.Caps.MemberUsed != want {
		t.Fatalf("verified count and enrolled listings: %+v, %v, want %d bytes", rows, err, want)
	}
}

// A store lookup may retire the owner after sampling but before a
// replacement cap could clear a hold. No admission survives the callback.
func TestSessionVaultTotalsStoreCallback(t *testing.T) {
	args, streams := testPayloadSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
	if !world.tick(t).Capped() {
		t.Fatal("missing initial hold")
	}
	world.limit = -1
	calls := 0
	caps := world.storage.caps
	caps.sources.StoreStatus = func(context.Context) (*SessionStoreStatus, error) {
		calls++
		if !g.reader.stateLock.TryLock() {
			t.Fatal("store status under reader lock")
		}
		g.reader.stateLock.Unlock()
		if !g.lock.TryLock() {
			t.Fatal("store status under owner lock")
		}
		refs := g.refs
		g.lock.Unlock()
		if refs != 1 {
			t.Fatalf("store status retained a payload lease, references %d", refs)
		}
		if err := g.close(); err != nil {
			t.Fatal(err)
		}
		return nil, nil
	}
	if state, err := caps.Check(t.Context()); state != nil || err != errRecordPayloadMode || calls != 0 {
		t.Fatalf("ordinary check reached a reserved vault: %+v, %v, calls %d", state, err, calls)
	}
	world.refused(t, t.Context(), ErrBlobClosed, 1)
	world.refused(t, t.Context(), ErrBlobClosed, 0)
	if calls != 1 {
		t.Fatalf("store lookups %d, want one for the admitted sample", calls)
	}
}

// The underlying sealed store supplies the real bounded journal count.
// Keep the existing observer for the held-body list.
type testSessionTotalsJournal struct {
	*testSessionTotalsStore
	sessionJournalCounter
}

// A holder sample that goes stale while the caps read it, in six ways, each a case of the table run in order (a
// positive case is a table loop, never a subtest): the generation retired, its genesis unknown on first use, the
// check cancelled, the holder's status refused, another store generation and an older selection. None changes the
// view, and only those of the current store hold history.
func TestSessionVaultTotalsStaleHolderCount(t *testing.T) {
	for _, scenario := range []string{"retired", "first-use", "cancelled", "refused", "other-generation", "old-selection"} {
		testSessionVaultTotalsStaleHolderCount(t, scenario)
	}
}

// One case of TestSessionVaultTotalsStaleHolderCount, every failure naming it.
func testSessionVaultTotalsStaleHolderCount(t *testing.T, scenario string) {
	args, streams := testPayloadSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatalf("%s: %v", scenario, err)
	}
	t.Cleanup(func() { g.close() })
	record := testPrivateLiveHold(t, g).record
	world := newTestSessionTotals(t, record)
	record.writer.store = &testSessionTotalsJournal{testSessionTotalsStore: world.store,
		sessionJournalCounter: world.store.SidecarStore.(sessionJournalCounter)}
	caps := world.storage.caps
	caps.store = world.store
	status := SessionStoreStatus{HolderId: Id{9}, StoreMode: StorageModeIsland, selection: 1,
		DiskBytes: 1 << 30, FreeBytes: 1 << 30, StoreGenesisSha256: bytes.Repeat([]byte{1}, 32)}
	if scenario == "first-use" {
		status.StoreGenesisSha256 = nil
	}
	var during func()
	caps.sources.storeSelection = func() (StorageMode, uint64) { return StorageModeIsland, 1 }
	caps.sources.StoreStatus = func(context.Context) (*SessionStoreStatus, error) {
		if during != nil {
			during()
		}
		snapshot := status
		if scenario == "refused" && during != nil {
			return &snapshot, errors.New("holder status refused")
		}
		return &snapshot, nil
	}
	if state, err := world.storage.Tick(t.Context()); err != nil || state == nil ||
		state.StoreSize != SessionStoreSizeDisk || state.Capped() || record.writer.historyBytesLeft(g.logId) <= 0 {
		t.Fatalf("%s: missing initial disk allowance: %+v, %v", scenario, state, err)
	}
	before, lists := caps.State(), world.store.lists
	status.CapBytes = 1 << 30
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	want := ErrBlobClosed
	observed := false
	during = func() {
		if err := g.close(); err != nil {
			t.Fatalf("%s: %v", scenario, err)
		}
	}
	switch scenario {
	case "first-use":
		status.StoreGenesisSha256 = bytes.Repeat([]byte{1}, 32)
	case "refused":
		caps.sources.QueuedBytes = func() (int64, error) {
			if !observed {
				observed = true
				if record.writer.historyBytesLeft(g.logId) != 0 {
					t.Fatalf("%s: writer still open at the queue callback", scenario)
				}
			}
			return 0, nil
		}
	case "other-generation":
		status.StoreGenesisSha256 = bytes.Repeat([]byte{2}, 32)
	case "old-selection":
		status.selection = 2
	case "cancelled":
		during, want = cancel, context.Canceled
	}
	state, err := world.storage.Tick(ctx)
	if state != nil || !errors.Is(err, want) || world.store.lists != lists || !reflect.DeepEqual(caps.State(), before) {
		t.Fatalf("%s: refused sample changed the view or overflow: %+v, %v", scenario, state, err)
	}
	if scenario == "refused" && !observed {
		t.Fatalf("%s: queue callback was skipped", scenario)
	}
	hold := scenario != "other-generation" && scenario != "old-selection"
	if room := record.writer.historyBytesLeft(g.logId); (room == 0) != hold || caps.Capped() != hold ||
		record.writer.holdBodies(g.logId) != hold {
		t.Fatalf("%s: writer has %d bytes after incomplete count, want hold %t", scenario, room, hold)
	}
	if scenario == "cancelled" {
		during, status.StoreCounted = nil, true
		if state, err := world.storage.Tick(t.Context()); err != nil || state == nil || state.StatusUnavailable ||
			state.StoreSize != SessionStoreSizeCap || record.writer.historyBytesLeft(g.logId) <= 0 {
			t.Fatalf("%s: current counted sample did not supersede the hold: %+v, %v", scenario, state, err)
		}
	}
}
