//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

func mergeMembershipInput() *recordMergeSnapshot {
	gone := &RecordReadEntry{EntryId: Id{1}, State: RecordEntryErased}
	expired := &RecordReadEntry{EntryId: Id{2}, State: RecordEntryExpired}
	live := &RecordReadEntry{EntryId: Id{3}, State: RecordEntryLive}
	return &recordMergeSnapshot{
		ordered: []*RecordReadEntry{gone, live, expired, gone},
		leafEntries: map[[sha256.Size]byte]*RecordReadEntry{
			{}: nil, {1}: gone, {1, 31: 1}: expired, {3}: live,
		},
		erasedEntryIds: map[Id]bool{{1}: true, {4}: true, {5}: false},
	}
}

func mergeMembershipFiles(t *testing.T, store SidecarStore, count int) {
	t.Helper()
	if files, err := scratchStoreOf(store).List(blobDirectory); err != nil || len(files) != count {
		t.Fatalf("scratch has %d files, want %d, err %v", len(files), count, err)
	}
}

func TestRecordMergeMembershipParity(t *testing.T) {
	ctx := t.Context()
	disk := evsTestDiskStore(t)
	memory := newEvsTestStore(t)
	reference := mergeMembershipInput()
	reference.releasePlaces()
	for _, tc := range []struct {
		name    string
		store   SidecarStore
		limit   int64
		indexed bool
		files   int
	}{
		{name: "disk", store: disk, limit: 0, indexed: true, files: 2},
		{name: "within budget", store: disk, limit: DefaultRecordMergeSettings().MemoryByteCount, indexed: true, files: 0},
		{name: "memory", store: memory, limit: 0, indexed: false, files: 0},
		{name: "unknown", store: &mergeOrderScratch{SidecarStore: scratchStoreOf(disk)}, limit: 0, indexed: false, files: 0},
	} {
		func(t *testing.T) {
			t.Logf("case %v", tc.name)
			run := &recordVaultMerge{scratch: tc.store, budget: NewBlobBudget(tc.limit), limits: &RecordMergeSettings{OrderRunEntryCount: 2}}
			input := mergeMembershipInput()
			index, err := run.membership(ctx, input)
			if err != nil {
				t.Fatal(err)
			}
			defer index.close()
			if tc.indexed {
				if index.retained != nil || input.ordered != nil || input.erasedEntryIds != nil || input.leafEntries != nil ||
					index.ids.data.Size() != 3*sha256.Size || index.leaves.data.Size() != 4*sha256.Size {
					t.Fatal("snapshot retained or wrong number of distinct keys")
				}
			} else if index.retained != input || input.leafEntries == nil || input.ordered != nil || index.ids != nil || index.leaves != nil {
				t.Fatal("expected the original maps")
			}
			mergeMembershipFiles(t, tc.store, tc.files)
			// Include a nil lost leaf, a common full prefix, an unmatched erasure and live ids.
			for _, key := range [][sha256.Size]byte{{}, {1}, {1, 31: 1}, {1, 31: 2}, {2}, {3}, {4}, {5}, {255}} {
				if got, err := index.holds(ctx, key); err != nil || got != reference.holds(key) {
					t.Fatalf("leaf %x got %v, %v", key, got, err)
				}
				id := Id{key[0]}
				if got, err := index.erased(ctx, id); err != nil || got != reference.erased(id) {
					t.Fatalf("id %x got %v, %v", id, got, err)
				}
			}
			if err := index.close(); err != nil {
				t.Fatal(err)
			}
			if err := index.close(); err != nil {
				t.Fatal(err)
			}
			if _, err := index.holds(ctx, [sha256.Size]byte{}); !errors.Is(err, ErrBlobClosed) {
				t.Fatal(err)
			}
			if _, err := index.erased(ctx, Id{1}); !errors.Is(err, ErrBlobClosed) {
				t.Fatal(err)
			}
			if left := run.budget.left.Load(); left != tc.limit {
				t.Fatalf("retained %d bytes", tc.limit-left)
			}
			mergeMembershipFiles(t, tc.store, 0)
		}(t)
	}
}

func mergeMembershipKey(n int) [sha256.Size]byte {
	var key [sha256.Size]byte
	binary.BigEndian.PutUint64(key[sha256.Size-8:], uint64(n))
	return key
}

func TestRecordMergeMembershipSeeks(t *testing.T) {
	ctx := t.Context()
	scratch := scratchStoreOf(evsTestDiskStore(t))
	store := &mergeOrderScratch{SidecarStore: scratch}
	run := &recordVaultMerge{scratch: store, budget: NewBlobBudget(0), limits: DefaultRecordMergeSettings()}
	const page = blobChunkByteCount / sha256.Size
	const n = 2*page + 3
	source := func(emit mergeOrderVisit) error {
		for i := n; i > 0; i-- {
			if err := emit(mergeOrderRow{Leaf: mergeMembershipKey(2 * i)}); err != nil {
				return err
			}
		}
		return nil
	}
	// A sparse id set can have far fewer rows than the upper bound. Repeat with a two-chunk span.
	for _, upper := range []uint64{n, uint64(page*run.limits.OrderRunEntryCount + 1)} {
		index, err := run.buildIndex(ctx, upper, source)
		if err != nil {
			t.Fatal(err)
		}
		chunks := 1
		if upper > n {
			chunks = 2
		}
		if index.span != int64(chunks*blobChunkByteCount) || len(index.fences) != (3+chunks-1)/chunks ||
			cap(index.fences) > run.limits.OrderRunEntryCount || index.data.Size() != n*sha256.Size {
			t.Fatal("span, fences or count changed")
		}
		mergeMembershipFiles(t, scratch, 3)
		// Exact fence, final partial chunk, backwards across boundaries, repeated visits, adjacent misses.
		for _, q := range []int{2*page + 2, 2 * n, 2, 2*n - 1, 2 * page, 2, 0, 2*n + 2, 4*page + 2, 4*page + 1} {
			store.opens = 0
			got, err := index.has(ctx, mergeMembershipKey(q))
			if err != nil || got != (q >= 2 && q <= 2*n && q%2 == 0) || store.opens < 1 || store.opens > chunks {
				t.Fatalf("query %d got %v, opens %d, err %v", q, got, store.opens, err)
			}
		}
		store.fail = "read"
		if got, err := index.has(ctx, index.fences[0]); got || !errors.Is(err, errMergeOrderStop) {
			t.Fatalf("fence bypassed read failure %v %v", got, err)
		}
		store.fail = ""
		canceled, cancel := context.WithCancel(ctx)
		store.onOpen = cancel
		if got, err := index.has(canceled, mergeMembershipKey(2*n-2)); got || !errors.Is(err, context.Canceled) {
			t.Fatalf("last read returned %v %v", got, err)
		}
		store.onOpen = nil
		store.opens = 0
		if _, err := index.has(canceled, index.fences[0]); !errors.Is(err, context.Canceled) || store.opens != 0 {
			t.Fatal("opened after cancellation")
		}
		if err := index.close(); err != nil {
			t.Fatal(err)
		}
		mergeMembershipFiles(t, scratch, 0)
	}
}

type mergeMembershipFault struct {
	SidecarStore
	created int
	failAt  int
}

type mergeMembershipWriter struct{ SidecarStoreWriter }

func (self *mergeMembershipWriter) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	return errMergeOrderStop
}

func (self *mergeMembershipFault) Create(name string) (SidecarStoreWriter, error) {
	self.created++
	writer, err := self.SidecarStore.Create(name)
	if err == nil && self.created == self.failAt {
		return &mergeMembershipWriter{SidecarStoreWriter: writer}, nil
	}
	return writer, err
}

func TestRecordMergeMembershipCleanup(t *testing.T) {
	ctx := t.Context()
	scratch := scratchStoreOf(evsTestDiskStore(t))
	run := &recordVaultMerge{budget: NewBlobBudget(0), limits: DefaultRecordMergeSettings()}
	// One sorted run and one compacted file per table. Fail after each possible commit.
	for at := 1; at <= 4; at++ {
		fault := &mergeMembershipFault{SidecarStore: scratch, failAt: at}
		run.scratch = fault
		input := mergeMembershipInput()
		index, err := run.diskMembership(ctx, input)
		if !errors.Is(err, errMergeOrderStop) || index != nil || fault.created != at ||
			input.leafEntries != nil || input.erasedEntryIds != nil || input.ordered != nil {
			t.Fatalf("commit %d, created %d, err %v", at, fault.created, err)
		}
		mergeMembershipFiles(t, scratch, 0)
	}
	store := &mergeOrderScratch{SidecarStore: scratch}
	run.scratch = store
	// Abort a partially committed run before the source has finished.
	index, err := run.buildIndex(ctx, 1024, func(emit mergeOrderVisit) error {
		for i := range 1024 {
			if err := emit(mergeOrderRow{Leaf: mergeMembershipKey(i)}); err != nil {
				return err
			}
		}
		mergeMembershipFiles(t, scratch, 1)
		return errMergeOrderStop
	})
	if index != nil || !errors.Is(err, errMergeOrderStop) {
		t.Fatalf("partial run got %v %v", index, err)
	}
	mergeMembershipFiles(t, scratch, 0)
	retry, err := run.diskMembership(ctx, mergeMembershipInput())
	if err != nil {
		t.Fatal(err)
	}
	mergeMembershipFiles(t, scratch, 2)
	store.fail = "remove acknowledgement"
	if err := retry.close(); !errors.Is(err, errMergeOrderStop) {
		t.Fatal(err)
	}
	mergeMembershipFiles(t, scratch, 0)
}

func TestRecordMergeMembershipFilingOrder(t *testing.T) {
	ctx := t.Context()
	id, leaf := Id{7}, mergeMembershipKey(9)
	for _, tc := range []struct {
		name                   string
		keyed, existing, taken bool
		fail                   string
		want                   string
		keepKey, held          bool
	}{
		{name: "erased", keyed: true, existing: false, taken: false, fail: "", want: "EH", keepKey: false, held: false},
		{name: "live", keyed: true, existing: false, taken: false, fail: "", want: "EH", keepKey: true, held: false},
		{name: "already held", keyed: true, existing: false, taken: false, fail: "", want: "EH", keepKey: true, held: true},
		{name: "stream", keyed: true, existing: true, taken: false, fail: "", want: "E", keepKey: true, held: true},
		{name: "taken", keyed: true, existing: false, taken: true, fail: "", want: "E", keepKey: true, held: true},
		{name: "keyless", keyed: false, existing: false, taken: false, fail: "", want: "H", keepKey: false, held: false},
		{name: "keyless duplicate", keyed: false, existing: false, taken: true, fail: "", want: "", keepKey: false, held: true},
		{name: "early failure", keyed: true, existing: false, taken: false, fail: "E", want: "E", keepKey: false, held: false},
		{name: "duplicate failure", keyed: true, existing: false, taken: true, fail: "E", want: "E", keepKey: false, held: false},
		{name: "late failure", keyed: true, existing: false, taken: false, fail: "H", want: "EH", keepKey: false, held: false},
	} {
		func(t *testing.T) {
			t.Logf("case %v", tc.name)
			stream := &recordMergeStreamRead{leaves: map[[sha256.Size]byte]bool{leaf: tc.existing}, taken: map[[sha256.Size]byte]bool{leaf: tc.taken}}
			calls := ""
			ingest := &recordMergeIngest{
				erased: func(c context.Context, k Id) (bool, error) {
					if c != ctx || k != id {
						t.Fatal("erasure argument")
					}
					calls += "E"
					if tc.fail == "E" {
						return false, errMergeOrderStop
					}
					return tc.name == "erased", nil
				},
				holds: func(c context.Context, k [sha256.Size]byte) (bool, error) {
					if c != ctx || k != leaf {
						t.Fatal("leaf argument")
					}
					calls += "H"
					if tc.fail == "H" {
						return false, errMergeOrderStop
					}
					return tc.name == "already held", nil
				},
			}
			keyed, held, err := ingest.filingState(ctx, stream, tc.keyed, id, leaf)
			if calls != tc.want || keyed != tc.keepKey || held != tc.held || (tc.fail == "" && err != nil) || (tc.fail != "" && !errors.Is(err, errMergeOrderStop)) {
				t.Fatalf("calls %q, keyed %v held %v err %v", calls, keyed, held, err)
			}
		}(t)
	}
}

// RecordMergeMembershipStoreForTest lets the external merge fixture use the same sealed disk store.
func RecordMergeMembershipStoreForTest(t *testing.T) SidecarStore {
	t.Helper()
	return evsTestDiskStore(t)
}
