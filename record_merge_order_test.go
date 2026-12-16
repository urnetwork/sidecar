//go:build !ios_extension && !sidecar_http

// Compare the production order against the former exposed-head selector.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"testing"
)

// The former vault order, independent of the two-pass comparator.
func mergeOrderReference(rows []mergeOrderRow) []mergeOrderRow {
	writers := map[Id][]mergeOrderRow{}
	for _, row := range rows {
		writers[row.Writer] = append(writers[row.Writer], row)
	}
	for _, entries := range writers {
		slices.SortFunc(entries, func(a mergeOrderRow, b mergeOrderRow) int {
			if a.Seq != b.Seq {
				if a.Seq < b.Seq {
					return -1
				}
				return 1
			}
			return bytes.Compare(a.Leaf[:], b.Leaf[:])
		})
	}
	ordered := make([]mergeOrderRow, 0, len(rows))
	for len(ordered) < len(rows) {
		var next Id
		var nextEntry *mergeOrderRow
		for writerId, entries := range writers {
			if len(entries) == 0 {
				continue
			}
			head := &entries[0]
			if nextEntry == nil || head.Time < nextEntry.Time || (head.Time == nextEntry.Time && writerId.Cmp(next) < 0) {
				next, nextEntry = writerId, head
			}
		}
		ordered = append(ordered, *nextEntry)
		writers[next] = writers[next][1:]
	}
	return ordered
}

func mergeOrderInput(writer byte, seq uint64, leaf byte, time int64) mergeOrderRow {
	return mergeOrderRow{Writer: Id{writer}, Seq: seq, Leaf: [sha256.Size]byte{leaf}, Time: time}
}

func mergeOrderDiscovery(rows []mergeOrderRow) []mergeOrderRow {
	slices.Reverse(rows)
	for i := range rows {
		rows[i].Ordinal = uint64(i)
	}
	return rows
}

func mergeOrderExample() []mergeOrderRow {
	return mergeOrderDiscovery([]mergeOrderRow{
		mergeOrderInput('A', 1, 'a', 10),
		mergeOrderInput('A', 2, 'b', 2),
		mergeOrderInput('A', 2, 'c', 12),
		mergeOrderInput('A', 3, 'd', 7),
		mergeOrderInput('B', 1, 'e', 10),
		mergeOrderInput('B', 2, 'f', 5),
		mergeOrderInput('B', 3, 'g', 12),
		mergeOrderInput('D', 1, 'h', 9),
		mergeOrderInput('D', 2, 'i', 13),
	})
}

// Each set bit ends one page of the first sort. The state persists into
// the next page, even if a writer goes backwards across the boundary.
func mergeOrderPages(rows []mergeOrderRow, cuts int) []mergeOrderRow {
	ordered := slices.Clone(rows)
	slices.SortFunc(ordered, mergeOrderWriter)
	clock := &mergeOrderClock{}
	start := 0
	for end := 1; end <= len(ordered); end += 1 {
		if end == len(ordered) || cuts&(1<<(end-1)) != 0 {
			for i := start; i < end; i += 1 {
				ordered[i] = clock.next(ordered[i])
			}
			start = end
		}
	}
	slices.SortFunc(ordered, mergeOrderTime)
	for i := range ordered {
		ordered[i].High = 0
	}
	return ordered
}

func TestRecordMergeOrderClock(t *testing.T) {
	// All 1 + 3 + 9 + 27 histories per writer. Reverse discovery
	// and tie sequences in pairs while keeping every leaf distinct.
	histories := [][]int64{nil}
	start := 0
	for range 3 {
		end := len(histories)
		for _, prefix := range histories[start:end] {
			for _, stamp := range []int64{-2, 0, 3} {
				histories = append(histories, append(slices.Clone(prefix), stamp))
			}
		}
		start = end
	}
	count := 0
	for _, a := range histories {
		for _, b := range histories {
			for _, c := range histories {
				var rows []mergeOrderRow
				for writer, times := range [][]int64{a, b, c} {
					for i, stamp := range times {
						rows = append(rows, mergeOrderInput(byte(writer+1), uint64(1+i/2), byte(len(rows)+1), stamp))
					}
				}
				mergeOrderDiscovery(rows)
				want := mergeOrderReference(rows)
				if got := mergeOrderPages(rows, -1); !slices.Equal(got, want) {
					t.Fatalf("history %v %v %v gave %v, want %v", a, b, c, got, want)
				}
				count += 1
			}
		}
	}
	if count != 64000 {
		t.Fatalf("checked %d histories", count)
	}
}

func TestRecordMergeOrderCutsAndHeldLeaf(t *testing.T) {
	rows := mergeOrderExample()
	want := mergeOrderReference(rows)
	for cuts := 0; cuts < 1<<(len(rows)-1); cuts += 1 {
		if got := mergeOrderPages(rows, cuts); !slices.Equal(got, want) {
			t.Fatalf("cut mask %d gave %v, want %v", cuts, got, want)
		}
	}
	labels := func(input []mergeOrderRow) string {
		var leaves []byte
		for _, row := range input {
			leaves = append(leaves, row.Leaf[0])
		}
		return string(leaves)
	}
	held := func(row mergeOrderRow) bool { return row.Leaf[0] == 'a' }
	if labels(want) != "habefcdgi" || labels(slices.DeleteFunc(slices.Clone(want), held)) != "hbefcdgi" {
		t.Fatal("reference order or held-leaf projection changed")
	}
	if labels(mergeOrderPages(slices.DeleteFunc(slices.Clone(rows), held), -1)) != "bhefcdgi" {
		t.Fatal("the negative control no longer detects early filtering")
	}
	extreme := mergeOrderDiscovery([]mergeOrderRow{
		mergeOrderInput('A', 1, 'a', math.MinInt64),
		mergeOrderInput('A', 2, 'b', math.MaxInt64),
		mergeOrderInput('A', 3, 'c', math.MinInt64),
		mergeOrderInput('B', 1, 'd', math.MinInt64),
		mergeOrderInput('B', 2, 'e', math.MaxInt64),
	})
	if !slices.Equal(mergeOrderPages(extreme, -1), mergeOrderReference(extreme)) {
		t.Fatal("signed clock extremes changed order")
	}
}

var errMergeOrderStop = errors.New("merge order control stopped")

// The wrapped store is already the test network's scratch twin.
type mergeOrderScratch struct {
	SidecarStore
	fail   string
	opens  int
	onOpen func()
}

func (self *mergeOrderScratch) Open(name string) (io.ReadCloser, error) {
	self.opens += 1
	if self.fail == "read" {
		return nil, errMergeOrderStop
	}
	if self.onOpen != nil {
		self.onOpen()
	}
	return self.SidecarStore.Open(name)
}

func (self *mergeOrderScratch) Create(name string) (SidecarStoreWriter, error) {
	if self.fail == "write" && self.opens > 0 {
		return nil, errMergeOrderStop
	}
	return self.SidecarStore.Create(name)
}

func (self *mergeOrderScratch) Remove(name string) error {
	err := self.SidecarStore.Remove(name)
	if self.fail == "remove acknowledgement" {
		return errors.Join(err, errMergeOrderStop)
	}
	return err
}

func TestRecordMergeOrderRuns(t *testing.T) {
	scratch := scratchStoreOf(newEvsTestStore(t))
	rows := mergeOrderExample()
	want := mergeOrderReference(rows)
	for _, mode := range []string{"memory", "spill", "read", "write", "visit", "cancel", "remove acknowledgement"} {
		func(t *testing.T) {
			t.Logf("case %v", mode)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store := &mergeOrderScratch{SidecarStore: scratch, fail: mode}
			var limit int64
			if mode == "memory" {
				limit = DefaultRecordMergeSettings().MemoryByteCount
			}
			sorter := &mergeOrderRuns{rows: 2, store: store, budget: NewBlobBudget(limit)}
			source := func(emit mergeOrderVisit) error {
				for _, row := range rows {
					if err := emit(row); err != nil {
						return err
					}
				}
				return nil
			}
			var got []mergeOrderRow
			err := sorter.order(ctx, source, func(row mergeOrderRow) error {
				got = append(got, row)
				if mode == "visit" {
					return errMergeOrderStop
				}
				if mode == "cancel" {
					cancel()
				}
				return nil
			})
			switch mode {
			case "memory", "spill":
				if err != nil || !slices.Equal(got, want) || (mode == "spill") != (store.opens > 0) {
					t.Fatalf("got %v, opens %d, err %v", got, store.opens, err)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) || len(got) != 1 {
					t.Fatalf("cancel returned %v after %d rows", err, len(got))
				}
			default:
				if !errors.Is(err, errMergeOrderStop) || (mode == "visit" && len(got) != 1) || (mode != "visit" && len(got) != 0) {
					t.Fatalf("fault returned %v after %d rows", err, len(got))
				}
			}
			if left := sorter.budget.left.Load(); left != limit {
				t.Fatalf("budget retained %d bytes", limit-left)
			}
			if files, err := scratch.List(blobDirectory); err != nil || len(files) != 0 {
				t.Fatalf("scratch has %d files, err %v", len(files), err)
			}
		}(t)
	}
}

// One row crosses a chunk boundary. An error immediately after the
// chunk was committed must abort that transcript before any visit.
func TestRecordMergeOrderChunkAndAbort(t *testing.T) {
	scratch := scratchStoreOf(newEvsTestStore(t))
	sorter := &mergeOrderRuns{rows: 2, store: scratch, budget: NewBlobBudget(0)}
	count := 1 + blobChunkByteCount/binary.Size(mergeOrderRow{})
	for _, fail := range []bool{false, true} {
		source := func(emit mergeOrderVisit) error {
			for i := count; i > 0; i -= 1 {
				row := mergeOrderInput('A', uint64(i), 0, -int64(i))
				binary.BigEndian.PutUint64(row.Leaf[:], row.Seq)
				row.Ordinal = uint64(count - i)
				if err := emit(row); err != nil {
					return err
				}
			}
			if fail {
				return errMergeOrderStop
			}
			return nil
		}
		seen := 0
		err := sorter.order(t.Context(), source, func(row mergeOrderRow) error {
			seen += 1
			if row.Seq != uint64(seen) || row.Time != -int64(seen) || row.Ordinal != uint64(count-seen) {
				t.Fatalf("row %d was %v", seen, row)
			}
			return nil
		})
		if fail {
			if !errors.Is(err, errMergeOrderStop) || seen != 0 {
				t.Fatalf("aborted source returned %v after %d rows", err, seen)
			}
		} else if err != nil || seen != count {
			t.Fatalf("chunk crossing returned %v after %d rows", err, seen)
		}
		if files, err := scratch.List(blobDirectory); err != nil || len(files) != 0 {
			t.Fatalf("scratch has %d files, err %v", len(files), err)
		}
	}
}

// Arm a read fault on the next scratch open. Without cancellation the
// very next locator straddles two chunks and must reach that fault.
func TestRecordMergeOrderCancelReads(t *testing.T) {
	scratch := scratchStoreOf(newEvsTestStore(t))
	store := &mergeOrderScratch{SidecarStore: scratch}
	budget := NewBlobBudget(0)
	width := binary.Size(mergeOrderRow{})
	whole := blobChunkByteCount / width
	pass, err := writeBlob(store, budget, func(writer *BlobWriter) error {
		for i := 1; i <= whole+1; i += 1 {
			row := mergeOrderInput('A', uint64(i), 0, int64(i))
			binary.BigEndian.PutUint64(row.Leaf[:], row.Seq)
			if err := binary.Write(writer, binary.BigEndian, row); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pass.Close(); err != nil {
			t.Error(err)
		}
		if files, err := scratch.List(blobDirectory); err != nil || len(files) != 0 || budget.left.Load() != 0 {
			t.Errorf("after close got %d files, %d budget bytes, err %v", len(files), budget.left.Load(), err)
		}
	}()
	if pass.chunkCount != 2 || whole*width == blobChunkByteCount {
		t.Fatal("expected a row spanning two stored chunks")
	}
	empty := BlobSection(pass, 0, 0)
	first := BlobSection(pass, 0, int64(width))
	noVisit := func(mergeOrderRow) error {
		t.Fatal("visited a canceled head")
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	store.fail = "read"
	if err := mergeOrderPair(ctx, first, first, mergeOrderWriter, noVisit); err != context.Canceled || store.opens != 0 {
		t.Errorf("already canceled got %d opens, err %v", store.opens, err)
	}
	if err := mergeOrderPair(ctx, empty, empty, mergeOrderWriter, noVisit); err != context.Canceled {
		t.Errorf("empty pair got %v", err)
	}

	// The first open succeeds and cancels before the second head.
	between, stopBetween := context.WithCancel(t.Context())
	defer stopBetween()
	store.opens, store.fail = 0, ""
	store.onOpen = func() {
		store.fail = "read"
		stopBetween()
	}
	if err := mergeOrderPair(between, first, first, mergeOrderWriter, noVisit); err != context.Canceled || store.opens != 1 {
		t.Errorf("between heads got %d opens, err %v", store.opens, err)
	}
	store.onOpen = nil

	for _, stop := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		store.opens, store.fail = 0, ""
		seen := 0
		err := mergeOrderPair(ctx, pass, empty, mergeOrderWriter, func(row mergeOrderRow) error {
			seen += 1
			if row.Seq != uint64(seen) {
				t.Fatalf("row %d has sequence %d", seen, row.Seq)
			}
			if seen == whole {
				store.fail = "read"
				if stop {
					cancel()
				}
			}
			return nil
		})
		cancel()
		if stop {
			if err != context.Canceled || seen != whole || store.opens != 1 {
				t.Errorf("canceled boundary got %d rows, %d opens, err %v", seen, store.opens, err)
			}
		} else if err != errMergeOrderStop || seen != whole || store.opens != 2 {
			t.Errorf("live boundary got %d rows, %d opens, err %v", seen, store.opens, err)
		}
	}

	last, stopLast := context.WithCancel(t.Context())
	defer stopLast()
	store.opens, store.fail = 0, ""
	err = mergeOrderPair(last, empty, first, mergeOrderWriter, func(mergeOrderRow) error {
		stopLast()
		return nil
	})
	if err != context.Canceled || store.opens != 1 {
		t.Errorf("last visit got %d opens, err %v", store.opens, err)
	}
}

// An empty source has no emit callback to observe cancellation.
func TestRecordMergeOrderCancelEmpty(t *testing.T) {
	scratch := scratchStoreOf(newEvsTestStore(t))
	store := &mergeOrderScratch{SidecarStore: scratch, fail: "read"}
	sorter := &mergeOrderRuns{rows: 2, store: store, budget: NewBlobBudget(0)}
	for _, mode := range []string{"live", "before", "during"} {
		ctx, cancel := context.WithCancel(t.Context())
		if mode == "before" {
			cancel()
		}
		calls := 0
		err := sorter.each(ctx, func(mergeOrderVisit) error {
			calls += 1
			if mode == "during" {
				cancel()
			}
			return nil
		}, mergeOrderWriter, func(mergeOrderRow) error {
			t.Fatal("visited an empty source")
			return nil
		})
		cancel()
		if mode == "live" {
			if err != nil || calls != 1 {
				t.Errorf("live empty source got %d calls, err %v", calls, err)
			}
		} else if !errors.Is(err, context.Canceled) || (mode == "before" && calls != 0) || (mode == "during" && calls != 1) {
			t.Errorf("%s empty source got %d calls, err %v", mode, calls, err)
		}
		if files, err := scratch.List(blobDirectory); err != nil || len(files) != 0 || store.opens != 0 || sorter.budget.left.Load() != 0 {
			t.Fatalf("%s got %d files, %d opens, %d budget bytes, err %v", mode, len(files), store.opens, sorter.budget.left.Load(), err)
		}
	}
}
