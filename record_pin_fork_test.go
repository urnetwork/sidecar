package sidecar

import (
	"crypto/sha256"
	"math/rand/v2"
	"testing"
)

// An entry of a writer's chain, by what it signs.
type testChainEntry struct {
	seq        uint64
	prev, leaf [sha256.Size]byte
}

// Every order of entries.
func testChainOrders(entries []testChainEntry) [][]testChainEntry {
	if len(entries) == 0 {
		return [][]testChainEntry{nil}
	}
	var orders [][]testChainEntry
	for index, entry := range entries {
		rest := append(append([]testChainEntry{}, entries[:index]...), entries[index+1:]...)
		for _, order := range testChainOrders(rest) {
			orders = append(orders, append([]testChainEntry{entry}, order...))
		}
	}
	return orders
}

// Where a chain forks is the lowest seq its writer signed two entries for, read or named by a prev, whatever order the
// entries are read in and whichever are missing.
func TestRecordReadChainForksAtOneSeqInEveryOrder(t *testing.T) {
	random := rand.New(rand.NewPCG(53, 2))
	forked, whole := 0, 0
	for tree := range 120 {
		// a writer's branches: each entry extends the first entry, an earlier one, or most often the last
		var all []testChainEntry
		for index := range byte(7) {
			entry := testChainEntry{seq: 1, leaf: sha256.Sum256([]byte{byte(tree), index})}
			if index != 0 {
				parent := all[len(all)-1]
				if random.IntN(6) == 0 {
					parent = all[random.IntN(len(all))]
				}
				entry.seq, entry.prev = parent.seq+1, parent.leaf
			}
			all = append(all, entry)
		}
		// some never arrive
		var entries []testChainEntry
		for _, entry := range all {
			if len(entries) < 5 && random.IntN(4) != 0 {
				entries = append(entries, entry)
			}
		}
		signed, lowest := map[uint64][sha256.Size]byte{}, uint64(0)
		sign := func(seq uint64, leaf [sha256.Size]byte) {
			if known, ok := signed[seq]; ok && known != leaf && (lowest == 0 || seq < lowest) {
				lowest = seq
			}
			signed[seq] = leaf
		}
		for _, entry := range entries {
			sign(entry.seq, entry.leaf)
			if 1 < entry.seq {
				sign(entry.seq-1, entry.prev)
			}
		}
		if lowest == 0 {
			whole += 1
		} else {
			forked += 1
		}
		for _, order := range testChainOrders(entries) {
			chain := newRecordReadChain()
			found := false
			for _, entry := range order {
				found = chain.add(entry.seq, entry.prev, entry.leaf).forked || found
			}
			if chain.forkedSeq != lowest || found != (lowest != 0) || (len(chain.forkedLeafs) != 0) != found {
				t.Fatalf("tree %d read as %v: forked at %d and found %t, want %d", tree, testChainSeqs(order), chain.forkedSeq, found, lowest)
			}
			if chain.forksUpTo(lowest) != found || lowest != 0 && chain.forksUpTo(lowest-1) {
				t.Fatalf("tree %d read as %v: the fork at %d reaches the wrong seqs", tree, testChainSeqs(order), lowest)
			}
		}
	}
	if forked < 20 || whole < 20 {
		t.Fatalf("%d trees with a fork and %d without", forked, whole)
	}
	first := newRecordReadChain()
	if verdict := first.add(1, sha256.Sum256(nil), sha256.Sum256([]byte("a first entry with a prev"))); !verdict.forked || !first.forksUpTo(1) {
		t.Fatal("a first entry that names one before it is no fork")
	}
}

// The seqs of entries.
func testChainSeqs(entries []testChainEntry) []uint64 {
	var seqs []uint64
	for _, entry := range entries {
		seqs = append(seqs, entry.seq)
	}
	return seqs
}
