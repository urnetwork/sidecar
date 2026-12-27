// A writer's chain as read keeps its highest seq as entries join it, so a log's first sync costs the same for its last
// entry as for its first.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestRecordReadChainKeepsItsHighestSeq(t *testing.T) {
	leafOf := func(seq uint64) [sha256.Size]byte {
		if seq == 0 {
			return [sha256.Size]byte{}
		}
		return sha256.Sum256(binary.BigEndian.AppendUint64(nil, seq))
	}
	chain := newRecordReadChain()
	if chain.highest() != 0 {
		t.Fatal("an empty chain holds a seq")
	}
	highest := uint64(0)
	// a gap, its fill, a jump and an entry far below
	for _, seq := range []uint64{1, 2, 5, 3, 9, 4, 7} {
		verdict := chain.add(seq, leafOf(seq-1), leafOf(seq))
		highest = max(highest, seq)
		if verdict.forked || chain.highest() != highest || chain.highestCount != len(chain.seqLeafs) {
			t.Fatalf("after seq %d: highest %d of %d held, %d counted", seq, chain.highest(), len(chain.seqLeafs), chain.highestCount)
		}
		if verdict.gap != (chain.head < highest) {
			t.Fatalf("after seq %d: gap %t with the head at %d", seq, verdict.gap, chain.head)
		}
	}
	// a fork joins nothing
	if verdict := chain.add(9, leafOf(8), leafOf(90)); !verdict.forked || chain.highest() != 9 {
		t.Fatalf("a fork at a held seq: %t, highest %d", verdict.forked, chain.highest())
	}
	if verdict := chain.add(10, leafOf(90), leafOf(10)); !verdict.forked || chain.highest() != 9 {
		t.Fatalf("a fork's successor: %t, highest %d", verdict.forked, chain.highest())
	}
	// a chain made whole, as a test or a snapshot makes one, is walked
	made := &recordReadChain{seqLeafs: map[uint64][sha256.Size]byte{3: leafOf(3), 8: leafOf(8)}}
	if made.highest() != 8 {
		t.Fatalf("highest %d of a chain made whole", made.highest())
	}
}
