package evsservice

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestEpochCopyMoveIndexMergesOrderAndKeepsTheLastSourceLookup(t *testing.T) {
	ctx := t.Context()
	index, err := newCopyMoveIndex(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer index.close()
	path := func(value byte) sidecar.EvsTokenPath {
		return sidecar.EvsTokenPath{sidecar.EvsToken{value}}
	}
	source := path(100)
	row := func(value byte) *protocol.EvsPathMove {
		return &protocol.EvsPathMove{
			NewTokenPath: path(value).Components(), SealedName: []byte{value},
			Sources: []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: source.Components()}},
		}
	}
	for value := byte(2); value <= 100; value += 2 {
		if _, _, err := index.add(ctx, row(value), []uint64{1}, false); err != nil {
			t.Fatal(err)
		}
	}
	if index.slots <= copyMoveInitialSlots {
		t.Fatal("the fixture did not exercise rehashing")
	}
	order := &copyMoveOrder{index: index, canonical: index.count}
	for _, value := range []byte{17, 2, 101, 3, 17} {
		position, added, err := index.add(ctx, row(value), []uint64{1}, true)
		if err != nil {
			t.Fatal(err)
		}
		if added {
			order.tail = append(order.tail, position)
		}
	}
	if err := order.sortTail(); err != nil {
		t.Fatal(err)
	}
	want := []byte{101}
	for value := byte(100); 0 < value; value-- {
		if value%2 == 0 || value == 17 || value == 3 {
			want = append(want, value)
		}
	}
	for _, value := range want {
		move, err := order.next([]uint64{1})
		if err != nil || move == nil || move.newPath.Compare(path(value)) != 0 || !slices.Equal(move.sealedName, []byte{value}) {
			t.Fatalf("next move at %d: %v %v", value, move, err)
		}
	}
	if move, err := order.next(nil); move != nil || err != nil {
		t.Fatalf("end of move index: %v %v", move, err)
	}
	position, found, err := index.position(1, source)
	if err != nil || !found {
		t.Fatalf("source path disappeared while rehashing: %v %v", found, err)
	}
	move, err := index.move(position, nil)
	if err != nil || move.newPath.Compare(path(3)) != 0 {
		t.Fatalf("source path did not select the last retained move: %v %v", move, err)
	}
	if _, err := index.data.file.WriteAt([]byte{0xff}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := index.move(0, nil); err == nil {
		t.Fatal("a damaged scratch row supplied a move")
	}
}
