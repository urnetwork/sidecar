package evsservice

import (
	"bytes"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func addTestCopyMove(t *testing.T, index *copyMoveIndex, move *protocol.EvsPathMove, epoch uint64, sources []uint64, tail bool) (int64, bool, error) {
	t.Helper()
	raw, err := proto.Marshal(move)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := sidecar.ScanEvsTailMove(raw, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if tail {
		return index.addTail(t.Context(), scan, sources)
	}
	position := index.count
	err = index.addScanned(t.Context(), scan, sources)
	return position, err == nil, err
}

func TestEpochCopyMoveIndexMergesOrderAndKeepsTheLastSourceLookup(t *testing.T) {
	index, err := newCopyMoveIndex(spoolPlace{directory: testSpoolDirectory(t)})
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
		if _, _, err := addTestCopyMove(t, index, row(value), 2, []uint64{1}, false); err != nil {
			t.Fatal(err)
		}
	}
	if index.slots <= copyMoveInitialSlots {
		t.Fatal("the fixture did not exercise rehashing")
	}
	order := &copyMoveOrder{index: index, canonical: index.count}
	for _, value := range []byte{17, 2, 101, 3, 17} {
		position, added, err := addTestCopyMove(t, index, row(value), 2, []uint64{1}, true)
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
	if err := index.names.finish(); err != nil {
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
		if err != nil || move == nil || move.newPath.Compare(path(value)) != 0 {
			t.Fatalf("next move at %d: %v %v", value, move, err)
		}
		if name, err := index.sealedName(move); err != nil || !slices.Equal(name, []byte{value}) {
			t.Fatalf("sealed name at %d: %x %v", value, name, err)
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

func TestEpochCopyIndexesOpaqueNamesSeparatelyFromMoveRows(t *testing.T) {
	newPath, oldA, oldB := checkTestPath("new"), checkTestPath("source a"), checkTestPath("source b")
	sealedName := bytes.Repeat([]byte("sealed name bytes"), pathMapScratchChunkSize/5)
	mapBytes, err := proto.Marshal(&protocol.EvsPathMap{
		RepoId: sidecar.NewId().Bytes(), RefId: sidecar.NewId().Bytes(), Part: 1, Parts: 1, PathEpoch: 2,
		SourceChain: make([]byte, 32),
		Moves: []*protocol.EvsPathMove{{
			NewTokenPath: newPath.Components(), SealedName: sealedName,
			Sources: []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: oldA.Components()}, {Epoch: 1, TokenPath: oldB.Components()}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&bridge.Signed{Body: mapBytes, Type: uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP)})
	if err != nil {
		t.Fatal(err)
	}
	scanned, err := sidecar.ScanEvsPathMapEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	index, err := newCopyMoveIndex(spoolPlace{directory: testSpoolDirectory(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer index.close()
	if _, err := scanned.Walk(func(move *sidecar.EvsScannedPathMove) error {
		return index.addScanned(t.Context(), move, []uint64{1})
	}); err != nil {
		t.Fatal(err)
	}
	if err := index.names.finish(); err != nil {
		t.Fatal(err)
	}
	if index.data.byteCount > 1024 || index.names.Size() != int64(len(sealedName)) {
		t.Fatalf("move rows use %d bytes and the separate names hold %d", index.data.byteCount, index.names.Size())
	}
	for _, path := range []sidecar.EvsTokenPath{oldA, oldB} {
		position, found, err := index.position(1, path)
		if err != nil || !found || position != 0 {
			t.Fatalf("the move lost a source lookup: %v %v %v", position, found, err)
		}
	}
	move, err := index.move(0, []uint64{1})
	if err != nil || move.sourcePaths[1].Compare(oldB) != 0 {
		t.Fatalf("the move's latest source path: %v %v", move, err)
	}
	if name, err := index.sealedName(move); err != nil || !bytes.Equal(name, sealedName) {
		t.Fatalf("the move's sealed name: %v", err)
	}
}

func TestEpochCopyMoveIndexRetainsOnlyFinalActiveTailSources(t *testing.T) {
	index, err := newCopyMoveIndex(spoolPlace{directory: testSpoolDirectory(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer index.close()
	a, b, other := checkTestPath("a"), checkTestPath("b"), checkTestPath("other")
	item := &protocol.EvsPathMove{NewTokenPath: checkTestPath("new").Components(), SealedName: []byte("sealed")}
	for range 256 {
		item.Sources = append(item.Sources, &protocol.EvsSourcePath{Epoch: 1, TokenPath: a.Components()})
	}
	item.Sources = append(item.Sources,
		&protocol.EvsSourcePath{Epoch: 2, TokenPath: other.Components()},
		&protocol.EvsSourcePath{Epoch: 1, TokenPath: b.Components()})
	if _, added, err := addTestCopyMove(t, index, item, 3, []uint64{1}, true); err != nil || !added {
		t.Fatalf("tail insert: %v %v", added, err)
	}
	if index.data.byteCount > 1024 {
		t.Fatalf("a row retained repeated source paths: %d bytes", index.data.byteCount)
	}
	for _, path := range []sidecar.EvsTokenPath{a, b} {
		if position, found, err := index.position(1, path); err != nil || !found || position != 0 {
			t.Fatalf("a source path lost its move: %d %v %v", position, found, err)
		}
	}
	if _, found, err := index.position(2, other); err != nil || found {
		t.Fatalf("inactive path indexed: %v %v", found, err)
	}
	move, err := index.move(0, []uint64{1, 2})
	if err != nil || len(move.sourcePaths) != 1 || move.sourcePaths[1].Compare(b) != 0 {
		t.Fatalf("the final active path did not win: %v %v", move, err)
	}
}
