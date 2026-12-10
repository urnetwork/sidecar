//go:build !ios_extension

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestScanEvsPathMapUsesTheFinalSignedBody(t *testing.T) {
	repoId, refId, signer := NewId(), NewId(), NewId()
	path := EvsTokenPath{EvsToken{1}}
	part := &protocol.EvsPathMap{
		RepoId: repoId.Bytes(), RefId: refId.Bytes(), Parts: 1, Part: 1, PathEpoch: 2,
		SourceVersion: 9, SourceChain: bytes.Repeat([]byte{2}, 32),
		Moves: []*protocol.EvsPathMove{
			{Sources: []*protocol.EvsSourcePath{{Epoch: 1}}},
			{NewTokenPath: path.Components(), Sources: []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: path.Components()}}, SealedName: []byte("sealed")},
		},
	}
	body, err := proto.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	// Older protobuf encodings may end in unknown fields, including groups. They are part of the signature.
	body = protowire.AppendTag(body, 18, protowire.StartGroupType)
	body = protowire.AppendVarint(protowire.AppendTag(body, 6, protowire.VarintType), 7)
	body = protowire.AppendTag(body, 18, protowire.EndGroupType)
	key := bridge.TestSigningKey("streamed map")
	mapType := bridge.SignedType_SIGNED_EVS_PATH_MAP
	signed := &bridge.Signed{Type: uint32(mapType), SignerId: signer.Bytes(), Body: body, Signature: key.Sign("evs-path-epoch", mapType, body)}
	raw, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	// bytes fields in the outer envelope take the final value. The first body's bytes are opaque and ignored.
	prefix := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte{0x80})
	raw = append(prefix, raw...)
	if _, _, err := ParseEvsPathMap(raw); err != nil {
		t.Fatalf("legacy parser refused the fixture: %v", err)
	}
	scan, err := ScanEvsPathMapEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var moves []*protocol.EvsPathMove
	head, err := scan.Walk(func(move *EvsScannedPathMove) error {
		name, err := io.ReadAll(move.SealedName())
		if err != nil {
			return err
		}
		entry := &protocol.EvsPathMove{NewTokenPath: move.Path.Components(), SealedName: name}
		moves = append(moves, entry)
		return move.Sources(func(epoch uint64, path EvsTokenPath) error {
			entry.Sources = append(entry.Sources, &protocol.EvsSourcePath{Epoch: epoch, TokenPath: path.Components()})
			return nil
		})
	})
	if err != nil || len(moves) != 2 || !proto.Equal(moves[1], part.GetMoves()[1]) || len(head.GetMoves()) != 0 ||
		head.GetSourceVersion() != 9 || !bytes.Equal(head.GetSourceChain(), part.GetSourceChain()) {
		t.Fatalf("streamed map disagrees with the original: %v %v %v", head, moves, err)
	}
	envelope, err := scan.Signed()
	if err != nil || !proto.Equal(envelope, signed) {
		t.Fatalf("signed bytes changed: %v", err)
	}
	if err := bridge.VerifySigned(envelope, "evs-path-epoch", mapType, bridge.SignedKeyAlgSigning, key.PublicKey()); err != nil {
		t.Fatal(err)
	}
}

func TestScanEvsPathMapRejectsInvalidFramingAndMoveShape(t *testing.T) {
	mapType := bridge.SignedType_SIGNED_EVS_PATH_MAP
	malformed := protowire.AppendVarint(protowire.AppendTag(nil, 6, protowire.VarintType), uint64(mapType))
	malformed = protowire.AppendVarint(protowire.AppendTag(malformed, 1, protowire.BytesType), 10)
	if _, err := ScanEvsPathMapEnvelope(bytes.NewReader(malformed)); !errors.Is(err, ErrEvsPushInvalid) {
		t.Fatalf("an envelope with a truncated body: %v", err)
	}
	body, err := proto.Marshal(&protocol.EvsPathMap{
		RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Parts: 1, Part: 1, PathEpoch: 2,
		SourceChain: bytes.Repeat([]byte{2}, 32), Moves: []*protocol.EvsPathMove{{Sources: []*protocol.EvsSourcePath{{Epoch: 2}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&bridge.Signed{Type: uint32(mapType), Body: body})
	if err != nil {
		t.Fatal(err)
	}
	scan, err := ScanEvsPathMapEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scan.Walk(func(*EvsScannedPathMove) error {
		t.Fatal("visited a move from its own epoch")
		return nil
	}); !errors.Is(err, ErrEvsPushInvalid) {
		t.Fatalf("a move from its own epoch: %v", err)
	}
}
