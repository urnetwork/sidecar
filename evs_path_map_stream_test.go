//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"math"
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
	body = protowire.AppendVarint(protowire.AppendTag(body, 5, protowire.VarintType), 7)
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
	raw = protowire.AppendTag(raw, 20, protowire.StartGroupType)
	raw = protowire.AppendBytes(protowire.AppendTag(raw, 1, protowire.BytesType), []byte{0x80})
	raw = protowire.AppendTag(raw, 20, protowire.EndGroupType)
	if _, _, err := ParseEvsPathMap(raw); err != nil {
		t.Fatalf("legacy parser refused the fixture: %v", err)
	}
	if count, err := evsMigrationMapPartCount(bytes.NewReader(raw)); err != nil || count != 1 {
		t.Fatalf("counting the map from its winning body: %d %v", count, err)
	}
	bad := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(raw), 1, protowire.BytesType), []byte{0x80})
	if _, err := evsReadMigrationMapPartCount(bytes.NewReader(bad)); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Fatalf("a malformed final body: %v", err)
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
	want := bridge.SignedBytesSha256("evs-path-epoch", mapType, body)
	if got, err := scan.VerifyIdentity(key.PublicKey()); err != nil || got != want {
		t.Fatalf("known mapper digest: %x %v", got, err)
	}
	if got, err := scan.SignedDigest(); err != nil || got != want {
		t.Fatalf("source-only mapper digest: %x %v", got, err)
	}
	raw[scan.body.offset+scan.body.size-3] ^= 1 // The unknown group's varint is covered.
	if _, err := scan.VerifyIdentity(key.PublicKey()); !errors.Is(err, ErrEvsPushInvalid) {
		t.Fatalf("edited unknown body field: %v", err)
	}
}

func TestScanEvsPathMapGroupNumbersMatchProtobuf(t *testing.T) {
	base, err := proto.Marshal(&protocol.EvsPathMap{
		RepoId: evsTestId("map repo").Bytes(), RefId: evsTestId("map ref").Bytes(),
		Parts: 1, Part: 1, PathEpoch: 2, SourceChain: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		number  uint64
		grouped bool
		valid   bool
	}{
		{number: uint64(protowire.MaxValidNumber), valid: true},
		{number: uint64(protowire.MaxValidNumber) + 1},
		{number: uint64(protowire.MaxValidNumber) + 1, grouped: true, valid: true},
		{number: math.MaxInt32, grouped: true, valid: true},
		{number: math.MaxInt32 + 1, grouped: true},
		{number: 0, grouped: true},
	} {
		var fields []byte
		if test.grouped {
			fields = protowire.AppendTag(fields, 17, protowire.StartGroupType)
			// A nested parts field must never replace the message's own count.
			fields = protowire.AppendVarint(protowire.AppendTag(fields, 5, protowire.VarintType), 9)
		}
		fields = protowire.AppendVarint(fields, test.number<<3)
		fields = protowire.AppendVarint(fields, 1)
		if test.grouped {
			fields = protowire.AppendTag(fields, 17, protowire.EndGroupType)
		}
		moveErr := proto.Unmarshal(fields, &protocol.EvsPathMove{})
		_, tailErr := ScanEvsTailMove(fields, 2)
		raw, err := proto.Marshal(&bridge.Signed{
			Type: uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP), Body: append(base, fields...),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _, mapErr := ParseEvsPathMap(raw)
		scan, err := ScanEvsPathMapEnvelope(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		header, walkErr := scan.Walk(nil)
		count, countErr := evsReadMigrationMapPartCount(bytes.NewReader(raw))
		if (moveErr == nil) != test.valid || (tailErr == nil) != test.valid || (mapErr == nil) != test.valid ||
			(walkErr == nil) != test.valid || (countErr == nil) != test.valid || (test.valid && (header.GetParts() != 1 || count != 1)) {
			t.Errorf("field %d, grouped %v, move %v, tail %v, map %v, walk %v, parts %d, count %d %v",
				test.number, test.grouped, moveErr, tailErr, mapErr, walkErr, header.GetParts(), count, countErr)
		}
	}
}

// Refuse any attempt to read an opaque field whole while scanning or hashing the transcript.
type evsMapChunkSource struct {
	*bytes.Reader
}

// The largest request a standard io.Copy buffer issues.
func (self evsMapChunkSource) ReadAt(p []byte, offset int64) (int, error) {
	if len(p) > 32*1024 {
		return 0, errors.New("unexpected whole field read")
	}
	return self.Reader.ReadAt(p, offset)
}

func TestScanEvsPathMapLimitsMetadataReadsAndPreservesLargeBodies(t *testing.T) {
	key := bridge.TestSigningKey("large path map")
	const kind = bridge.SignedType_SIGNED_EVS_PATH_MAP
	signed := &bridge.Signed{SignerId: NewId().Bytes(), Type: uint32(kind)}
	body, err := proto.Marshal(&protocol.EvsPathMap{
		RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Parts: 1, Part: 1, PathEpoch: 2, SourceChain: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed.Body = body
	signed.Signature = key.Sign("evs-path-epoch", kind, body)
	signed.PublicKey = make([]byte, 128*1024)
	scanPart := func() (*EvsScannedPathMap, []byte) {
		t.Helper()
		raw, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		scan, err := ScanEvsPathMapEnvelope(evsMapChunkSource{Reader: bytes.NewReader(raw)})
		if err != nil {
			t.Fatal(err)
		}
		return scan, raw
	}
	scan, _ := scanPart()
	_, err = scan.VerifyIdentity(key.PublicKey())
	if bridge.SignedKeyAlgSigning == bridge.SignedKeyAlgDouble {
		if !errors.Is(err, ErrEvsPushInvalid) {
			t.Fatalf("an oversized carried double key: %v", err)
		}
	} else if err != nil {
		t.Fatalf("the Ed25519 check should ignore an unused carried key: %v", err)
	}
	signed.PublicKey, signed.Signature = nil, signed.PublicKey
	scan, _ = scanPart()
	if _, err := scan.VerifyIdentity(key.PublicKey()); !errors.Is(err, ErrEvsPushInvalid) {
		t.Fatalf("an oversized known signature: %v", err)
	}
	// Only the provider call needs a contiguous copy of a large winning body.
	padding := make([]byte, DefaultEvsFormatSettings().PathMapMaxByteCount-bridge.SigningSignatureByteCount-512)
	signed.Body = protowire.AppendBytes(protowire.AppendTag(body, 42, protowire.BytesType), padding)
	signed.Signature = key.Sign("evs-path-epoch", kind, signed.Body)
	scan, raw := scanPart()
	want := bridge.SignedBytesSha256("evs-path-epoch", kind, signed.Body)
	if got, err := scan.SignedDigest(); err != nil || got != want {
		t.Fatalf("streaming the large transcript: %x %v", got, err)
	}
	if _, err := scan.Walk(nil); err != nil {
		t.Fatal(err)
	}
	scan, err = ScanEvsPathMapEnvelope(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := scan.VerifyIdentity(key.PublicKey()); err != nil || got != want {
		t.Fatalf("verifying the large transcript: %x %v", got, err)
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

func TestScanEvsPathMapStoredTailChecksEveryItemInBothFormats(t *testing.T) {
	root, err := proto.Marshal(&protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	invalid, err := proto.Marshal(&protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	// Empty root moves, ignored fields and repeated paths are valid, and keep their wire order.
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 30, protowire.VarintType), 2)
	valid := evsJoinItems([][]byte{root, nil, unknown, root})
	for _, format2 := range []bool{false, true} {
		for _, section := range [][]byte{valid, evsJoinItems([][]byte{root, invalid}), append(bytes.Clone(valid), 0xff)} {
			hash := sha256.Sum256(section)
			statement := &EvsStatement{Push: &protocol.EvsPush{
				Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), PathEpoch: 2, PathTailSha256: hash[:],
			}}
			payload := &EvsPayload{}
			payload.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES, section)
			encoded := payload.Encode()
			legacy := EvsCheckRecordPayload
			if format2 {
				legacy = EvsCheckStoredPayload
			}
			original, oldErr := legacy(statement, encoded)
			checked, tail, err := EvsCheckMappedRecordPayload(statement, encoded, format2)
			if !bytes.Equal(section, valid) {
				if oldErr == nil || err == nil || checked != nil || tail != nil {
					t.Fatalf("invalid tail, format2=%v: %v %v", format2, oldErr, err)
				}
				continue
			}
			if oldErr != nil || err != nil || len(original.TailMoves) != 4 || len(checked.TailMoves) != 0 {
				t.Fatalf("valid tail, format2=%v: %v %v", format2, oldErr, err)
			}
			for range 2 {
				var sources []byte
				if err := tail.Walk(func(move *EvsScannedPathMove) error {
					sources = append(sources, 0)
					return move.Sources(func(epoch uint64, path EvsTokenPath) error {
						sources[len(sources)-1]++
						return nil
					})
				}); err != nil || !bytes.Equal(sources, []byte{1, 0, 0, 1}) {
					t.Fatalf("tail walk, format2=%v: %v %v", format2, sources, err)
				}
			}
			statement.Push.PathTailSha256[0] ^= 1
			if _, _, err := EvsCheckMappedRecordPayload(statement, encoded, format2); !errors.Is(err, ErrEvsPushInvalid) {
				t.Fatalf("incorrect tail commitment, format2=%v: %v", format2, err)
			}
		}
	}
}

// A tail reads the same however its push's parts cut it, a move over several parts included, and one that a part is missing
// of, or that isn't the one that the push signed, is refused.
func TestEvsPathTailPartsJoinsWhatThePartsCut(t *testing.T) {
	items := [][]byte{}
	for i := range 3 {
		path := EvsTokenPath{EvsToken{byte(i + 1)}}
		item, err := proto.Marshal(&protocol.EvsPathMove{
			NewTokenPath: path.Components(), SealedName: bytes.Repeat([]byte{5}, 3+i),
			Sources: []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: path.Components()}},
		})
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	tail := evsJoinItems(items)
	digest := sha256.Sum256(tail)
	push := &protocol.EvsPush{PathEpoch: 2, PathTailSha256: digest[:]}
	read := func(slices ...[]byte) (EvsTokenPath, error) {
		found := EvsTokenPath{}
		parts := NewEvsPathTailParts(push)
		for _, slice := range slices {
			sections := &EvsPayload{}
			sections.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES, slice)
			if err := parts.Add(&EvsCheckedPart{sections: sections}, func(move *EvsScannedPathMove) error {
				found = append(found, move.Path...)
				return nil
			}); err != nil {
				return nil, err
			}
		}
		return found, parts.Finish()
	}
	want := EvsTokenPath{EvsToken{1}, EvsToken{2}, EvsToken{3}}
	for first := range len(tail) + 1 {
		for second := first; second <= len(tail); second += 1 {
			if found, err := read(tail[:first], tail[first:second], tail[second:]); err != nil || !found.Equal(want) {
				t.Fatalf("cut at %d and %d: %v, %v", first, second, found, err)
			}
		}
	}
	other := bytes.Clone(tail)
	other[len(other)-1] ^= 1
	for _, slices := range [][][]byte{{tail[:9]}, {tail[:len(tail)-1]}, {evsJoinItems(items[:2])}, {tail, tail}, {}} {
		if _, err := read(slices...); !errors.Is(err, ErrEvsPushInvalid) {
			t.Fatalf("%d slices that aren't the tail: %v", len(slices), err)
		}
	}
	if _, err := read(other); err == nil {
		t.Fatal("another tail than the signed one was taken")
	}
}
