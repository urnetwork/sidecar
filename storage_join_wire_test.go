//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestStorageJoinEntryWireMatchesProtobuf(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	raw := protowire.AppendBytes(protowire.AppendTag(nil, 6, protowire.BytesType), []byte("superseded"))
	raw = append(raw, world.net.entries[0]...)
	raw = protowire.AppendBytes(protowire.AppendTag(raw, 2, protowire.BytesType), []byte("wrong wire type"))
	raw = protowire.AppendVarint(protowire.AppendTag(raw, 2, protowire.VarintType), 7)
	raw = protowire.AppendTag(raw, 20, protowire.StartGroupType)
	raw = protowire.AppendVarint(protowire.AppendTag(raw, 2, protowire.VarintType), 8)
	raw = protowire.AppendTag(raw, 20, protowire.EndGroupType)

	want := &bridge.AuthEntry{}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, want); err != nil {
		t.Fatal(err)
	}
	entry, err := readStorageJoinEntry(BlobOf(raw))
	if err != nil {
		t.Fatal(err)
	}
	if entry.GetBody() != nil {
		t.Fatal("reading the entry header materialized its body")
	}
	if err := entry.loadBody(); err != nil || !proto.Equal(entry.AuthEntry, want) {
		t.Fatalf("decoded entry = %v, %v, want %v", entry, err, want)
	}
	n, err := configAuthEntryPosition(raw)
	if err != nil || n != want.GetN() || n != 7 {
		t.Fatalf("decoded position = %d, %v, want 7", n, err)
	}
	projection := &ConfigProjection{Entries: [][]byte{raw}, Tip: &bridge.AuthPin{Version: 7, Chain: make([]byte, 32)}}
	if !configProjectionConfirmsTip(projection, projection.Tip) {
		t.Fatal("the correctly framed position could not confirm the held exact tip")
	}
	projection.Entries[0] = append(raw, 0xff)
	if _, err := readStorageJoinEntry(BlobOf(projection.Entries[0])); err == nil || configProjectionConfirmsTip(projection, projection.Tip) {
		t.Fatal("an unterminated trailing tag passed entry decoding or position confirmation")
	}
}

func TestStorageJoinSignedGenesisWireMatchesProtobuf(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	raw := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte("superseded"))
	raw = append(raw, world.net.signedGenesis...)
	keyId := protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), []byte("present"))
	raw = protowire.AppendBytes(protowire.AppendTag(raw, 5, protowire.BytesType), keyId)
	raw = protowire.AppendBytes(protowire.AppendTag(raw, 5, protowire.BytesType), nil)
	raw = protowire.AppendBytes(protowire.AppendTag(raw, 6, protowire.BytesType), []byte("wrong wire type"))

	want, err := configParseGenesis(raw)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := readStorageJoinSignedGenesis(BlobOf(raw))
	if err != nil || len(signed.GetWebauthn().GetKeyId()) == 0 {
		t.Fatalf("merged evidence lost its key ID: %v", err)
	}
	got, err := configVerifyGenesis(signed)
	if err != nil || !proto.Equal(got, want) {
		t.Fatalf("verified Genesis = %v, %v, want %v", got, err, want)
	}

	emptyKeyId := protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), nil)
	emptyEvidence := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(raw), 5, protowire.BytesType), emptyKeyId)
	signed, err = readStorageJoinSignedGenesis(BlobOf(emptyEvidence))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configVerifyGenesis(signed); err == nil {
		t.Fatal("a later empty key ID did not replace the earlier evidence key")
	}
	malformedEvidence := protowire.AppendBytes(protowire.AppendTag(raw, 5, protowire.BytesType), []byte{0xff})
	if _, err := readStorageJoinSignedGenesis(BlobOf(malformedEvidence)); err == nil {
		t.Fatal("an incomplete embedded evidence message decoded")
	}
}

type storageJoinMeasuredWireSource struct {
	BlobSource
	readBytes int64
}

func (self *storageJoinMeasuredWireSource) ReadAt(p []byte, offset int64) (int, error) {
	n, err := self.BlobSource.ReadAt(p, offset)
	self.readBytes += int64(n)
	return n, err
}

func TestStorageJoinWireSkipsLargeMetadata(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	padding := make([]byte, 6*1024*1024)
	t.Run("evidence key only needs presence", func(t *testing.T) {
		keyId := protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), padding)
		raw := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(world.net.signedGenesis), 5, protowire.BytesType), keyId)
		source := &storageJoinMeasuredWireSource{BlobSource: BlobOf(raw)}
		signed, err := readStorageJoinSignedGenesis(source)
		if err != nil {
			t.Fatal(err)
		}
		if len(signed.GetWebauthn().GetKeyId()) != 1 || source.readBytes > 3*blobChunkByteCount {
			t.Fatalf("kept %d evidence bytes and read %d wire bytes", len(signed.GetWebauthn().GetKeyId()), source.readBytes)
		}
		if _, err := configVerifyGenesis(signed); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("entry metadata leaves body sealed", func(t *testing.T) {
		raw := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(world.net.entries[0]), 6, protowire.BytesType), padding)
		raw = protowire.AppendVarint(protowire.AppendTag(raw, 2, protowire.VarintType), 7)
		source := &storageJoinMeasuredWireSource{BlobSource: BlobOf(raw)}
		entry, err := readStorageJoinEntry(source)
		if err != nil {
			t.Fatal(err)
		}
		if entry.GetN() != 7 || len(entry.GetBody()) != 0 || source.readBytes > 3*blobChunkByteCount {
			t.Fatalf("read position %d, kept %d body bytes and read %d wire bytes", entry.GetN(), len(entry.GetBody()), source.readBytes)
		}
	})
}

// An Identity Genesis names its owner's sidecar and no signing key ID.
// The private reader must make the same choice as the ordinary log on
// repeated fields and on a wrongly typed later occurrence.
func TestStorageJoinGenesisSignerMatchesIdentityReplay(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	genesis := world.net.signedGenesis
	owner := world.net.owner.sidecarId.Bytes()
	other := bytes.Clone(owner)
	other[0] ^= 1
	field := func(number protowire.Number, value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), value)
	}
	for _, test := range []struct {
		name   string
		tail   []byte
		accept bool
	}{
		{name: "owner", accept: true},
		{name: "another signer", tail: field(2, other)},
		{name: "empty signer", tail: field(2, nil)},
		{name: "nonempty signing key ID", tail: field(3, []byte{1})},
		{name: "last signer", tail: append(field(2, other), field(2, owner)...), accept: true},
		{name: "last signing key ID", tail: append(field(3, []byte{1}), field(3, nil)...), accept: true},
		{name: "wrong type", tail: protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 7), accept: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := append(bytes.Clone(genesis), test.tail...)
			want, standardErr := configParseGenesis(raw)
			signed, err := readStorageJoinSignedGenesis(BlobOf(raw))
			var got *bridge.Genesis
			if err == nil {
				got, err = configVerifyGenesis(signed)
			}
			if (standardErr == nil) != test.accept || (err == nil) != test.accept || !proto.Equal(want, got) {
				t.Fatalf("ordinary Genesis check %v, private check %v, want accepted %t", standardErr, err, test.accept)
			}
		})
	}
}

// Large superseded identifiers never need to be read into memory.
func TestStorageJoinGenesisSignerSkipsSupersededSpans(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	padding := make([]byte, 2*1024*1024)
	for _, field := range []protowire.Number{2, 3} {
		raw := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(world.net.signedGenesis), field, protowire.BytesType), padding)
		oversized := &storageJoinMeasuredWireSource{BlobSource: BlobOf(raw)}
		if _, err := readStorageJoinSignedGenesis(oversized); err == nil || oversized.readBytes > 3*blobChunkByteCount {
			t.Fatalf("oversized field %d read %d bytes, returned %v", field, oversized.readBytes, err)
		}
		var value []byte
		if field == 2 {
			value = world.net.owner.sidecarId.Bytes()
		}
		raw = protowire.AppendBytes(protowire.AppendTag(raw, field, protowire.BytesType), value)
		replaced := &storageJoinMeasuredWireSource{BlobSource: BlobOf(raw)}
		signed, err := readStorageJoinSignedGenesis(replaced)
		if err != nil || replaced.readBytes > 3*blobChunkByteCount {
			t.Fatalf("replaced field %d read %d bytes, returned %v", field, replaced.readBytes, err)
		}
		if _, err := configVerifyGenesis(signed); err != nil {
			t.Fatal(err)
		}
	}
}
