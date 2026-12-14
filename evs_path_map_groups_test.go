//go:build !ios_extension && !js

// The path map's unknown-group depth against protobuf's, on the native legs: 10,001 nested groups recurse past the call
// stack a js Worker has, in protobuf's own decoder as in the scanners.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestScanEvsPathMapUnknownGroupDepthMatchesProtobuf(t *testing.T) {
	base, err := proto.Marshal(&protocol.EvsPathMap{
		RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Parts: 1, Part: 1, PathEpoch: 2, SourceChain: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, depth := range []int{10001, 10002} {
		groups := bytes.Repeat(protowire.AppendTag(nil, 17, protowire.StartGroupType), depth)
		// A nested field numbered like EvsPathMap.parts must never override the real count.
		groups = protowire.AppendVarint(protowire.AppendTag(groups, 5, protowire.VarintType), 9)
		groups = append(groups, bytes.Repeat(protowire.AppendTag(nil, 17, protowire.EndGroupType), depth)...)
		want := depth == 10001
		moveErr := proto.Unmarshal(groups, &protocol.EvsPathMove{})
		_, tailErr := ScanEvsTailMove(groups, 2)
		if (moveErr == nil) != want || (tailErr == nil) != want {
			t.Fatalf("depth %d, generated move %v, streamed tail %v", depth, moveErr, tailErr)
		}
		raw, err := proto.Marshal(&bridge.Signed{
			Type: uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP), Body: append(base, groups...),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _, mapErr := ParseEvsPathMap(raw)
		scan, err := ScanEvsPathMapEnvelope(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		_, walkErr := scan.Walk(nil)
		count, countErr := evsReadMigrationMapPartCount(bytes.NewReader(raw))
		if (mapErr == nil) != want || (walkErr == nil) != want || (countErr == nil) != want || (want && count != 1) {
			t.Fatalf("depth %d, generated map %v, streamed map %v, count %d %v", depth, mapErr, walkErr, count, countErr)
		}
	}
}
