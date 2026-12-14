//go:build !js

// The EVS log reply framing against protobuf's unknown-group limit, on the native legs: 10,001 nested groups recurse
// past the call stack a js Worker has, in protobuf's own decoder as in the framing.

package sidecar

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Check both layers against protobuf's unknown-group limit, including the wider field numbers that
// ConsumeTag admits inside a group. An inner field numbered like the signed statement stays unknown.
func TestEvsLogReplyUnknownGroupsMatchProtobuf(t *testing.T) {
	entry := append(protoBytesField(1, nil, 7), protoBytesField(2, []byte("push"), 0)...)
	wide := protowire.AppendVarint(protowire.AppendTag(nil, protowire.MaxValidNumber+1, protowire.VarintType), 1)
	group := func(depth int) []byte {
		wire := bytes.Repeat([]byte{0x1b}, depth)
		wire = append(wire, wide...)
		wire = append(wire, protoBytesField(2, []byte("inner"), 0)...)
		return append(wire, bytes.Repeat([]byte{0x1c}, depth)...)
	}
	for _, test := range []struct {
		depth int
		valid bool
	}{{depth: 10001, valid: true}, {depth: 10002, valid: false}, {depth: 0, valid: false}} {
		fields := group(test.depth)
		for _, outer := range []bool{false, true} {
			var wire []byte
			if outer {
				wire = append(protoBytesField(1, entry, 0), fields...)
			} else {
				wire = protoBytesField(1, append(bytes.Clone(entry), fields...), 0)
			}
			want := &protocol.EvsLogReply{}
			decodeErr := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, want)
			remaining := int64(4)
			got, gap, err := readEvsLogPage(bytes.NewReader(wire), int64(len(wire)), evsLogPageLimits{remaining: &remaining})
			if (decodeErr == nil) != test.valid || (err == nil) != test.valid || gap ||
				test.valid && (!proto.Equal(got, want) || remaining != 0) || !test.valid && !errors.Is(err, ErrEvsReplyInvalid) {
				t.Fatalf("depth %d, outer %t, generated %v, streamed %v, gap %t, credit %d", test.depth, outer, decodeErr, err, gap, remaining)
			}
		}
	}
}
