// What a read sends of a segment (§11.9's rounds row): one up to ReadSegmentWholeByteCount whole, whichever of its
// bytes were asked for, and of a larger one the aligned range covering them alone. Every byte sent is the reader's
// network's transfer (§20.6), so a file's read that names its segment's header must not bring the segment.

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestReadSendsAnAlignedRangeOfALargeSegmentAlone(t *testing.T) {
	fixture := newUploadFixture(t)
	settings := fixture.engine.settings
	whole, align := int(settings.ReadSegmentWholeByteCount), int(settings.ReadSegmentRangeAlign)
	for _, test := range []struct {
		name             string
		segmentByteCount int
		offset           int
		length           int
		wantFrom         int
		wantThrough      int
	}{
		{"a small segment's header", whole / 2, 0, 88, 0, whole / 2},
		{"a small segment's middle", whole / 2, align + 1, 10, 0, whole / 2},
		{"the largest small segment's header", whole, 0, 88, 0, whole},
		{"a large segment's header", 4 * whole, 0, 88, 0, align},
		{"a range past a large segment's first piece", 4 * whole, 2*align + 1, align, 2 * align, 4 * align},
		{"a large segment's record", 4 * whole, 88, 2 * whole, 0, 2*whole + align},
		{"a large segment's end", 4*whole - 10, 3*whole + 5, whole - 15, 3 * whole, 4*whole - 10},
	} {
		// every byte its own, so bytes served from another place show
		segment := testSegment(fixture.repoId, test.segmentByteCount, 0)
		for i := 32; i < len(segment); i++ {
			segment[i] = byte(i>>16) ^ byte(i>>8) ^ byte(i)
		}
		segmentId := sha256.Sum256(segment)
		fixture.receipt(fixture.upload(fixture.writer, "rw", segment, segmentId, false))
		body, err := proto.Marshal(&protocol.EvsReadRequest{
			RefId:  testId("range ref").Bytes(),
			Ranges: []*protocol.EvsReadRange{{SegmentId: segmentId[:], Offset: uint32(test.offset), Length: uint32(test.length)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		recorder := fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(fixture.repoId)+"/read", fixture.token(fixture.reader, repoScope(fixture.repoId, "r")), body)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: status %d", test.name, recorder.Code)
		}
		served := []byte{}
		for i, object := range decodeReadFrames(t, recorder.Body.Bytes()).objects {
			if object.GetMissing() || int(object.GetOffset()) != test.wantFrom+len(served) {
				t.Fatalf("%s: frame %d is at %d, missing %t, want %d", test.name, i, object.GetOffset(), object.GetMissing(), test.wantFrom+len(served))
			}
			served = append(served, object.GetBody()...)
		}
		if !bytes.Equal(served, segment[test.wantFrom:test.wantThrough]) {
			t.Fatalf("%s: %d bytes from %d, want [%d, %d)", test.name, len(served), test.wantFrom, test.wantFrom, test.wantThrough)
		}
	}
}
