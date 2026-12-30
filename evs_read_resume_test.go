package sidecar

// A read of long ranges over a line that cuts its answers (evs_read_resume.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"testing"
	"testing/iotest"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A store of segments that answers the ranges of a read as evs does, whole blocks in frames of frameByteCount, over a
// line that carries through bytes of each answer's body, 0 for all of it, and then fails with cause.
type evsTestShortLine struct {
	t              *testing.T
	refId          Id
	segments       map[string][]byte
	slotId         Id
	slot           []byte
	blockByteCount int
	frameByteCount int
	through        int
	cause          error
	// the requests, as they came
	requests []*protocol.EvsReadRequest
	version  uint64
}

// Answers the asked range in frames, and cuts the body where the line does.
func (self *evsTestShortLine) RoundTrip(request *http.Request) (*http.Response, error) {
	encoded, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	read := &protocol.EvsReadRequest{}
	if err := proto.Unmarshal(encoded, read); err != nil {
		return nil, err
	}
	self.requests = append(self.requests, read)
	self.version += 1
	reply := []byte{}
	add := func(frame *protocol.EvsReadFrame) {
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			self.t.Error(err)
		}
		reply = append(reply, encoded...)
	}
	add(&protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{RefId: self.refId.Bytes(), Version: self.version}})
	for _, readRange := range read.GetRanges() {
		segment, held := self.segments[string(readRange.GetSegmentId())]
		if !held {
			add(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
				Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: readRange.GetSegmentId(), Missing: true,
			}})
			continue
		}
		from, end := int(readRange.GetOffset()), int(readRange.GetOffset())+int(readRange.GetLength())
		from -= from % self.blockByteCount
		end = min(len(segment), (end+self.blockByteCount-1)/self.blockByteCount*self.blockByteCount)
		for ; from < end; from += self.frameByteCount {
			add(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
				Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: readRange.GetSegmentId(), Offset: uint32(from),
				Body: segment[from:min(end, from+self.frameByteCount)],
			}})
		}
	}
	for _, slotId := range read.GetSlotIds() {
		add(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, Id: slotId, Body: self.slot}})
	}
	add(&protocol.EvsReadFrame{End: true})
	var body io.Reader = bytes.NewReader(reply)
	if 0 < self.through && self.through < len(reply) {
		body = io.MultiReader(bytes.NewReader(reply[:self.through]), iotest.ErrReader(self.cause))
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(body), Request: request}, nil
}

// A read of 2 MiB of ranges comes whole over a line that cuts every long answer, whether some of its frames came before
// the cut or none did, and over one too slow to carry it in one call's time. No request asks for the same again, the head
// and the slots are the last answer's, and a segment evs lacks is named missing. A line that carries nothing ends the
// read after the tries of any other. A store that another device holds is read so too.
func TestEvsReadGoesOnWhereItsLongAnswerIsCut(t *testing.T) {
	const blockByteCount, frameByteCount = 4 * 1024, 64 * 1024
	// one seed, so a failing run has the same segments again
	random := rand.NewChaCha8([32]byte{73})
	refId, slotId := evsTestId("ref"), evsTestId("slot")
	request := &protocol.EvsReadRequest{RefId: refId.Bytes(), PinVersion: 1, SlotIds: [][]byte{slotId.Bytes()}}
	segments := map[string][]byte{}
	byteCount := 0
	for _, size := range []int{700 * 1024, 900*1024 + 77, 3000, 500 * 1024} {
		segment := make([]byte, size)
		random.Read(segment)
		id := sha256.Sum256(segment)
		segments[string(id[:])] = segment
		// a header, and the rest from inside a block
		request.Ranges = append(request.Ranges, &protocol.EvsReadRange{SegmentId: id[:], Offset: 0, Length: 100},
			&protocol.EvsReadRange{SegmentId: id[:], Offset: 1000, Length: uint32(size - 1000)})
		byteCount += size
	}
	absentId := sha256.Sum256([]byte("a segment the store lacks"))
	request.Ranges = append(request.Ranges, &protocol.EvsReadRange{SegmentId: absentId[:], Offset: 0, Length: 5000})
	asked := proto.CloneOf(request)
	for _, test := range []struct {
		name    string
		through int
		cause   error
		// the most requests the read may take, or the exact count of one that ends
		count int
		want  error
		// another device holds the store
		holder bool
	}{
		{name: "a whole answer", count: 1},
		{name: "cut after some frames", through: 5 * frameByteCount, cause: io.ErrUnexpectedEOF, count: 10},
		{name: "cut within the first frame", through: frameByteCount / 2, cause: io.ErrUnexpectedEOF, count: 10 * byteCount / frameByteCount},
		{name: "out of time after some frames", through: 5 * frameByteCount, cause: context.Canceled, count: 10},
		{name: "out of time with nothing", through: 20, cause: context.Canceled, count: 1, want: context.Canceled},
		{name: "nothing at all", through: 20, cause: io.ErrUnexpectedEOF, count: 4, want: ErrEvsReplyCut},
		{name: "a holder's, cut after some frames", through: 5 * frameByteCount, cause: evsTestHolderSilentError(), count: 10, holder: true},
		{name: "a holder's, nothing at all", through: 20, cause: evsTestHolderSilentError(), count: 2, want: ErrEvsReplyCut, holder: true},
	} {
		client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
		client.settings.ReadResumeByteCount = blockByteCount
		line := &evsTestShortLine{
			t: t, refId: refId, segments: segments, slotId: slotId, slot: []byte("a slot"), blockByteCount: blockByteCount,
			frameByteCount: frameByteCount, through: test.through, cause: test.cause,
		}
		client.http.transport = line
		if test.holder {
			if err := client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: line, PeerAuthenticated: true}); err != nil {
				t.Fatal(err)
			}
		}
		budget := NewBlobBudget(1024 * 1024)
		read, objects, err := client.postReadWithin(t.Context(), evsTestId("repo"), request, budget)
		if test.want != nil {
			if !errors.Is(err, test.want) || len(line.requests) != test.count || read != nil || objects != nil {
				t.Errorf("%s: %v after %d requests", test.name, err, len(line.requests))
			}
		} else if err != nil {
			t.Errorf("%s: %v after %d requests", test.name, err, len(line.requests))
		} else {
			if test.count < len(line.requests) {
				t.Errorf("%s: %d requests, more than %d", test.name, len(line.requests), test.count)
			}
			if read.head.GetVersion() != line.version {
				t.Errorf("%s: the head of answer %d of %d", test.name, read.head.GetVersion(), line.version)
			}
			if body, ok := objects.slot(slotId.Bytes()); !ok || !bytes.Equal(body, line.slot) {
				t.Errorf("%s: the slot read %q", test.name, body)
			}
			if !objects.missing[hex.EncodeToString(absentId[:])] || len(objects.missing) != 1 {
				t.Errorf("%s: missing %v", test.name, objects.missing)
			}
			for _, readRange := range request.GetRanges() {
				segment, held := segments[string(readRange.GetSegmentId())]
				reader, ok := objects.segmentRange(readRange.GetSegmentId(), readRange.GetOffset(), readRange.GetLength())
				if ok != held {
					t.Errorf("%s: a range was served %v, and held %v", test.name, ok, held)
				}
				if !ok {
					continue
				}
				body, err := io.ReadAll(reader)
				reader.Close()
				if err != nil || !bytes.Equal(body, segment[readRange.GetOffset():readRange.GetOffset()+readRange.GetLength()]) {
					t.Errorf("%s: %d bytes of a range of %d differ: %v", test.name, len(body), readRange.GetLength(), err)
				}
			}
			objects.close()
		}
		if test.cause != nil && test.want == nil {
			for i, sent := range line.requests[1:] {
				if first, before := sent.GetRanges(), line.requests[i].GetRanges(); 0 < len(first) && proto.Equal(sent, line.requests[i]) {
					t.Errorf("%s: request %d asked again for the same %d ranges", test.name, i+2, len(before))
				}
			}
		}
		if left := budget.left.Load(); left != 1024*1024 {
			t.Errorf("%s: %d bytes of the read's budget left", test.name, left)
		}
		if !proto.Equal(request, asked) {
			t.Fatalf("%s: the caller's request changed", test.name)
		}
	}
}
