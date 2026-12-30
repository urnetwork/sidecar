// A read whose long answer is cut goes on from where it was cut (§11.9; the header of evs_http.go says when a cut read is
// asked again at all). One request names up to 32 MiB of segment ranges, and a line that drops within every long
// answer, or that is too slow to carry one in EvsSettings.RequestTimeout, would never bring it whole: asked for again
// from its start, a clone there ended after ReadRetryCount tries with nothing kept.
//
//	kept      the ranges' bytes that came before the cut, in whole frames. A segment's bytes never change under its id,
//	          and the reader holds them to its hash or its seal as it holds any other's, so bytes of two answers join
//	next      the same request for the bytes still wanted alone. An answer that brought ReadResumeByteCount of them, or
//	          all that were left, was no failed try: the count of tries begins again
//	smaller   one that brought less was cut within its first frame, of up to 1 MiB, so the next asks for a small piece
//	          of the ranges, half of it at each further such cut, and twice as much after each answer that comes whole
//	answer    the last answer alone gives the head, the paths and every other object, so what the caller judges came in
//	          one whole answer: every piece names the paths, whose staged segments evs serves by them, and only the last
//	          names the slots, the pushes and the maps
//
// A read of a store that another device holds goes on so too, an answer that brought nothing asked for again
// EvsSettings.HolderReadRetryCount times (evsHttp.asksAgain).

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One range a read asked for, and what came of it.
type evsReadPiece struct {
	segmentId []byte
	from      int64
	end       int64
	// the bytes that came, from from on, and where they end; nil before the first cut
	writer  *BlobWriter
	through int64
	// an answer that came whole said all that evs has of it
	settled bool
}

// The ranges of one read while its answers come. For one goroutine.
type evsReadResume struct {
	client  *EvsClient
	request *protocol.EvsReadRequest
	budget  *BlobBudget
	pieces  []*evsReadPiece
	// the segments an earlier whole answer named missing
	missing map[string]bool
	// the most bytes of ranges the next request asks for, 0 for all of them
	limit int64
	// what the ranges asked last wanted, by piece: where each ends
	asked map[*evsReadPiece]int64
	// a request was cut: its bytes are kept by piece
	resumed bool
}

// The read of request before its first answer: one piece for each range, none of whose bytes came.
func newEvsReadResume(client *EvsClient, request *protocol.EvsReadRequest, budget *BlobBudget) *evsReadResume {
	resume := &evsReadResume{client: client, request: request, budget: budget, missing: map[string]bool{}}
	for _, readRange := range request.GetRanges() {
		from := int64(readRange.GetOffset())
		resume.pieces = append(resume.pieces, &evsReadPiece{
			segmentId: readRange.GetSegmentId(), from: from, through: from, end: from + int64(readRange.GetLength()),
		})
	}
	return resume
}

// The next request, and whether it is the last: the caller's own before any cut, and afterwards one for what is still
// wanted, within limit.
func (self *evsReadResume) next() (*protocol.EvsReadRequest, bool) {
	self.asked = map[*evsReadPiece]int64{}
	if !self.resumed {
		for _, piece := range self.pieces {
			self.asked[piece] = piece.end
		}
		return self.request, true
	}
	block := self.client.settings.ReadResumeByteCount
	next := proto.CloneOf(self.request)
	next.Ranges = nil
	left, last := self.limit, true
	for _, piece := range self.pieces {
		if piece.settled || piece.end <= piece.through {
			continue
		}
		if 0 < self.limit && left <= 0 {
			last = false
			break
		}
		end := piece.end
		if 0 < self.limit && left < end-piece.through {
			// evs sends whole blocks, so a piece ends with one
			end = piece.through + left
			if aligned := end - end%block; piece.through < aligned {
				end = aligned
			}
			last = false
		}
		left -= end - piece.through
		next.Ranges = append(next.Ranges, &protocol.EvsReadRange{
			SegmentId: piece.segmentId, Offset: uint32(piece.through), Length: uint32(end - piece.through),
		})
		self.asked[piece] = end
		if !last {
			break
		}
	}
	if !last {
		next.SlotIds, next.Maps, next.LogPages, next.Pushes = nil, nil, nil, nil
	}
	return next, last
}

// Keeps what came of the ranges in objects, and answers how many bytes of them were new and how many were wanted.
func (self *evsReadResume) keep(objects *evsReadObjects) (int64, int64, error) {
	if err := objects.finish(); err != nil {
		return 0, 0, err
	}
	kept, wanted := int64(0), int64(0)
	for _, piece := range self.pieces {
		if _, asked := self.asked[piece]; !asked {
			continue
		}
		wanted += piece.end - piece.through
		for piece.through < piece.end {
			key, blob := objects.segmentAt(piece.segmentId, piece.through)
			if blob == nil {
				break
			}
			if piece.writer == nil {
				piece.writer = NewBlobWriter(self.client.args.Store, self.budget)
			}
			byteCount := min(int64(key.offset)+blob.Size(), piece.end) - piece.through
			reader := NewBlobReader(BlobSection(blob, piece.through-int64(key.offset), byteCount))
			written, err := io.Copy(piece.writer, reader)
			reader.Close()
			if err != nil {
				return 0, 0, err
			}
			if written != byteCount {
				return 0, 0, io.ErrUnexpectedEOF
			}
			piece.through += byteCount
			kept += byteCount
		}
	}
	return kept, wanted, nil
}

// Takes the cut answer's objects. Answers whether it brought enough to count as no failed try.
func (self *evsReadResume) cut(objects *evsReadObjects) (bool, error) {
	self.resumed = true
	kept, wanted, err := self.keep(objects)
	if err != nil {
		return false, err
	}
	return 0 < kept && min(self.client.settings.ReadResumeByteCount, wanted) <= kept, nil
}

// Asks for less after an answer that was cut before it brought anything, attempt tries having failed.
func (self *evsReadResume) shrink(attempt int) {
	block := self.client.settings.ReadResumeByteCount
	limit := block
	for failed := attempt + 1; failed < self.client.settings.ReadRetryCount; failed += 1 {
		limit *= 2
	}
	if 0 < self.limit {
		limit = min(limit, max(block, self.limit/2))
	}
	self.limit = limit
}

// Takes a whole answer's objects. After the last one they hold every range the read asked for, as one answer would.
func (self *evsReadResume) whole(objects *evsReadObjects, last bool) error {
	if !self.resumed {
		return nil
	}
	if _, _, err := self.keep(objects); err != nil {
		return err
	}
	for piece, end := range self.asked {
		// evs has no more of a range than what a whole answer brings of it
		piece.settled = piece.settled || piece.through < end
	}
	for id := range objects.missing {
		self.missing[id] = true
	}
	if 0 < self.limit {
		self.limit *= 2
	}
	if !last {
		return nil
	}
	for _, piece := range self.pieces {
		if piece.writer == nil {
			continue
		}
		writer := piece.writer
		piece.writer = nil
		blob, err := writer.Blob()
		if err != nil {
			return err
		}
		objects.keep(evsReadObjectKey{
			kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, id: hex.EncodeToString(piece.segmentId), offset: uint32(piece.from),
		}, blob)
	}
	for id := range self.missing {
		objects.missing[id] = true
	}
	return nil
}

// Drops what no answer took.
func (self *evsReadResume) close() {
	for _, piece := range self.pieces {
		if piece.writer != nil {
			piece.writer.Abort()
			piece.writer = nil
		}
	}
}

// Sends call, a read of request, and goes on where an answer that carries its ranges is cut (the file header). The
// blobs are in budget, nil for one of the read's own.
func (self *EvsClient) sendReadResumed(ctx context.Context, call *evsCall, request *protocol.EvsReadRequest, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error) {
	if budget == nil {
		budget = self.newBlobBudget()
	}
	resume := newEvsReadResume(self, request, budget)
	defer resume.close()
	attempt := 0
	for {
		next, last := resume.next()
		call.body = next
		call.cutOnce = 0 < len(next.GetRanges()) && 0 < self.settings.ReadResumeByteCount
		var reply *evsReadReply
		var objects *evsReadObjects
		progressed := false
		err := self.http.sendReadCounted(ctx, call, &attempt, func(response *evsHttpResponse) error {
			var err error
			reply, objects, err = self.readReplyWithin(response, budget, func(cut *evsReadObjects) error {
				if !call.cutOnce {
					return nil
				}
				var err error
				progressed, err = resume.cut(cut)
				return err
			})
			return err
		})
		if err == nil {
			if err := resume.whole(objects, last); err != nil {
				objects.close()
				return nil, nil, err
			}
			if last {
				return reply, objects, nil
			}
			objects.close()
			attempt = 0
			continue
		}
		if !call.cutOnce || !errors.Is(err, ErrEvsReplyCut) {
			return nil, nil, err
		}
		if progressed {
			attempt = 0
		} else {
			if !self.http.asksAgain(call, err, attempt) {
				return nil, nil, err
			}
			resume.shrink(attempt)
			attempt += 1
		}
		if err := self.http.awaitRetry(ctx, self.settings.ReadRetryWait); err != nil {
			return nil, nil, err
		}
	}
}

// The held range of segmentId that has the byte at offset and reaches furthest past it, nil for none.
func (self *evsReadObjects) segmentAt(segmentId []byte, offset int64) (evsReadObjectKey, *Blob) {
	id := hex.EncodeToString(segmentId)
	keys := []evsReadObjectKey{}
	for key, blob := range self.objects {
		if key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT && key.id == id &&
			int64(key.offset) <= offset && offset < int64(key.offset)+blob.Size() {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return evsReadObjectKey{}, nil
	}
	furthest := slices.MaxFunc(keys, func(a evsReadObjectKey, b evsReadObjectKey) int {
		return int(int64(a.offset) + self.objects[a].Size() - int64(b.offset) - self.objects[b].Size())
	})
	return furthest, self.objects[furthest]
}
