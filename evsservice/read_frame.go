// A read reply's frames (§11.9's reply row; EVS1-M2-14): u32be(length) | EvsReadFrame, the head summary first, with for
// how long the store has taken the network's writes beside it where the read is fresh (§11.9's writes row), then
// each statement after the pin, `behind`, each path, then the objects the request names, the last frame with end
// set (sidecar.EncodeEvsReadFrame). Objects are streamed as they are read, in round 2:
//
//	slots     slot/<repo>/<id>, whole, all the request names read together; a 404 answers missing, as does one a drop's
//	          job deleted or holds (read_withheld.go)
//	maps      pmap/<repo>/<ref>/<p>/<map>/<part>/_, whole, over frames past 1 MiB
//	pages     log/<repo>/<ref>/<n>, this process's cache, the object, or its container through pidx/
//	records   a push's record at the place its version's entry names, as stored, with no slot body (QD-806), or a
//	          part's at the place its seal names; a dropped version's inline-holding entry version zeroed, same length
//	          (read_elide.go)
//	ranges    a segment through SegmentLocator: up to 256 KiB read whole from offset 0, larger ones in 64 KiB-aligned
//	          ranges covering what was asked, each range over frames past 1 MiB, offset naming each frame's first byte;
//	          a staged segment a path of the request stages, from its push's record or seg/ (read_staged.go)
//
// A map part and a segment range go to the client as their store bodies arrive, so each such GET holds its
// store connection at the client's pace: it goes on a ctx sidecar.WithBlobClientPaced marks, outside the file
// clusters' cap on a host's connections (QD-1402). Slots, pages, records and staged segments are read whole first. The
// entries of a record's push name a slot each, so a read of a push names ReadObjectMaxCount of them, and one store
// round trip after another took most of the time a long record took to read. Together they take one, and
// ReadObjectMaxCount times SlotMaxByteCount, 512 KiB, at most.
//
// A path goes in one frame, but for a directory's deltas, which follow its path frame one a frame, each a path frame
// of the same token path with continues set, carrying that delta alone with its delta_proofs entry beside it (QD-662,
// QD-681; question evs1-m2-40-unfolded-listing-frame): so a directory at its 448 KiB bound lists in
// any fold state, its rows spread over a push's parts never in one frame, and the frame bound, 1 MiB + 64 KiB, stays.
// A reader folds them back into the path (sidecar.EvsReadFrames).
//
// The status is 200 once the first frame is written, so a read that fails afterwards cannot answer a refusal: a frame
// that cannot be encoded, or a store read that fails, is noted, logged, and ends the stream with an error frame in
// place of the end frame, its refusal UNAVAILABLE, never silently (QD-662); the client answers it as that refusal. Only
// a write that fails, the client gone, ends the stream with nothing more.

package evsservice

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The note of a frame that cannot be encoded, which alarms.
const evsReadFrameUnencodable = "frame_unencodable"

// The reply's frames on their way out.
type readStream struct {
	request *EvsRequest
	flusher http.Flusher
	failed  bool
}

// Starts the 200 and streams reply, then the objects, then the end frame.
func (self *readAttempt) stream(reply *readReply) {
	request := self.request
	if request.answered {
		return
	}
	request.answered = true
	request.status = http.StatusOK
	header := request.Writer.Header()
	header.Set("Content-Type", evsContentType)
	request.Writer.WriteHeader(http.StatusOK)
	stream := &readStream{request: request}
	stream.flusher, _ = request.Writer.(http.Flusher)
	if !stream.frame(&protocol.EvsReadFrame{Head: reply.head, TakesWritesMs: reply.takesWritesMs}) {
		return
	}
	if reply.reseed != nil && !stream.frame(reseedStatementFrame(self.refId, reply.reseed)) {
		return
	}
	for _, statement := range reply.statements {
		if !stream.frame(&protocol.EvsReadFrame{Statement: statement}) {
			return
		}
	}
	if reply.behind != 0 && !stream.frame(&protocol.EvsReadFrame{Behind: reply.behind}) {
		return
	}
	for _, path := range reply.paths {
		if !stream.path(path) {
			return
		}
	}
	if !self.streamObjects(stream) {
		return
	}
	stream.frame(&protocol.EvsReadFrame{End: true})
}

// A path's frame, then each of its directory deltas in a frame of its own (see the file header).
func (self *readStream) path(path *protocol.EvsReadPathReply) bool {
	deltas, deltaProofs := path.GetDeltas(), path.GetDeltaProofs()
	path.Deltas, path.DeltaProofs = nil, nil
	if !self.frame(&protocol.EvsReadFrame{Path: path}) {
		return false
	}
	for i, delta := range deltas {
		deltaFrame := &protocol.EvsReadPathReply{
			TokenPath: path.GetTokenPath(), Deltas: []*protocol.EvsIndexVersion{delta}, Continues: true,
		}
		if i < len(deltaProofs) {
			deltaFrame.DeltaProofs = []*protocol.EvsDeltaProof{deltaProofs[i]}
		}
		if !self.frame(&protocol.EvsReadFrame{Path: deltaFrame}) {
			return false
		}
	}
	return true
}

// One frame, flushed. false once the stream has failed, after which nothing more is written.
func (self *readStream) frame(frame *protocol.EvsReadFrame) bool {
	if self.failed {
		return false
	}
	frameBytes, err := sidecar.EncodeEvsReadFrame(frame)
	if err != nil {
		// a reply part past the frame's bound is a store object past its own, or this build's fault
		self.request.engine.metrics.alarms.Add(1, "read_frame")
		self.fail(evsReadFrameUnencodable, err)
		return false
	}
	if _, err := self.request.Writer.Write(frameBytes); err != nil {
		// the client is gone: nothing more reaches it
		self.failed = true
		self.request.Note("stream_failed")
		return false
	}
	self.request.replyByteCount += int64(len(frameBytes))
	if self.flusher != nil {
		self.flusher.Flush()
	}
	return true
}

// Ends the stream short of its end frame (see the file header): notes and logs why, by the request's opaque ids, and
// writes the error frame in the end frame's place. The service log's line carries the refusal's code.
func (self *readStream) fail(note string, err error) {
	if self.failed {
		return
	}
	self.failed = true
	request := self.request
	engine := request.engine
	request.Note(note)
	request.code = protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE
	if note == evsReadFrameUnencodable {
		engine.log.Errorf("[evs] alarm read %s: repo %s refs %v: %v", note, sidecar.EvsKeyId(request.RepoId), evsKeyIds(request.refIds), err)
	} else {
		engine.log.Warningf("[evs] read %s: repo %s refs %v: %v", note, sidecar.EvsKeyId(request.RepoId), evsKeyIds(request.refIds), err)
	}
	refusal := &protocol.EvsRefusalReply{
		Code:         protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE,
		RetryAfterMs: uint32(max(time.Second, engine.settings.UnavailableRetryAfter).Milliseconds()),
	}
	frameBytes, err := sidecar.EncodeEvsReadFrame(&protocol.EvsReadFrame{Error: refusal})
	if err != nil {
		return
	}
	if _, err := request.Writer.Write(frameBytes); err != nil {
		return
	}
	request.replyByteCount += int64(len(frameBytes))
	if self.flusher != nil {
		self.flusher.Flush()
	}
}

// Ids as their key forms, for a log line (I-13).
func evsKeyIds(ids []sidecar.Id) []string {
	keyIds := make([]string, len(ids))
	for i, id := range ids {
		keyIds[i] = sidecar.EvsKeyId(id)
	}
	return keyIds
}

// An object's bytes, over frames of at most ReadFrameByteCount, from offset. length is the most body gives, or -1 where
// it is not known: the frame buffer is that long, never ReadFrameByteCount for a smaller object, so a record or a slot
// of a few hundred bytes takes a buffer its size rather than 1 MiB (owner decision 815), and one byte at least, which
// an empty object's single empty frame needs.
func (self *readStream) object(settings *EvsSettings, kind protocol.EvsReadObjectKind, id []byte, number uint64, offset uint32, body io.Reader, length int64) bool {
	bufferByteCount := int64(settings.ReadFrameByteCount)
	if 0 <= length {
		bufferByteCount = max(1, min(bufferByteCount, length))
	}
	buffer := make([]byte, bufferByteCount)
	at := offset
	sent := false
	for {
		n, err := io.ReadFull(body, buffer)
		if 0 < n {
			if !self.frame(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: kind, Id: id, Number: number, Offset: at, Body: buffer[:n]}}) {
				return false
			}
			at += uint32(n)
			sent = true
		}
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			if !sent {
				// an empty object still answers one frame, so the client knows it was found
				return self.frame(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: kind, Id: id, Number: number, Offset: at}})
			}
			return true
		default:
			self.fail("object_read_failed", err)
			return false
		}
	}
}

// An object evs found no copy of.
func (self *readStream) missing(kind protocol.EvsReadObjectKind, id []byte, number uint64) bool {
	return self.frame(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: kind, Id: id, Number: number, Missing: true}})
}

// Round 2's objects, in the request's order: slots, maps, log pages, push records, segment ranges, then
// the repo's import (migrate_imported.go).
func (self *readAttempt) streamObjects(stream *readStream) bool {
	engine := self.engine
	body := self.body
	if !self.streamSlots(stream, body.GetSlotIds()) {
		return false
	}
	for _, readMap := range body.GetMaps() {
		object, err := self.cluster.Get(sidecar.WithBlobClientPaced(self.ctx), PathMapKey(self.repoId, self.refId, readMap.GetPathEpoch(), readMap.GetMapSha256(), readMap.GetPart()))
		if !self.streamObject(stream, protocol.EvsReadObjectKind_EVS_READ_OBJECT_MAP_PART, readMap.GetMapSha256(), uint64(readMap.GetPart()), object, err) {
			return false
		}
	}
	for _, page := range body.GetLogPages() {
		logPage, err := engine.readLogPage(self.ctx, self.cluster, self.repoId, self.refId, page)
		switch {
		case errors.Is(err, sidecar.ErrBlobNotFound), errors.Is(err, ErrEvsRecordEvacuated):
			if !stream.missing(protocol.EvsReadObjectKind_EVS_READ_OBJECT_LOG_PAGE, nil, page) {
				return false
			}
		case err != nil:
			stream.fail("log_page_read_failed", err)
			return false
		default:
			if !stream.object(self.settings, protocol.EvsReadObjectKind_EVS_READ_OBJECT_LOG_PAGE, nil, page, 0, bytes.NewReader(logPage.Bytes), int64(len(logPage.Bytes))) {
				return false
			}
		}
	}
	for _, readPush := range body.GetPushes() {
		if !self.streamPushRecord(stream, readPush) {
			return false
		}
	}
	for _, readRange := range body.GetRanges() {
		if !self.streamRange(stream, readRange, false) {
			return false
		}
	}
	if body.GetImported() {
		object, err := self.cluster.Get(sidecar.WithBlobClientPaced(self.ctx), ReseedImportKey(self.repoId))
		return self.streamObject(stream, protocol.EvsReadObjectKind_EVS_READ_OBJECT_IMPORTED, self.repoId.Bytes(), 0, object, err)
	}
	return true
}

// The slots a request or a stream's version names, in their order, ReadObjectMaxCount of them at a time.
func (self *readAttempt) streamSlots(stream *readStream, slotIds [][]byte) bool {
	for together := range slices.Chunk(slotIds, max(1, self.settings.ReadObjectMaxCount)) {
		if !self.streamSlotsTogether(stream, together) {
			return false
		}
	}
	return true
}

// Reads slotIds together, then sends them in their order. A drop's withheld slot answers missing, and none is opened
// before the withheld ids are read.
func (self *readAttempt) streamSlotsTogether(stream *readStream, slotIds [][]byte) bool {
	withheld, err := self.withheldIds()
	if err != nil {
		stream.fail("withheld_read_failed", err)
		return false
	}
	bodies, errs := make([][]byte, len(slotIds)), make([]error, len(slotIds))
	var waitGroup sync.WaitGroup
	for i, slotId := range slotIds {
		id := sidecar.Id(slotId)
		if withheld[DropSlotId(id)] {
			errs[i] = sidecar.ErrBlobNotFound
			continue
		}
		waitGroup.Go(func() {
			bodies[i], errs[i] = self.readSlot(id)
		})
	}
	waitGroup.Wait()
	kind := protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT
	for i, slotId := range slotIds {
		switch {
		case errors.Is(errs[i], sidecar.ErrBlobNotFound):
			if !stream.missing(kind, slotId, 0) {
				return false
			}
		case errs[i] != nil:
			stream.fail("object_read_failed", errs[i])
			return false
		default:
			if !stream.object(self.settings, kind, slotId, 0, 0, bytes.NewReader(bodies[i]), int64(len(bodies[i]))) {
				return false
			}
		}
	}
	return true
}

// A slot's object, whole.
func (self *readAttempt) readSlot(slotId sidecar.Id) ([]byte, error) {
	object, err := self.cluster.Get(self.ctx, SlotKey(self.repoId, slotId))
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	return readAllLimited(object, self.settings.SlotMaxByteCount)
}

// One whole object, or missing on a 404.
func (self *readAttempt) streamObject(stream *readStream, kind protocol.EvsReadObjectKind, id []byte, number uint64, object *sidecar.BlobObject, err error) bool {
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		return stream.missing(kind, id, number)
	case err != nil:
		stream.fail("object_read_failed", err)
		return false
	}
	defer object.Body.Close()
	// the object's size where the store gives it, else not known
	length := int64(-1)
	if 0 < object.ByteCount {
		length = object.ByteCount
	}
	return stream.object(self.settings, kind, id, number, 0, object.Body, length)
}

// A push's record, or one of its parts' (§11.9's request row: push records and parts by push id), at the place the
// version's entry or its seal names, served as stored: a push's record holds no slot body (QD-806), so a reader that
// holds fek_g finds no key an ERASE destroyed here. One the head does not name as asked answers missing.
func (self *readAttempt) streamPushRecord(stream *readStream, readPush *protocol.EvsReadPush) bool {
	kind := protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD
	pushId := readPush.GetPushId()
	number := uint64(readPush.GetPart())
	push, err := self.pushes.at(readPush.GetVersion())
	if err != nil || push.entry.PushId != sidecar.Id(pushId) {
		return stream.missing(kind, pushId, number)
	}
	place := push.entry.Place
	if 0 < readPush.GetPart() {
		if err := self.pushes.readRecord(push); err != nil || push.sealParts == nil || len(push.sealParts) < int(readPush.GetPart()) {
			return stream.missing(kind, pushId, number)
		}
		place = push.sealParts[readPush.GetPart()-1].Place
	}
	recordBytes, err := self.engine.readRecordBytesAt(self.ctx, self.cluster, self.repoId, self.refId, place)
	if readPush.GetPart() == 0 && errors.Is(err, sidecar.ErrBlobNotFound) && self.pushes.placedAnew(push) {
		recordBytes, err = self.engine.readRecordBytesAt(self.ctx, self.cluster, self.repoId, self.refId, push.entry.Place)
	}
	switch {
	case errors.Is(err, ErrEvsRecordEvacuated), errors.Is(err, sidecar.ErrBlobNotFound):
		return stream.missing(kind, pushId, number)
	case err != nil:
		stream.fail("record_read_failed", err)
		return false
	}
	return self.streamBatchRecord(stream, pushId, number, readPush.GetVersion(), recordBytes)
}

// A record as served at its commit version, with dropped inline entries elided before framing.
func (self *readAttempt) streamBatchRecord(stream *readStream, pushId []byte, number uint64, version uint64, recordBytes []byte) bool {
	recordBytes, err := self.elideRecord(recordBytes, version)
	if err != nil {
		stream.fail("record_elide_failed", err)
		return false
	}
	return stream.object(self.settings, protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD, pushId, number, 0, bytes.NewReader(recordBytes), int64(len(recordBytes)))
}

// A withheld segment answers missing before opening it. A streams read sends the exact range its entry needs.
// An ordinary read serves staged bytes, a whole small segment, or the aligned range covering the request.
func (self *readAttempt) streamRange(stream *readStream, readRange *protocol.EvsReadRange, exact bool) bool {
	kind := protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT
	segmentId := [32]byte(readRange.GetSegmentId())
	withheld, err := self.withheldSegment(segmentId)
	switch {
	case err != nil:
		stream.fail("withheld_read_failed", err)
		return false
	case withheld:
		return stream.missing(kind, segmentId[:], 0)
	}
	from, byteCount := int64(readRange.GetOffset()), int64(readRange.GetLength())
	// the aligned range covering the request, sent of a segment too large to send whole
	alignedFrom, alignedByteCount := from, byteCount
	mayBeWhole := false
	if !exact {
		if handled, ok := self.streamStagedRange(stream, readRange); handled || !ok {
			return ok
		}
		align := self.settings.ReadSegmentRangeAlign
		end := from + byteCount
		alignedFrom -= from % align
		alignedByteCount = (end - alignedFrom + align - 1) / align * align
		from, byteCount = alignedFrom, alignedByteCount
		if mayBeWhole = end <= self.settings.ReadSegmentWholeByteCount; mayBeWhole {
			// the segment's size is known only once it opens, so this asks for all that a small one holds
			from, byteCount = 0, self.settings.ReadSegmentWholeByteCount
		}
	}
	object, err := self.engine.segments.OpenSegment(sidecar.WithBlobClientPaced(self.ctx), self.cluster, self.repoId, segmentId, from, byteCount)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound), errors.Is(err, sidecar.ErrBlobRange):
		return stream.missing(kind, segmentId[:], 0)
	case err != nil:
		stream.fail("segment_read_failed", err)
		return false
	}
	defer object.Body.Close()
	if mayBeWhole && self.settings.ReadSegmentWholeByteCount < object.ByteCount {
		// the reader's network pays for every byte sent, so a large segment's header brings no more than its range
		if _, err := io.CopyN(io.Discard, object.Body, alignedFrom-from); err != nil {
			stream.fail("segment_read_failed", err)
			return false
		}
		from, byteCount = alignedFrom, alignedByteCount
	}
	// the range's bytes, or the rest of the segment from its offset where the store gives its size, which is the whole
	// object's even for a range; else not known
	var body io.Reader = object.Body
	length := int64(-1)
	if 0 < object.ByteCount {
		length = max(0, object.ByteCount-from)
	}
	if 0 < byteCount {
		body = io.LimitReader(body, byteCount)
		if length < 0 || byteCount < length {
			length = byteCount
		}
	}
	return stream.object(self.settings, kind, segmentId[:], 0, uint32(from), body, length)
}
