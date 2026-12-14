//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"unsafe"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var errRecordDisplayLimit = errors.New("record: display page exceeds staging allowance")

// Logical in-flight lengths and known structures. No allocation rounding,
// runtime metadata, inactive pool buffers or caller-owned pages.
const (
	recordDisplayRowBytes     = int64(unsafe.Sizeof(RecordDisplayEntry{}) + unsafe.Sizeof((*RecordDisplayEntry)(nil)))
	recordDisplayHeaderBytes  = int64(unsafe.Sizeof(StoredRecordHeader{}) + unsafe.Sizeof(protocol.RecordHeader{}))
	recordDisplayContentBytes = int64(unsafe.Sizeof(protocol.ContentRef{}) + unsafe.Sizeof((*protocol.ContentRef)(nil)))

	// Blob.ReadAt and newSealReader overlap for one chunk. Their buffers
	// return before the next ReadAt, including across chunk boundaries.
	recordDisplayFrameBytes = blobChunkByteCount + 2*sealChunkByteCount + sealTagByteCount +
		4096 + sealFixedHeaderByteCount + 2*sealClassMaxByteCount + sealNoncePrefixByteCount +
		int64(unsafe.Sizeof(Blob{})+uintptr(len(blobDirectory)+2*len(Id{}))) +
		int64(unsafe.Sizeof(blobChunkCache{})+unsafe.Sizeof(bufio.Reader{})+unsafe.Sizeof(sealHeader{})+
			unsafe.Sizeof(sealReader{})+unsafe.Sizeof(sealedFileReader{})+unsafe.Sizeof(recordPinChunkReader{}))

	// recordSignedHeader decodes one envelope at a time. The decoded
	// signed fields fit within the envelope, in addition to its raw copy.
	recordDisplayParseBytes = int64(unsafe.Sizeof(bridge.Signed{}) + unsafe.Sizeof(bridge.WebAuthnEvidence{}) +
		9*unsafe.Sizeof(error(nil)))
)

// Apply a charge only if its product fits the remaining nonnegative
// allowance. Check the quotient before computing the product.
func recordDisplayFits(left *int64, count, width int64) bool {
	if *left < 0 || count < 0 || width <= 0 || count > *left/width {
		return false
	}
	*left -= count * width
	return true
}

// Capture before replacing the verified header with common note facts.
// Charge the clone and decoded byte fields, including unknowns, at
// the capacities produced by the same decoder used for display. Count
// content messages and their slice of pointers separately. Zero cannot
// describe a valid header and refuses a charge that did not fit.
func recordDisplayHeaderCharge(header *StoredRecordHeader) uint32 {
	if header == nil || header.Header == nil || len(header.Bytes) == 0 {
		return 0
	}
	left := int64(math.MaxUint32) - recordDisplayHeaderBytes
	h := header.Header
	if !recordDisplayFits(&left, int64(len(h.Content)), recordDisplayContentBytes) ||
		!recordDisplayFits(&left, int64(cap(h.Content)-len(h.Content)), int64(unsafe.Sizeof((*protocol.ContentRef)(nil)))) {
		return 0
	}
	for _, field := range [...][]byte{header.Bytes, h.EntryId, h.LogId, h.WriterSidecarId, h.PrevSha256,
		h.AgentId, h.RunId, h.ActionId, h.BodyCommitment, h.GrantId, h.ProtoReflect().GetUnknown()} {
		if !recordDisplayFits(&left, int64(cap(field)), 1) {
			return 0
		}
	}
	for _, ref := range h.Content {
		for _, field := range [...][]byte{ref.RepoId, ref.ObjectId, ref.Commitment, ref.ProtoReflect().GetUnknown()} {
			if !recordDisplayFits(&left, int64(cap(field)), 1) {
				return 0
			}
		}
	}
	return uint32(math.MaxUint32 - left)
}

// A lease excludes refresh and drainage. Both metadata locks are held.
// Inspect only already verified sizes and membership, before allocating
// any rows, requesting a source size or opening a file.
func (self *recordPayloadGeneration) displayChargeWithLock(log *recordReadLog, start, count int, done <-chan struct{}) (int64, error) {
	var limits recordPayloadArchiveLimits
	if self.archive != nil {
		limits = self.archive.limits
	}
	left, envelopes := limits.displayBytes, limits.notePageBytes
	metered := left > 0
	if metered && !recordDisplayFits(&left, int64(count), recordDisplayRowBytes) {
		return 0, errRecordDisplayLimit
	}
	var largest int64
	read := false
	for i := start; i < start+count; i++ {
		select {
		case <-done:
			return 0, context.Canceled
		default:
		}
		ref := &self.rows[i]
		entry := log.ordered[i]
		if ref.entry != entry {
			return 0, errRecordPayloadBusy
		}
		if notes := log.notes; notes != nil && notes.header != nil && entry.Header == notes.header {
			size := int64(ref.size)
			if size <= 0 {
				return 0, io.ErrUnexpectedEOF
			}
			if size > envelopes {
				return 0, errRecordNotePageLimit
			}
			envelopes -= size
			if metered {
				if ref.displayHeader == 0 || !recordDisplayFits(&left, int64(ref.displayHeader), 1) {
					return 0, errRecordDisplayLimit
				}
				largest = max(largest, size)
				read = true
			}
		}
		if metered && ref.bodySize > 0 && !entry.BodyInvalid && !entry.State.KeyGone() {
			if !recordDisplayFits(&left, int64(ref.bodySize), 1) {
				return 0, errRecordDisplayLimit
			}
			read = true
		}
	}
	if read && !recordDisplayFits(&left, 1, recordDisplayFrameBytes) {
		return 0, errRecordDisplayLimit
	}
	if largest > 0 {
		// Each path byte slice needs at least a tag and length on the wire.
		// Each verified content ref has two IDs and a commitment. Header
		// validation appends three error interfaces per content ref.
		const minContent = 2*recordIdByteCount + recordHashByteCount
		if !recordDisplayFits(&left, 1, recordDisplayParseBytes) ||
			!recordDisplayFits(&left, largest, 2) ||
			!recordDisplayFits(&left, largest/2, int64(unsafe.Sizeof([]byte(nil)))) ||
			!recordDisplayFits(&left, largest/minContent, 3*int64(unsafe.Sizeof(error(nil)))) {
			return 0, errRecordDisplayLimit
		}
	}
	return limits.displayBytes - left, nil
}
