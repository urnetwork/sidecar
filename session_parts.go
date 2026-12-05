//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.5's large parts (CTXH-M11-03; D-CTXH-3, Q-CTXH-8): an item whose recorded form passes
// SessionItemByteCount keeps its largest strings apart, each a part named in the node by its RFC 6901 pointer and, at
// that pointer in the item, by its reference, {pointer, sha256, size} (session_format.go), until the item fits. A
// part's bytes are the string's UTF-8 bytes, kept whole in session_blob pieces of at most BlobByteCount, at most
// SessionBlobPieceCount of them, so up to SessionPartWholeByteCount; past it, or past the run-hour budget, the part
// goes by hash and size alone, omitted, and the run's coverage counts oversize. An item that holds more than
// SessionPartCount parts' worth past the cap is refused, so nothing is sealed past what a reader takes.
//
// A part is never copied whole (owner decision 815): bounded by SessionPartWholeByteCount, 64 MiB, and by no fixed size
// of 1 MiB or less, it goes on as a view of the item's own string, which the caller holds already, hashed a chunk at
// a time and cut into pieces that are views of it, each of which the record's writer seals from its source.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// A part's media type: its bytes are the UTF-8 text the string held.
const sessionPartMediaType = "text/plain; charset=utf-8"

// An item that still exceeds its format cap after replacing its largest strings with part references.
type sessionItemCapError struct {
	byteCount int
	partCount int
}

func (self *sessionItemCapError) Error() string {
	return fmt.Sprintf("%s: an item of %d bytes past its cap in %d parts", ErrSessionNodeRefused, self.byteCount, self.partCount)
}

func (self *sessionItemCapError) Unwrap() error {
	return ErrSessionNodeRefused
}

// One part cut from an item: the node's SessionPart, and its bytes where they are kept whole, nil where omitted: a
// view of the item's string, never a copy (owner decision 815).
type sessionPartCut struct {
	part    *protocol.SessionPart
	content BlobSource
}

// The SHA-256 of s's UTF-8 bytes, a chunk at a time, so no copy of s is whole (owner decision 815).
func sessionStringSha256(s string) [sha256.Size]byte {
	digest := sha256.New()
	chunk := make([]byte, blobChunkByteCount)
	for at := 0; at < len(s); {
		n := copy(chunk, s[at:])
		digest.Write(chunk[:n])
		at += n
	}
	return [sha256.Size]byte(digest.Sum(nil))
}

// One string of an item, by its pointer.
type sessionItemString struct {
	pointer string
	value   string
	// For an opted-in work argument object, value is its canonical JSON text.
	workBlock map[string]any
}

// Every string of value with its pointer, objects' members in key order, so a cut is the same every time.
func sessionItemStrings(value any, pointer string, strings *[]*sessionItemString, wholeArgumentPointers map[string]bool) {
	if wholeArgumentPointers[pointer] {
		return
	}
	switch typed := value.(type) {
	case string:
		*strings = append(*strings, &sessionItemString{pointer: pointer, value: typed})
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			sessionItemStrings(typed[key], pointer+"/"+SessionPointerEscape(key), strings, wholeArgumentPointers)
		}
	case []any:
		for index, element := range typed {
			sessionItemStrings(element, fmt.Sprintf("%s/%d", pointer, index), strings, wholeArgumentPointers)
		}
	}
}

// Cuts value's largest strings into parts until its RFC 8785 form fits SessionItemByteCount, answering the item as
// recorded and the parts in the order cut. keepWhole says whether a part of size bytes may be kept whole, the run-hour
// budget's word; a part past SessionPartWholeByteCount never is. An item that does not fit within SessionPartCount
// parts is refused.
func sessionCutParts(value any, settings *RecordBodySettings, keepWhole func(size uint64) bool) ([]byte, []*sessionPartCut, error) {
	return sessionCutPartsWithWorkArguments(value, settings, keepWhole, false)
}

func sessionCutPartsWithWorkArguments(value any, settings *RecordBodySettings, keepWhole func(size uint64) bool, allowWorkArguments bool) ([]byte, []*sessionPartCut, error) {
	item, err := sessionCanonical(value)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: an item that is no JSON: %v", ErrSessionNodeRefused, err)
	}
	if len(item) <= settings.SessionItemByteCount {
		return item, nil, nil
	}
	candidates := []*sessionItemString{}
	entry, isEntry := value.(map[string]any)
	_, hasEnvelope := entry[sessionWorkArgumentEnvelopeMember]
	var wholeArgumentPointers map[string]bool
	if allowWorkArguments && isEntry && !hasEnvelope && entry["type"] == "message" {
		blocks := sessionWorkArgumentBlocks(entry)
		if slices.ContainsFunc(blocks, func(candidate sessionWorkArgumentBlock) bool {
			_, hasEncoding := candidate.block[sessionWorkArgumentEncodingMember]
			return hasEncoding
		}) {
			// The entire legacy message stays on its old path. A neighboring
			// large call must not turn an existing unknown member into a marker.
			blocks = nil
		}
		wholeArgumentPointers = map[string]bool{}
		for _, candidate := range blocks {
			arguments, ok := candidate.block["arguments"].(map[string]any)
			if !ok {
				continue
			}
			argumentJson, err := sessionCanonical(arguments)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: a work argument does not encode", ErrSessionNodeRefused)
			}
			candidates = append(candidates, &sessionItemString{pointer: candidate.pointer, value: string(argumentJson), workBlock: candidate.block})
			wholeArgumentPointers[candidate.pointer] = true
		}
	}
	sessionItemStrings(value, "", &candidates, wholeArgumentPointers)
	// the largest first; a string no larger than its reference saves nothing
	slices.SortStableFunc(candidates, func(a *sessionItemString, b *sessionItemString) int { return len(b.value) - len(a.value) })
	cuts := []*sessionPartCut{}
	for _, candidate := range candidates {
		if len(item) <= settings.SessionItemByteCount {
			break
		}
		if settings.SessionPartCount <= len(cuts) {
			break
		}
		digest := sessionStringSha256(candidate.value)
		part := &protocol.SessionPart{Pointer: candidate.pointer, Sha256: digest[:], Size: uint64(len(candidate.value)), MediaType: sessionPartMediaType}
		ref := SessionPartRefOf(part)
		if len(candidate.value) <= len(ref.Pointer)+len(ref.Sha256)+32 || !utf8.ValidString(candidate.value) {
			continue
		}
		if err := SessionPointerSet(value, candidate.pointer, ref); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
		}
		if candidate.workBlock != nil {
			candidate.workBlock[sessionWorkArgumentEncodingMember] = sessionWorkArgumentPartsVersion
			entry[sessionWorkArgumentEnvelopeMember] = sessionWorkArgumentPartsVersion
			delete(entry, "type")
		}
		// A view of the item string, which the caller holds. Charge the run only once the item can be written.
		cuts = append(cuts, &sessionPartCut{part: part, content: strings.NewReader(candidate.value)})
		if item, err = sessionCanonical(value); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
		}
	}
	if settings.SessionItemByteCount < len(item) {
		return nil, nil, &sessionItemCapError{byteCount: len(item), partCount: len(cuts)}
	}
	for _, cut := range cuts {
		if cut.part.GetSize() > settings.SessionPartWholeByteCount || !keepWhole(cut.part.GetSize()) {
			cut.part.Omitted = true
			cut.content = nil
		}
	}
	return item, cuts, nil
}

// A part's bytes in pieces of at most pieceByteCount, in order, each a view of content, so nothing is copied (owner
// decision 815).
func sessionPartPieces(content BlobSource, pieceByteCount int) []BlobSource {
	pieces := []BlobSource{}
	size := content.Size()
	for start := int64(0); start < size; start += int64(pieceByteCount) {
		pieces = append(pieces, BlobSection(content, start, int64(pieceByteCount)))
	}
	if len(pieces) == 0 {
		pieces = append(pieces, BlobOf(nil))
	}
	return pieces
}

// The pointers of cuts, for an error or a log: never a part's bytes.
func sessionPartPointers(cuts []*sessionPartCut) string {
	pointers := []string{}
	for _, cut := range cuts {
		pointers = append(pointers, cut.part.GetPointer())
	}
	return strings.Join(pointers, ", ")
}
