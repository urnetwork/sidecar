//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.5's large parts (CTXH-M11-03; D-CTXH-3, Q-CTXH-8): an item whose recorded form passes
// SessionItemByteCount keeps its largest strings apart, each a part named in the node by its RFC 6901 pointer and, at
// that pointer in the item, by its reference, {pointer, sha256, size} (session_format.go), until the item fits. A
// part's bytes are the string's UTF-8 bytes, kept whole in session_blob pieces of at most BlobByteCount, at most
// SessionBlobPieceCount of them, so up to SessionPartWholeByteCount; past it, or past the run-hour budget, the part
// goes by hash and size alone, omitted, and the run's coverage counts oversize. An item that holds more than
// SessionPartCount parts' worth past the cap is refused, so nothing is sealed past what a reader takes. A native work
// tool's structured arguments can also be one JSON part, within the same bounds.
//
// A string part is never copied whole (owner decision 815): bounded by SessionPartWholeByteCount, 64 MiB, and by no fixed size
// of 1 MiB or less, it goes on as a view of the item's own string, which the caller holds already, hashed a chunk at
// a time and cut into pieces that are views of it, each of which the record's writer seals from its source.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// A part's media type: its bytes are the UTF-8 text the string held.
const sessionPartMediaType = "text/plain; charset=utf-8"

// One part cut from an item: the node's SessionPart, and its bytes where they are kept whole, nil where omitted: a
// view of the item's string or a bounded encoding of a work argument object.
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
}

// Every string of value with its pointer, objects' members in key order, so a cut is the same every time.
func sessionItemStrings(value any, pointer string, strings *[]*sessionItemString) {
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
			sessionItemStrings(typed[key], pointer+"/"+SessionPointerEscape(key), strings)
		}
	case []any:
		for index, element := range typed {
			sessionItemStrings(element, fmt.Sprintf("%s/%d", pointer, index), strings)
		}
	}
}

// A canonical work argument object and the number of item bytes its reference saves.
type sessionWorkPartCandidate struct {
	part    *protocol.SessionPart
	ref     *SessionPartRef
	content []byte
	savings int
}

// Ranks work objects by their reduction in the item, with stable pointer order
// for ties. Tiny early calls cannot exhaust the part limit ahead of a large one.
func sessionWorkPartCandidates(value any, pointers []string) ([]sessionWorkPartCandidate, error) {
	candidates := make([]sessionWorkPartCandidate, 0, len(pointers))
	maxSize := DefaultRecordBodySettings().BlobByteCount
	for _, pointer := range pointers {
		arguments, err := SessionPointerGet(value, pointer)
		if err != nil {
			return nil, err
		}
		content, err := sessionCanonical(arguments)
		if err != nil {
			return nil, err
		}
		if maxSize < len(content) {
			continue
		}
		digest := sha256.Sum256(content)
		part := &protocol.SessionPart{Pointer: pointer, Sha256: digest[:], Size: uint64(len(content)), MediaType: sessionWorkPartMediaType}
		ref := SessionPartRefOf(part)
		refJson, err := sessionPartRefText(part)
		if err != nil {
			return nil, err
		}
		if savings := len(content) - len(refJson); 0 < savings {
			candidates = append(candidates, sessionWorkPartCandidate{part: part, ref: ref, content: content, savings: savings})
		}
	}
	slices.SortStableFunc(candidates, func(a, b sessionWorkPartCandidate) int { return b.savings - a.savings })
	return candidates, nil
}

// Cuts native work arguments and then the largest strings until the item fits
// SessionItemByteCount. keepWhole says whether a part may be kept within the
// run-hour budget. An item that cannot fit within SessionPartCount is refused.
func sessionCutParts(value any, settings *RecordBodySettings, keepWhole func(size uint64) bool, workPointers ...string) ([]byte, []*sessionPartCut, error) {
	item, err := sessionCanonical(value)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: an item that is no JSON: %v", ErrSessionNodeRefused, err)
	}
	if len(item) <= settings.SessionItemByteCount {
		return item, nil, nil
	}
	work, err := sessionWorkPartCandidates(value, workPointers)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
	}
	cuts := []*sessionPartCut{}
	for _, candidate := range work {
		if settings.SessionPartCount <= len(cuts) {
			break
		}
		part := candidate.part
		cut := &sessionPartCut{part: part}
		if part.GetSize() <= settings.SessionPartWholeByteCount && keepWhole(part.GetSize()) {
			cut.content = bytes.NewReader(candidate.content)
		} else {
			part.Omitted = true
		}
		if err := SessionPointerSet(value, part.GetPointer(), candidate.ref); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
		}
		cuts = append(cuts, cut)
		if item, err = sessionCanonical(value); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
		}
		if len(item) <= settings.SessionItemByteCount {
			return item, cuts, nil
		}
	}
	candidates := []*sessionItemString{}
	sessionItemStrings(value, "", &candidates)
	// the largest first; a string no larger than its reference saves nothing
	slices.SortStableFunc(candidates, func(a *sessionItemString, b *sessionItemString) int { return len(b.value) - len(a.value) })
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
		cut := &sessionPartCut{part: part}
		if part.GetSize() <= settings.SessionPartWholeByteCount && keepWhole(part.GetSize()) {
			// a view of the string, which the caller's item holds: no copy of a part is ever made
			cut.content = strings.NewReader(candidate.value)
		} else {
			part.Omitted = true
		}
		cuts = append(cuts, cut)
		if item, err = sessionCanonical(value); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
		}
	}
	if settings.SessionItemByteCount < len(item) {
		return nil, nil, fmt.Errorf("%w: an item of %d bytes past its cap in %d parts", ErrSessionNodeRefused, len(item), len(cuts))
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
