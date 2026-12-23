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

// An item that still exceeds its format cap after replacing its largest strings with part references.
type sessionItemCapError struct {
	byteCount int
	partCount int
}

// Reports the remaining item size and the number of parts after cutting.
func (self *sessionItemCapError) Error() string {
	return fmt.Sprintf("%s: an item of %d bytes past its cap in %d parts", ErrSessionNodeRefused, self.byteCount, self.partCount)
}

// Keeps the item-cap failure in the refused-node error family.
func (self *sessionItemCapError) Unwrap() error {
	return ErrSessionNodeRefused
}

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

// A string or structured work object that can stand by a reference in the item.
type sessionPartCandidate struct {
	pointer   string
	text      string
	arguments []byte
	savings   int
}

// Collect in member order so equal savings have stable ties. A structured
// argument candidate replaces the whole object, including its strings.
func sessionItemStrings(value any, pointer string, skip map[string]bool, candidates *[]sessionPartCandidate) {
	if skip[pointer] {
		return
	}
	switch typed := value.(type) {
	case string:
		if len(pointer)+sha256.Size*2+32 < len(typed) && utf8.ValidString(typed) {
			*candidates = append(*candidates, sessionPartCandidate{pointer: pointer, text: typed})
		}
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			sessionItemStrings(typed[key], pointer+"/"+SessionPointerEscape(key), skip, candidates)
		}
	case []any:
		for index, element := range typed {
			sessionItemStrings(element, fmt.Sprintf("%s/%d", pointer, index), skip, candidates)
		}
	}
}

// The RFC 8785 string length, without building a second copy of a large string.
func sessionCanonicalStringByteCount(value string) int {
	count := len(value) + 2
	for i := 0; i < len(value); i++ {
		switch b := value[i]; b {
		case '"', '\\', '\b', '\t', '\n', '\f', '\r':
			count++
		default:
			if b < 0x20 {
				count += len(`\u0000`) - 1
			}
		}
	}
	return count
}

// The item's byte change when a value is replaced by its reference. The
// actual digest will use the same number of hex characters.
func sessionPartSavings(pointer string, size int, encodedSize int) (int, error) {
	var digest [sha256.Size]byte
	ref, err := sessionPartRefText(&protocol.SessionPart{Pointer: pointer, Sha256: digest[:], Size: uint64(size)})
	return encodedSize - len(ref), err
}

// Each work object that can be held as a bounded part and saves room in the item.
func sessionWorkPartCandidates(value any, pointers []string) ([]sessionPartCandidate, error) {
	candidates := make([]sessionPartCandidate, 0, len(pointers))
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
		savings, err := sessionPartSavings(pointer, len(content), len(content))
		if err != nil {
			return nil, err
		}
		if 0 < savings {
			candidates = append(candidates, sessionPartCandidate{pointer: pointer, arguments: content, savings: savings})
		}
	}
	return candidates, nil
}

// Retains the existing string-part choices whenever they can fit the item.
// Otherwise work objects and ordinary strings compete by bytes saved under
// the same part cap. keepWhole applies the run-hour budget to the chosen parts.
func sessionCutParts(value any, settings *RecordBodySettings, keepWhole func(size uint64) bool, workPointers ...string) ([]byte, []*sessionPartCut, error) {
	item, err := sessionCanonical(value)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: an item that is no JSON: %v", ErrSessionNodeRefused, err)
	}
	if len(item) <= settings.SessionItemByteCount {
		return item, nil, nil
	}
	var candidates []sessionPartCandidate
	sessionItemStrings(value, "", nil, &candidates)
	slices.SortStableFunc(candidates, func(a, b sessionPartCandidate) int { return len(b.text) - len(a.text) })
	if 0 < len(workPointers) {
		remaining := len(item)
		for i, candidate := range candidates {
			if settings.SessionPartCount <= i || remaining <= settings.SessionItemByteCount {
				break
			}
			savings, err := sessionPartSavings(candidate.pointer, len(candidate.text), sessionCanonicalStringByteCount(candidate.text))
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
			}
			remaining -= savings
		}
		if settings.SessionItemByteCount < remaining {
			if candidates, err = sessionMixedPartCandidates(value, workPointers); err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
			}
		}
	}
	cuts := []*sessionPartCut{}
	for _, candidate := range candidates {
		if len(item) <= settings.SessionItemByteCount || settings.SessionPartCount <= len(cuts) {
			break
		}
		cut := candidate.cut()
		if err := SessionPointerSet(value, candidate.pointer, SessionPartRefOf(cut.part)); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
		}
		// Charge the run only once the item can be written.
		cuts = append(cuts, cut)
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

// Only disjoint values enter the mixed ranking. A work object's overall
// reduction includes the strings underneath it.
func sessionMixedPartCandidates(value any, workPointers []string) ([]sessionPartCandidate, error) {
	candidates, err := sessionWorkPartCandidates(value, workPointers)
	if err != nil {
		return nil, err
	}
	skip := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		skip[candidate.pointer] = true
	}
	var ordinary []sessionPartCandidate
	sessionItemStrings(value, "", skip, &ordinary)
	for _, candidate := range ordinary {
		saving, err := sessionPartSavings(candidate.pointer, len(candidate.text), sessionCanonicalStringByteCount(candidate.text))
		if err != nil {
			return nil, err
		}
		if 0 < saving {
			candidate.savings = saving
			candidates = append(candidates, candidate)
		}
	}
	slices.SortStableFunc(candidates, func(a, b sessionPartCandidate) int { return b.savings - a.savings })
	return candidates, nil
}

// Text parts retain a view of the original string. Structured parts keep the
// bounded canonical object prepared during selection.
func (self sessionPartCandidate) cut() *sessionPartCut {
	var digest [sha256.Size]byte
	var source BlobSource
	mediaType := sessionPartMediaType
	if self.arguments != nil {
		digest = sha256.Sum256(self.arguments)
		source = bytes.NewReader(self.arguments)
		mediaType = sessionWorkPartMediaType
	} else {
		digest = sessionStringSha256(self.text)
		source = strings.NewReader(self.text)
	}
	return &sessionPartCut{
		part:    &protocol.SessionPart{Pointer: self.pointer, Sha256: digest[:], Size: uint64(source.Size()), MediaType: mediaType},
		content: source,
	}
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

// Whether recorded, an item as its node holds it with each of parts by its reference, is uncut whole (both RFC 8785):
// no part omitted, each reference its part's own, at each part's pointer in uncut a string (its UTF-8 bytes) or an
// object (its RFC 8785 form) of the part's size and sha256, and recorded with those bytes put back equal to uncut.
// With no parts the two are equal bytes.
func sessionItemWhole(uncut []byte, recorded []byte, parts []*protocol.SessionPart) bool {
	return !slices.ContainsFunc(parts, func(part *protocol.SessionPart) bool { return part.GetOmitted() }) &&
		sessionItemMatches(uncut, recorded, parts)
}

// As sessionItemWhole, but a part past a storage cap, kept by hash and size alone (§24.10), counts where uncut holds
// text of that hash and size: the record then names what was sent, though it cannot show it.
func sessionItemMatches(uncut []byte, recorded []byte, parts []*protocol.SessionPart) bool {
	if len(parts) == 0 {
		return bytes.Equal(uncut, recorded)
	}
	if sessionPartRefsCheck(recorded, parts) != nil {
		return false
	}
	value, err := sessionItemDecode(uncut)
	if err != nil {
		return false
	}
	partBytes := make(map[string][]byte, len(parts))
	held := make([]*protocol.SessionPart, 0, len(parts))
	for _, part := range parts {
		at, err := SessionPointerGet(value, part.GetPointer())
		if err != nil {
			return false
		}
		var content []byte
		switch typed := at.(type) {
		case string:
			if digest := sessionStringSha256(typed); uint64(len(typed)) != part.GetSize() || !bytes.Equal(digest[:], part.GetSha256()) {
				return false
			}
			content = []byte(typed)
		case map[string]any:
			if content, err = sessionCanonical(typed); err != nil {
				return false
			}
			if digest := sha256.Sum256(content); uint64(len(content)) != part.GetSize() || !bytes.Equal(digest[:], part.GetSha256()) {
				return false
			}
		default:
			return false
		}
		partBytes[part.GetPointer()] = content
		// uncut holds the bytes of an omitted part, so it restores as a held one
		held = append(held, &protocol.SessionPart{Pointer: part.GetPointer(), Sha256: part.GetSha256(), Size: part.GetSize(), MediaType: part.GetMediaType()})
	}
	restored, err := sessionItemRestore(recorded, held, partBytes, sessionPartRestoreHeld)
	return err == nil && bytes.Equal(restored, uncut)
}

// The pointers of cuts, for an error or a log: never a part's bytes.
func sessionPartPointers(cuts []*sessionPartCut) string {
	pointers := []string{}
	for _, cut := range cuts {
		pointers = append(pointers, cut.part.GetPointer())
	}
	return strings.Join(pointers, ", ")
}

// A candidate string or canonical work argument with its path and estimated packing savings.
type sessionItemString struct {
	pointer string
	value   string
	// For an opted-in work argument object, value is its canonical JSON text.
	workBlock map[string]any
	savings   int
}

// Every string of value with its pointer, objects' members in key order, so a cut is the same every time.
func sessionLegacyItemStrings(value any, pointer string, strings *[]*sessionItemString, wholeArgumentPointers map[string]bool) {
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
			sessionLegacyItemStrings(typed[key], pointer+"/"+SessionPointerEscape(key), strings, wholeArgumentPointers)
		}
	case []any:
		for index, element := range typed {
			sessionLegacyItemStrings(element, fmt.Sprintf("%s/%d", pointer, index), strings, wholeArgumentPointers)
		}
	}
}

// The block marker adds one member. The envelope replaces "type":"message"
// once, regardless of the number of packed calls.
const (
	sessionPackedBlockCost    = len(`,"` + sessionWorkArgumentEncodingMember + `":"` + sessionWorkArgumentPartsVersion + `"`)
	sessionPackedEnvelopeCost = len(`"`+sessionWorkArgumentEnvelopeMember+`":"`+sessionWorkArgumentPartsVersion+`"`) - len(`"type":"message"`)
)

// Whether the legacy cut would take this string: valid UTF-8 longer than its pointer and digest.
func (self *sessionItemString) legacyEligible() bool {
	return len(self.value) > len(self.pointer)+sha256.Size*2+32 && utf8.ValidString(self.value)
}

// A work object is already canonical JSON. Text still needs its quotes and escapes.
func (self *sessionItemString) packedSavings() (int, error) {
	size := len(self.value)
	encoded := size
	if self.workBlock == nil {
		encoded = sessionCanonicalStringByteCount(self.value)
	}
	// A legacy candidate can have negative savings after adding the marker.
	// Measure those candidates exactly, even if they make the item larger.
	if encoded <= len(self.pointer)+sha256.Size*2 {
		return 0, nil
	}
	saved, err := sessionPartSavings(self.pointer, size, encoded)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
	}
	if self.workBlock != nil {
		saved -= sessionPackedBlockCost
	}
	return saved, nil
}

// A successful order determines the recorded item's hash. Plan a replacement only
// when the established order exceeds the cap. Neither plan mutates the entry or
// charges the run. Each object is disjoint from all the text candidates.
func sessionPackedFallback(candidates []*sessionItemString, size int, settings *RecordBodySettings) ([]*sessionItemString, error) {
	remaining, count := size, 0
	packed := false
	for _, candidate := range candidates {
		if count >= settings.SessionPartCount {
			break
		}
		if !candidate.legacyEligible() {
			continue
		}
		saved, err := candidate.packedSavings()
		if err != nil {
			return nil, err
		}
		if candidate.workBlock != nil && !packed {
			remaining += sessionPackedEnvelopeCost
			packed = true
		}
		remaining -= saved
		count++
		if remaining <= settings.SessionItemByteCount {
			return nil, nil
		}
	}

	// At each part count the best fit is either the highest savings overall
	// less the one-time envelope cost, or the best text-only selection.
	var ranked []*sessionItemString
	for _, candidate := range candidates {
		if !utf8.ValidString(candidate.value) {
			continue
		}
		saved, err := candidate.packedSavings()
		if err != nil {
			return nil, err
		}
		if saved > 0 {
			candidate.savings = saved
			ranked = append(ranked, candidate)
		}
	}
	slices.SortStableFunc(ranked, func(a, b *sessionItemString) int { return b.savings - a.savings })
	var text []*sessionItemString
	for _, candidate := range ranked {
		if len(text) >= settings.SessionPartCount {
			break
		}
		if candidate.workBlock == nil {
			text = append(text, candidate)
		}
	}
	mixedSize, textSize := size, size
	packed = false
	for i, candidate := range ranked {
		if i >= settings.SessionPartCount {
			break
		}
		if candidate.workBlock != nil && !packed {
			mixedSize += sessionPackedEnvelopeCost
			packed = true
		}
		mixedSize -= candidate.savings
		if i < len(text) {
			textSize -= text[i].savings
			if textSize <= settings.SessionItemByteCount && textSize < mixedSize {
				return text[:i+1], nil
			}
		}
		if mixedSize <= settings.SessionItemByteCount {
			return ranked[:i+1], nil
		}
	}
	return nil, &sessionItemCapError{byteCount: remaining, partCount: count}
}

// Cuts parts until the canonical item fits its limit, including eligible work objects when enabled.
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
	sessionLegacyItemStrings(value, "", &candidates, wholeArgumentPointers)
	// Preserve the recorded order whenever it fits.
	slices.SortStableFunc(candidates, func(a *sessionItemString, b *sessionItemString) int { return len(b.value) - len(a.value) })
	planned := false
	if len(wholeArgumentPointers) > 0 {
		fallback, err := sessionPackedFallback(candidates, len(item), settings)
		if err != nil {
			return nil, nil, err
		}
		if fallback != nil {
			candidates = fallback
			planned = true
		}
	}
	cuts := []*sessionPartCut{}
	for _, candidate := range candidates {
		if len(item) <= settings.SessionItemByteCount {
			break
		}
		if settings.SessionPartCount <= len(cuts) {
			break
		}
		if !planned && !candidate.legacyEligible() {
			continue
		}
		digest := sessionStringSha256(candidate.value)
		part := &protocol.SessionPart{Pointer: candidate.pointer, Sha256: digest[:], Size: uint64(len(candidate.value)), MediaType: sessionPartMediaType}
		ref := SessionPartRefOf(part)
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
