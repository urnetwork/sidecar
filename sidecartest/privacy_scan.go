// The scan: one pass over each view of each item looking for every pattern of every needle at once,
// linear in the bytes read with the patterns fixed, so T3's sweep over every object in every cluster
// stays a single read. At each offset the 8 bytes there, as they are and folded to lower case, go
// through a bitset of the patterns' first 8 bytes, and only a hit there compares a pattern whole: the
// prefilter costs a few operations a byte, and a false hit costs one comparison.
//
// A stream carries the last bytes of each chunk into the next, so a needle split across a chunk
// boundary is found as if the bytes had come at once.

package sidecartest

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/bits"
	"slices"
	"strings"
	"sync"
)

// The prefilter's bitset: 2^20 bits, 128 KiB, so thousands of patterns leave it sparse, and as many more as keep 32 bits
// a pattern. A repo of 120,000 files hooks as many keys, whose patterns filled the smaller set and had nearly every
// offset looked up in the map.
const (
	privacyPrefilterMinBits         = 20
	privacyPrefilterPatternBitCount = 32
)

// How much of a stream is read at a time.
const privacyStreamChunkByteCount = 1024 * 1024

type privacyPrefilter struct {
	bits []uint64
	// what a key's hash is shifted right by, to its bit's index
	shift    int
	patterns map[uint64][]*privacyPattern
}

func newPrivacyPrefilter(patterns []*privacyPattern) *privacyPrefilter {
	bitCount := max(privacyPrefilterMinBits, bits.Len(uint(len(patterns)*privacyPrefilterPatternBitCount)))
	prefilter := &privacyPrefilter{bits: make([]uint64, (1<<bitCount)/64), shift: 64 - bitCount, patterns: make(map[uint64][]*privacyPattern, len(patterns))}
	for _, pattern := range patterns {
		key := binary.LittleEndian.Uint64(pattern.body)
		index := prefilter.index(key)
		prefilter.bits[index/64] |= 1 << (index % 64)
		prefilter.patterns[key] = append(prefilter.patterns[key], pattern)
	}
	return prefilter
}

func (self *privacyPrefilter) index(key uint64) uint64 {
	return (key * 0x9e3779b97f4a7c15) >> self.shift
}

func (self *privacyPrefilter) mayHold(key uint64) bool {
	index := self.index(key)
	return self.bits[index/64]&(1<<(index%64)) != 0
}

// The 8 bytes of key with each ASCII upper-case letter made lower case, every byte at once: a byte's
// low seven bits plus 0x3f carry into its top bit exactly when they are 'A' or above, plus 0x25 when
// they are past 'Z', and no byte carries into the next.
func foldUint64(key uint64) uint64 {
	const ones = 0x0101010101010101
	const highs = 0x8080808080808080
	low := key & (0x7f * ones)
	atLeastA := low + (0x80-'A')*ones
	pastZ := low + (0x80-'Z'-1)*ones
	upper := atLeastA &^ pastZ &^ key & highs
	return key | upper>>2
}

func hasPrefixFolded(body []byte, folded []byte) bool {
	if len(body) < len(folded) {
		return false
	}
	for index, b := range folded {
		c := body[index]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != b {
			return false
		}
	}
	return true
}

// Every pattern of a set of needles.
type privacyMatcher struct {
	exact  *privacyPrefilter
	folded *privacyPrefilter
	// the longest pattern, which a stream keeps that many bytes back for
	maxByteCount     int
	decode           *privacyDecodeSettings
	mailForwardCodes []*privacyNeedle
}

// A matcher for needles, leaving out the patterns of withoutForms, which only a mutant sets. A forbidden
// value under secretMinByteCount is looked for raw alone (PrivacyCaptureSettings.SecretMinByteCount).
func newPrivacyMatcher(needles []*privacyNeedle, withoutForms []string, secretMinByteCount int) *privacyMatcher {
	matcher := &privacyMatcher{decode: defaultPrivacyDecodeSettings()}
	var exact, folded []*privacyPattern
	for _, needle := range needles {
		if needle.kind == privacyNeedleMailForwardCode {
			matcher.mailForwardCodes = append(matcher.mailForwardCodes, needle)
			matcher.maxByteCount = max(matcher.maxByteCount, privacyMailCodeFieldBound)
			continue
		}
		for _, pattern := range needlePatterns(needle, secretMinByteCount) {
			if slices.Contains(withoutForms, pattern.form) {
				continue
			}
			if pattern.folded {
				folded = append(folded, pattern)
			} else {
				exact = append(exact, pattern)
			}
			matcher.maxByteCount = max(matcher.maxByteCount, len(pattern.body))
		}
	}
	matcher.exact, matcher.folded = newPrivacyPrefilter(exact), newPrivacyPrefilter(folded)
	return matcher
}

// Each pattern found in view at a start offset in [from, to), with view's offset in its source.
func (self *privacyMatcher) scanRange(view []byte, from int, to int, emit func(pattern *privacyPattern, offset int)) {
	to = min(to, len(view)-privacyValueMinByteCount+1)
	for _, needle := range self.mailForwardCodes {
		scanMailForwardCodeFields(view, from, to, needle, emit)
	}
	for offset := from; offset < to; offset += 1 {
		key := binary.LittleEndian.Uint64(view[offset:])
		if self.exact.mayHold(key) {
			for _, pattern := range self.exact.patterns[key] {
				if bytes.HasPrefix(view[offset:], pattern.body) {
					emit(pattern, offset)
				}
			}
		}
		if folded := foldUint64(key); self.folded.mayHold(folded) {
			for _, pattern := range self.folded.patterns[folded] {
				if hasPrefixFolded(view[offset:], pattern.body) {
					emit(pattern, offset)
				}
			}
		}
	}
}

// The bytes the items being read may have together.
type privacyScanBudget struct {
	stateLock    sync.Mutex
	given        *sync.Cond
	maxByteCount int64
	byteCount    int64
}

func newPrivacyScanBudget(maxByteCount int64) *privacyScanBudget {
	budget := &privacyScanBudget{maxByteCount: maxByteCount}
	budget.given = sync.NewCond(&budget.stateLock)
	return budget
}

// Waits until byteCount fits beside what is read, or nothing is. The answer gives it back.
func (self *privacyScanBudget) take(byteCount int64) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for 0 < self.byteCount && self.maxByteCount < self.byteCount+byteCount {
		self.given.Wait()
	}
	self.byteCount += byteCount
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.byteCount -= byteCount
		self.given.Broadcast()
	}
}

// What an item counts for in a scan's budget. An empty one counts too, or it would pass for none being read.
func (self *privacyMatcher) itemByteCount(item *PrivacyItem) int64 {
	switch {
	case item.Open != nil:
		if item.openByteCount <= 0 {
			return int64(self.decode.MaxViewByteCount)
		}
		return min(1+item.openByteCount, int64(self.decode.MaxViewByteCount))
	case item.chunked != nil:
		return int64(1 + item.chunked.byteCount)
	}
	return int64(1 + len(item.Body))
}

// Every needle in one item, through every view its body opens.
func (self *privacyMatcher) scanItem(item *PrivacyItem) []*PrivacyFinding {
	findings := []*PrivacyFinding{}
	// one finding a needle, view and offset: a canary's text is its bytes' base32 too
	type findingKey struct {
		label  string
		view   string
		offset int64
	}
	seen := map[findingKey]bool{}
	emit := func(views []string) func(pattern *privacyPattern, offset int64) {
		return func(pattern *privacyPattern, offset int64) {
			key := findingKey{label: pattern.needle.label, view: strings.Join(views, " > "), offset: offset}
			if seen[key] {
				return
			}
			seen[key] = true
			findings = append(findings, &PrivacyFinding{
				Needle:     pattern.needle.label,
				NeedleKind: pattern.needle.kind,
				Class:      item.Class,
				Source:     item.Name,
				Offset:     offset,
				Form:       pattern.form,
				View:       strings.Join(views, " > "),
			})
		}
	}
	if item.Open != nil {
		reader, err := item.Open()
		if err != nil {
			findings = append(findings, &PrivacyFinding{Needle: item.Name, NeedleKind: privacyNeedleRefused, Class: item.Class, Source: item.Name, Form: "the item could not be opened, so nothing in it was read: " + err.Error()})
			return findings
		}
		defer reader.Close()
		// the head of a stream is kept for its views; the rest streams past
		head, err := self.scanStream(reader, self.decode.MaxViewByteCount, emit(nil))
		if err != nil {
			findings = append(findings, &PrivacyFinding{Needle: item.Name, NeedleKind: privacyNeedleRefused, Class: item.Class, Source: item.Name, Form: "reading the item failed, so the rest of it was not read: " + err.Error()})
		}
		if head != nil {
			self.scanViews(head, 1, nil, emit)
		}
		return findings
	}
	self.scanView(item.heldBody(), 0, nil, emit)
	return findings
}

// view itself, then each view it opens, to the decode settings' depth.
func (self *privacyMatcher) scanView(view []byte, depth int, views []string, emit func(views []string) func(pattern *privacyPattern, offset int64)) {
	found := emit(views)
	self.scanRange(view, 0, len(view), func(pattern *privacyPattern, offset int) {
		found(pattern, int64(offset))
	})
	self.scanViews(view, depth+1, views, emit)
}

func (self *privacyMatcher) scanViews(view []byte, depth int, views []string, emit func(views []string) func(pattern *privacyPattern, offset int64)) {
	if self.decode.MaxDepth < depth {
		return
	}
	openPrivacyViews(view, self.decode, func(opened *privacyView) {
		self.scanView(opened.body, depth, append(append([]string{}, views...), opened.name), emit)
	})
}

// scanStream's two buffers, held between items: a store's scan has tens of thousands of small ones.
type privacyStreamBuffers struct {
	buffer []byte
	chunk  []byte
}

var privacyStreamBufferPool = sync.Pool{New: func() any {
	return &privacyStreamBuffers{chunk: make([]byte, privacyStreamChunkByteCount)}
}}

// Scans a stream chunk by chunk, keeping the last maxByteCount-1 bytes of each for the next, so what
// spans a boundary is found. Returns the stream's first keepByteCount bytes when it held no more, for
// its views, else nil.
func (self *privacyMatcher) scanStream(reader io.Reader, keepByteCount int, emit func(pattern *privacyPattern, offset int64)) ([]byte, error) {
	carry := max(self.maxByteCount-1, privacyValueMinByteCount-1)
	buffers := privacyStreamBufferPool.Get().(*privacyStreamBuffers)
	buffer := slices.Grow(buffers.buffer[:0], carry+privacyStreamChunkByteCount)
	defer func() {
		buffers.buffer = buffer
		privacyStreamBufferPool.Put(buffers)
	}()
	var bufferOffset int64
	var head []byte
	whole := true
	chunk := buffers.chunk
	for {
		n, err := reader.Read(chunk)
		if 0 < n {
			if whole && len(head)+n <= keepByteCount {
				head = append(head, chunk[:n]...)
			} else {
				whole = false
				head = nil
			}
			buffer = append(buffer, chunk[:n]...)
			// every offset that a pattern of the longest length still fits after
			scanTo := len(buffer) - carry
			if 0 < scanTo {
				self.scanRange(buffer, 0, scanTo, func(pattern *privacyPattern, offset int) {
					emit(pattern, bufferOffset+int64(offset))
				})
				bufferOffset += int64(scanTo)
				buffer = append(buffer[:0], buffer[scanTo:]...)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	self.scanRange(buffer, 0, len(buffer), func(pattern *privacyPattern, offset int) {
		emit(pattern, bufferOffset+int64(offset))
	})
	if !whole {
		return nil, nil
	}
	return head, nil
}
