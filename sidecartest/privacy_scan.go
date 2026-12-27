// The scan: one pass over each view of each item looking for every pattern of every needle at once,
// linear in the bytes read with the patterns fixed, so T3's sweep over every object in every cluster
// stays a single read. At each offset the 8 bytes there, as they are and folded to lower case, go
// through a filter of the patterns' first 8 bytes, and only a hit there compares a pattern whole: the
// prefilter costs a few operations a byte, and a false hit costs a look at the patterns' keys.
//
// A stream carries the last bytes of each chunk into the next, so a needle split across a chunk
// boundary is found as if the bytes had come at once.

package sidecartest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math/bits"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// The prefilter's bits: 128 KiB at least, and as many more as keep 8 a pattern. A key sets three bits of one word, so that
// what holds no pattern passes one time in thirty at most, for one look into memory. A repo of 120,000 files hooks as
// many keys, and with one bit each the scan of a small world takes minutes.
const (
	privacyPrefilterMinWordBits      = 14
	privacyPrefilterWordPatternCount = 8
)

// How much of a stream is read at a time.
const privacyStreamChunkByteCount = 1024 * 1024

// The patterns of one folding by their first 8 bytes, each as the place of its needle and its own among its needle's
// forms (privacyMatcher.pattern). A world's test hook gives hundreds of thousands of keys, each looked for in about
// twenty forms, whose texts took more memory than the world itself. Its adds have one caller at a time, and no reader.
type privacyPrefilter struct {
	words []uint64
	// what a key's hash is shifted right by, to its word's index
	shift int
	// by the last bits of a key's hash, one more than the place of the last pattern added there, 0 for none
	buckets []uint32
	// by a pattern's place: its first 8 bytes, its needle and form, and what buckets held before it
	keys    []uint64
	needles []uint32
	forms   []uint8
	nexts   []uint32
}

func newPrivacyPrefilter() *privacyPrefilter {
	prefilter := &privacyPrefilter{}
	prefilter.resize(privacyPrefilterMinWordBits)
	return prefilter
}

// Sets the bits and the buckets anew, for 2^wordBits words.
func (self *privacyPrefilter) resize(wordBits int) {
	self.words, self.shift = make([]uint64, 1<<wordBits), 64-wordBits
	self.buckets = make([]uint32, privacyPrefilterWordPatternCount<<wordBits)
	for place, key := range self.keys {
		self.set(uint32(place), key)
	}
}

func (self *privacyPrefilter) set(place uint32, key uint64) {
	hash := privacyKeyHash(key)
	self.words[hash>>self.shift] |= privacyHashBits(hash)
	bucket := self.bucket(hash)
	self.nexts[place] = self.buckets[bucket]
	self.buckets[bucket] = place + 1
}

// Adds a pattern that starts with key.
func (self *privacyPrefilter) add(key uint64, needle uint32, form uint8) {
	place := len(self.keys)
	self.keys, self.needles, self.forms, self.nexts = append(self.keys, key), append(self.needles, needle), append(self.forms, form), append(self.nexts, 0)
	if len(self.buckets) < len(self.keys) {
		self.resize(64 - self.shift + 1)
		return
	}
	self.set(uint32(place), key)
}

func (self *privacyPrefilter) bucket(hash uint64) uint64 {
	return (hash << 6) >> (64 - bits.TrailingZeros(uint(len(self.buckets))))
}

// The places of the patterns that start with key, whose hash is hash, in the order they were added.
func (self *privacyPrefilter) places(key uint64, hash uint64) []uint32 {
	var places []uint32
	for next := self.buckets[self.bucket(hash)]; next != 0; next = self.nexts[next-1] {
		if self.keys[next-1] == key {
			places = append(places, next-1)
		}
	}
	slices.Reverse(places)
	return places
}

// Whether a pattern may start with the key of that hash.
func (self *privacyPrefilter) mayHold(hash uint64) bool {
	set := privacyHashBits(hash)
	return self.words[hash>>self.shift]&set == set
}

const privacyHashFirstFactor, privacyHashSecondFactor = 0x9e3779b97f4a7c15, 0xa0761d6478bd642f

// Its upper bits, which name a word, depend on every byte of key.
func privacyKeyHash(key uint64) uint64 {
	hash := key * privacyHashFirstFactor
	hash ^= hash >> 32
	return hash * privacyHashSecondFactor
}

// The three bits that a key sets in its word, from the bits of its hash below the word's.
func privacyHashBits(hash uint64) uint64 {
	return 1<<(hash>>34&63) | 1<<(hash>>28&63) | 1<<(hash>>22&63)
}

// Each byte in lower case, where it is an ASCII letter.
var privacyFoldedBytes = func() (folded [256]uint8) {
	for value := range folded {
		folded[value] = uint8(value)
		if 'A' <= value && value <= 'Z' {
			folded[value] += 'a' - 'A'
		}
	}
	return folded
}()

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

// Every pattern of a set of needles. Scans may read it at the same time, and add has no other caller and no scan beside
// it.
type privacyMatcher struct {
	exact  *privacyPrefilter
	folded *privacyPrefilter
	// the longest pattern, which a stream keeps that many bytes back for
	maxByteCount     int
	decode           *privacyDecodeSettings
	mailForwardCodes []*privacyNeedle
	// what a pattern's place in a prefilter leads back to
	needles            []*privacyNeedle
	withoutForms       []string
	secretMinByteCount int
	// the patterns whose first 8 bytes a scan met, by needle and form
	met sync.Map
	// what it read of the bodies held by chunks, for the needles it has
	clean *privacyCleanChunks
	// how many scans read it, counted by the capture that holds it
	scanCount int
	// how much the scans read of items, and how much more they were given that they had read before
	readByteCount, repeatedByteCount atomic.Int64
	// how much they read of the views that items opened
	viewReadByteCount atomic.Int64
}

// A matcher for needles, leaving out the patterns of withoutForms, which only a mutant sets. A forbidden
// value under secretMinByteCount is looked for raw alone (PrivacyCaptureSettings.SecretMinByteCount).
func newPrivacyMatcher(needles []*privacyNeedle, withoutForms []string, secretMinByteCount int) *privacyMatcher {
	matcher := &privacyMatcher{decode: defaultPrivacyDecodeSettings(), exact: newPrivacyPrefilter(), folded: newPrivacyPrefilter(), withoutForms: withoutForms, secretMinByteCount: secretMinByteCount}
	matcher.add(needles)
	return matcher
}

// How many needles' forms are made at a time, on every processor.
const privacyMatcherAddCount = 8192

// Has the matcher look for needles too.
func (self *privacyMatcher) add(needles []*privacyNeedle) {
	// what held none of the others may hold one of these
	self.clean = newPrivacyCleanChunks()
	type start struct {
		key    uint64
		form   uint8
		folded bool
	}
	starts := make([][]start, min(len(needles), privacyMatcherAddCount))
	for added := range slices.Chunk(needles, privacyMatcherAddCount) {
		var taken, longest atomic.Int64
		var makes sync.WaitGroup
		for range min(runtime.GOMAXPROCS(0), len(added)) {
			makes.Go(func() {
				byteCount := 0
				for at := int(taken.Add(1)) - 1; at < len(added); at = int(taken.Add(1)) - 1 {
					starts[at] = starts[at][:0]
					if added[at].kind == privacyNeedleMailForwardCode {
						continue
					}
					for form, pattern := range needlePatterns(added[at], self.secretMinByteCount) {
						if !slices.Contains(self.withoutForms, pattern.form) {
							starts[at] = append(starts[at], start{key: binary.LittleEndian.Uint64(pattern.body), form: uint8(form), folded: pattern.folded})
							byteCount = max(byteCount, len(pattern.body))
						}
					}
				}
				for held := longest.Load(); held < int64(byteCount) && !longest.CompareAndSwap(held, int64(byteCount)); held = longest.Load() {
				}
			})
		}
		makes.Wait()
		self.maxByteCount = max(self.maxByteCount, int(longest.Load()))
		for at, needle := range added {
			place := uint32(len(self.needles))
			self.needles = append(self.needles, needle)
			if needle.kind == privacyNeedleMailForwardCode {
				self.mailForwardCodes = append(self.mailForwardCodes, needle)
				self.maxByteCount = max(self.maxByteCount, privacyMailCodeFieldBound)
			}
			for _, start := range starts[at] {
				if start.folded {
					self.folded.add(start.key, place, start.form)
				} else {
					self.exact.add(start.key, place, start.form)
				}
			}
		}
	}
}

// The pattern at a place of one of the prefilters, made again from its needle.
func (self *privacyMatcher) pattern(prefilter *privacyPrefilter, place uint32) *privacyPattern {
	needle, form := prefilter.needles[place], prefilter.forms[place]
	key := uint64(needle)<<8 | uint64(form)
	if met, ok := self.met.Load(key); ok {
		return met.(*privacyPattern)
	}
	pattern := needlePatterns(self.needles[needle], self.secretMinByteCount)[form]
	self.met.Store(key, pattern)
	return pattern
}

// Each pattern found in view at a start offset in [from, to), with view's offset in its source. bare says that not even
// a pattern's first privacyValueMinByteCount bytes stand at one of these offsets; a mail forward code has no such first
// bytes, so nothing is bare where one is looked for.
func (self *privacyMatcher) scanRange(view []byte, from int, to int, emit func(pattern *privacyPattern, offset int)) (bare bool) {
	to = min(to, len(view)-privacyValueMinByteCount+1)
	bare = len(self.mailForwardCodes) == 0
	for _, needle := range self.mailForwardCodes {
		scanMailForwardCodeFields(view, from, to, needle, emit)
	}
	if to <= from {
		return bare
	}
	// one pass over gigabytes, in a test's build that inlines no call: the filters' own steps (privacyKeyHash, mayHold)
	// are written out, and the 8 bytes at an offset are those at the one before with one more
	exactWords, exactShift, foldedWords, foldedShift := self.exact.words, self.exact.shift, self.folded.words, self.folded.shift
	key, folded := uint64(0), uint64(0)
	for _, value := range view[from : from+privacyValueMinByteCount-1] {
		key, folded = key>>8|uint64(value)<<56, folded>>8|uint64(privacyFoldedBytes[value])<<56
	}
	for index, value := range view[from+privacyValueMinByteCount-1 : to+privacyValueMinByteCount-1] {
		key, folded = key>>8|uint64(value)<<56, folded>>8|uint64(privacyFoldedBytes[value])<<56
		hash := key * privacyHashFirstFactor
		hash = (hash ^ hash>>32) * privacyHashSecondFactor
		set := uint64(1)<<(hash>>34&63) | 1<<(hash>>28&63) | 1<<(hash>>22&63)
		foldedHash := folded * privacyHashFirstFactor
		foldedHash = (foldedHash ^ foldedHash>>32) * privacyHashSecondFactor
		foldedSet := uint64(1)<<(foldedHash>>34&63) | 1<<(foldedHash>>28&63) | 1<<(foldedHash>>22&63)
		if exactWords[hash>>exactShift]&set == set {
			for _, place := range self.exact.places(key, hash) {
				bare = false
				if pattern := self.pattern(self.exact, place); bytes.HasPrefix(view[from+index:], pattern.body) {
					emit(pattern, from+index)
				}
			}
		}
		if foldedWords[foldedHash>>foldedShift]&foldedSet == foldedSet {
			for _, place := range self.folded.places(folded, foldedHash) {
				bare = false
				if pattern := self.pattern(self.folded, place); hasPrefixFolded(view[from+index:], pattern.body) {
					emit(pattern, from+index)
				}
			}
		}
	}
	return bare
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
func (self *privacyMatcher) itemByteCount(item *PrivacyItem, probeByteCount int64) int64 {
	switch {
	case item.Open != nil:
		if item.openByteCount <= 0 {
			return max(probeByteCount, 1)
		}
		return min(1+item.openByteCount, int64(self.decode.MaxViewByteCount))
	case item.chunked != nil:
		return int64(1 + item.chunked.byteCount)
	}
	return int64(1 + len(item.Body))
}

// Every needle in one item, through every view its body opens. long is called once, before more than probeByteCount of a
// stream of unknown length is kept.
func (self *privacyMatcher) scanItem(item *PrivacyItem, probeByteCount int64, long func()) []*PrivacyFinding {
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
		if err != nil && item.gone != nil && errors.Is(err, fs.ErrNotExist) {
			// its tree is listed again and read as it stands then (privacyRelistedItems)
			item.gone()
			return findings
		}
		if err != nil {
			findings = append(findings, &PrivacyFinding{Needle: item.Name, NeedleKind: privacyNeedleRefused, Class: item.Class, Source: item.Name, Form: "the item could not be opened, so nothing in it was read: " + err.Error()})
			return findings
		}
		defer reader.Close()
		if 0 < item.openByteCount {
			long = nil
		}
		// the head of a stream is kept for its views; the rest streams past
		head, err := self.scanStream(reader, self.decode.MaxViewByteCount, probeByteCount, long, emit(nil))
		if err != nil {
			findings = append(findings, &PrivacyFinding{Needle: item.Name, NeedleKind: privacyNeedleRefused, Class: item.Class, Source: item.Name, Form: "reading the item failed, so the rest of it was not read: " + err.Error()})
		}
		if head != nil {
			self.scanViews(head, false, 1, nil, emit)
		}
		return findings
	}
	if item.chunked != nil && self.clean.of(item.chunked) {
		buffer := privacyChunkedBuffers.Get().(*[]byte)
		defer privacyChunkedBuffers.Put(buffer)
		*buffer = item.chunked.bytes(*buffer)
		bare := self.scanChunked(item.chunked, *buffer, emit(nil))
		self.scanViews(*buffer, bare, 1, nil, emit)
		return findings
	}
	body := item.heldBody()
	self.readByteCount.Add(int64(len(body)))
	self.scanView(&privacyView{body: body}, false, 0, nil, emit)
	return findings
}

// What a body held by its chunks is put together in, taken again by the next.
var privacyChunkedBuffers = sync.Pool{New: func() any { return &[]byte{} }}

// body, which chunked holds, but for the chunks that were read before what follows them here, and held nothing. bare is
// scanRange's of all of body, those chunks too.
func (self *privacyMatcher) scanChunked(chunked *privacyChunkedBody, body []byte, found func(pattern *privacyPattern, offset int64)) (bare bool) {
	after := max(self.maxByteCount-1, privacyValueMinByteCount-1)
	clean, readByteCount := []privacyChunkWindow{}, 0
	unread, bare := self.clean.unread(chunked, after)
	for _, window := range unread {
		held := true
		view := body[window.at:min(len(body), window.at+window.byteCount+after)]
		window.bare = self.scanRange(view, 0, window.byteCount, func(pattern *privacyPattern, offset int) {
			held = false
			found(pattern, int64(window.at+offset))
		})
		bare = bare && window.bare
		if held {
			clean = append(clean, window)
		}
		readByteCount += window.byteCount
	}
	self.clean.addWindows(clean)
	self.readByteCount.Add(int64(readByteCount))
	self.repeatedByteCount.Add(int64(len(body) - readByteCount))
	return bare
}

// view itself, or what is around its escapes, then each view it opens, to the decode settings' depth. bare says that the
// body view was opened from is bare (scanRange).
func (self *privacyMatcher) scanView(view *privacyView, bare bool, depth int, views []string, emit func(views []string) func(pattern *privacyPattern, offset int64)) {
	found := emit(views)
	after := max(self.maxByteCount-1, privacyValueMinByteCount-1)
	scan := func(from int, to int) bool {
		if 0 < depth {
			self.viewReadByteCount.Add(int64(to - from))
		}
		return self.scanRange(view.body[:min(len(view.body), to+after)], from, to, func(pattern *privacyPattern, offset int) {
			found(pattern, int64(offset))
		})
	}
	// how long before an escape what holds it may start: all of the longest pattern. Where the body that view was opened
	// from is bare, only a pattern's first bytes: any that hold no escape stand in that body too, where there are none. A
	// server's log is random bytes with an escape every few tens of KB, and a case's longest key takes many KB in some of
	// its forms, so each of the views would be read in large part again.
	before := self.maxByteCount - 1
	if bare {
		before = privacyValueMinByteCount - 1
	}
	if view.changes == nil {
		bare = scan(0, len(view.body))
	}
	to := 0
	for _, at := range view.changes {
		// all that may hold the byte there, or run over the break before it
		bare = scan(max(to, at-before), at+1) && bare
		to = at + 1
	}
	self.scanViews(view.body, bare, depth+1, views, emit)
}

// Each view that view opens. bare is scanRange's of all of view, false where that is not known.
func (self *privacyMatcher) scanViews(view []byte, bare bool, depth int, views []string, emit func(views []string) func(pattern *privacyPattern, offset int64)) {
	if self.decode.MaxDepth < depth {
		return
	}
	openPrivacyViews(view, self.decode, func(opened *privacyView) {
		self.scanView(opened, bare, depth, append(append([]string{}, views...), opened.name), emit)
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
// its views, else nil. long, unless nil, is called once, before more than probeByteCount are kept.
func (self *privacyMatcher) scanStream(reader io.Reader, keepByteCount int, probeByteCount int64, long func(), emit func(pattern *privacyPattern, offset int64)) ([]byte, error) {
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
			self.readByteCount.Add(int64(n))
			if long != nil && probeByteCount < int64(len(head)+n) {
				long()
				long = nil
			}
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
