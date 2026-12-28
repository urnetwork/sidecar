//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// Finding and masking chosen values in a harness's own text (DESIGN-COMPUTE §37.13's there row; D-SCRUB-8), in memory:
// scrub_store_file.go reads and writes the files.
//
//	find   only the values the person redacted this time, in every form §37.5 decodes: no rule runs, so nothing the
//	       person was not asked about is ever changed
//	json   a line of JSON keeps every byte but the ones a value stands in: a marker needs no escape, so only the
//	       inside of a string changes and the line stays one line. JSON inside a string, a tool's arguments, is read
//	       as JSON too, so it still parses
//	left   what the harness reads as its own stays, counted: an object's own keys, an id, a type, a path, a branch or a
//	       number (QD-2040's rule), and text a provider sealed. What a tool or a person wrote is free, keys included
//	torn   a line a crash cut short is no JSON: it is masked as plain text

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// A masked line that no longer parses, which no file is written from.
var errScrubStoreFormat = errors.New("redaction: a masked line does not keep its format")

// One value's place in a text, and the marker that takes it.
type scrubStoreMatch struct {
	start   int
	end     int
	entryId string
	marker  string
}

// Finds the values of a few redacted entries. It holds the list's keys, so it lives as long as one search or rewrite.
// Not safe for concurrent use.
type scrubStoreMatcher struct {
	// the chosen entries alone, under every epoch's key; reached by nothing else
	list     *RedactionList
	settings *ScrubSettings
	stores   *ScrubStoreSettings
	// the entries' ids, whole, sorted
	entryIds []string
	// the shortest value's length; no shorter text can hold one in any form
	shortest int
	overlap  int
	// an entry kept without its length can't be found by a window
	blind bool
	// the file reader's window, used again for each file
	buffer []byte
}

// A matcher of the entries named by id or a prefix of 8 or more: ErrRedactionAnswer for one the person has not
// redacted, since a store is only ever rewritten for a redaction.
func (self *RedactionList) storeMatcher(entryIds []string, stores *ScrubStoreSettings) (*scrubStoreMatcher, error) {
	if len(entryIds) == 0 {
		return nil, ErrRedactionAnswer
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	chosen := &RedactionList{settings: self.settings, clock: self.clock, random: self.random, loaded: true,
		file:    &redactionListFile{Version: redactionListVersion, RulesVersion: ScrubRulesVersion, Epochs: slices.Clone(self.file.Epochs)},
		entries: map[string]*RedactionEntry{}, windows: maps.Clone(self.windows), asks: map[string]*RedactionAsk{},
		variables: map[int]map[uint64][]*redactionVariable{}}
	// the chosen entries alone are indexed below
	clear(chosen.windows)
	matcher := &scrubStoreMatcher{list: chosen, stores: stores, overlap: stores.OverlapByteCount}
	for _, id := range entryIds {
		entry, err := self.entryByPrefixWithLock(id)
		if err != nil {
			return nil, err
		}
		if entry.State != RedactionStateRedact {
			return nil, ErrRedactionAnswer
		}
		if chosen.entries[entry.Id] != nil {
			continue
		}
		copied := *entry
		chosen.indexWithLock(&copied)
		matcher.entryIds = append(matcher.entryIds, entry.Id)
		if entry.Length <= 0 {
			matcher.blind = true
			continue
		}
		if matcher.shortest == 0 || entry.Length < matcher.shortest {
			matcher.shortest = entry.Length
		}
		// a value escaped or percent encoded twice takes nine bytes for one
		matcher.overlap = max(matcher.overlap, 2*9*entry.Length)
	}
	slices.Sort(matcher.entryIds)
	matcher.settings = chosen.decodeSettingsWithLock()
	return matcher, nil
}

// How much of a text find decodes at once.
func (self *scrubStoreMatcher) window() int {
	return max(self.stores.WindowByteCount, 4*self.overlap)
}

// Whether text holds a value as written: the quick look a search takes at every file first.
func (self *scrubStoreMatcher) holdsAsWritten(text []byte) bool {
	return 0 < self.shortest && self.shortest <= len(text) && 0 < len(self.list.windowCandidatesWithLock(text))
}

// Every place in text a value stands, as written or in a decoded form, at its encoded bytes; overlapping places are one,
// and a marker already there holds none.
func (self *scrubStoreMatcher) find(text []byte) []scrubStoreMatch {
	if self.shortest == 0 || len(text) < self.shortest {
		return nil
	}
	window := self.window()
	matches := []scrubStoreMatch{}
	for at := 0; ; {
		end := min(at+window, len(text))
		for _, match := range self.findWindow(text[at:end]) {
			// at a cut a value may be a piece of a longer one, and the window beside it sees it whole
			if (match.start == 0 && 0 < at) || (match.end == end-at && end < len(text)) {
				continue
			}
			match.start += at
			match.end += at
			matches = append(matches, match)
		}
		if end == len(text) {
			break
		}
		at = self.nextWindow(text, end-self.overlap)
	}
	slices.SortStableFunc(matches, func(a scrubStoreMatch, b scrubStoreMatch) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	merged := matches[:0]
	for _, match := range matches {
		if last := len(merged) - 1; 0 <= last && match.start < merged[last].end {
			merged[last].end = max(merged[last].end, match.end)
			continue
		}
		merged = append(merged, match)
	}
	return merged
}

// Where a window cut at at starts: after the encoded run at stands in, where that is near, since a run read from its
// middle may decode to nothing.
func (self *scrubStoreMatcher) nextWindow(text []byte, at int) int {
	for start := at; at-self.overlap/2 < start; start -= 1 {
		if b := text[start-1]; !scrubIsHex(b) && !('G' <= b && b <= 'Z') && !('g' <= b && b <= 'z') && !bytes.ContainsRune([]byte("+/-_=%"), rune(b)) {
			return start
		}
	}
	return at
}

// find over one window.
func (self *scrubStoreMatcher) findWindow(text []byte) []scrubStoreMatch {
	candidates := self.list.windowCandidatesWithLock(text)
	for _, decoded := range scrubDecodeAll(text, self.settings) {
		for _, candidate := range self.list.windowCandidatesWithLock(decoded.data) {
			candidate.start, candidate.end = decoded.sourceSpan(candidate.start, candidate.end)
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	markers := redactMarkerPattern().FindAllIndex(text, -1)
	matches := []scrubStoreMatch{}
	for _, candidate := range candidates {
		if slices.ContainsFunc(markers, func(marker []int) bool { return marker[0] < candidate.end && candidate.start < marker[1] }) {
			continue
		}
		matches = append(matches, scrubStoreMatch{start: candidate.start, end: candidate.end, entryId: candidate.entry.Id,
			marker: self.list.markerWithLock(candidate.rule, candidate.value)})
	}
	return matches
}

// How the walk treats what stands at a place of a line.
type scrubStoreMode int

const (
	// the harness's own object: each field by its name
	scrubStoreModeNamed scrubStoreMode = iota
	// a tool's or a person's: every string is masked, keys too
	scrubStoreModeFree
	// the harness's own, or sealed by a provider: nothing changes, and what holds a value is counted
	scrubStoreModeLeft
)

// How one harness writes a line, by field name wherever it stands in the harness's own objects.
type scrubStoreShape struct {
	// a string, or a list of strings, the harness reads as its own: an id, a type, a path, a choice of its settings
	leftNames map[string]bool
	// a choice where it is a string, and text where it is a list
	leftStrings map[string]bool
	// an object that is all the harness's own
	leftTrees map[string]bool
	// what a tool or a person wrote, whatever its form
	freeNames map[string]bool
	// a provider's seal of the reasoning beside it
	sealNames map[string]bool
	// the text of that reasoning
	reasoningNames map[string]bool
	// the version of the harness that wrote the line, empty where the line names none
	version func(line []byte) string
}

// How a field of an object in mode is treated, by its name and its value's first byte.
func (self *scrubStoreShape) field(mode scrubStoreMode, name string, first byte) scrubStoreMode {
	switch {
	case mode != scrubStoreModeNamed:
		return mode
	case self.leftTrees[name], self.sealNames[name], self.leftNames[name] && first != '{', self.leftStrings[name] && first == '"':
		return scrubStoreModeLeft
	case self.freeNames[name]:
		return scrubStoreModeFree
	}
	return scrubStoreModeNamed
}

// A piece of a line, and where each of its bytes stands there: at base plus its offset, or, for a piece of what decoded
// holds from its byte at on, at base plus the place decoded gives.
type scrubStoreText struct {
	data    []byte
	base    int
	decoded *scrubDecoded
	at      int
}

// The line's bytes data[start:end] came from.
func (self *scrubStoreText) span(start int, end int) (int, int) {
	if self.decoded == nil {
		return self.base + start, self.base + end
	}
	first, next := self.decoded.sourceSpan(self.at+start, self.at+end)
	return self.base + first, self.base + next
}

// The JSON string whose inside is data[start:end], unescaped.
func (self *scrubStoreText) unescaped(start int, end int) *scrubStoreText {
	body := self.data[start:end]
	if bytes.IndexByte(body, '\\') < 0 {
		if self.decoded == nil {
			return &scrubStoreText{data: body, base: self.base + start}
		}
		return &scrubStoreText{data: body, base: self.base, decoded: self.decoded, at: self.at + start}
	}
	outer, first, base := &scrubDecoded{data: body}, 0, self.base+start
	if self.decoded != nil {
		outer, first, base = self.decoded, self.at+start, self.base
	}
	data, place := scrubEscapeSpelling.decode(body, first)
	return &scrubStoreText{data: data, base: base, decoded: &scrubDecoded{data: data, outer: outer, place: place}}
}

// What a search or a rewrite found in a file so far.
type scrubStoreTally struct {
	count    int
	left     int
	sealed   bool
	entryIds []string
}

// Counts a match's entry.
func (self *scrubStoreTally) note(match scrubStoreMatch) {
	if !slices.Contains(self.entryIds, match.entryId) {
		self.entryIds = append(self.entryIds, match.entryId)
	}
}

// One line's or document's walk.
type scrubStoreWalk struct {
	matcher *scrubStoreMatcher
	shape   *scrubStoreShape
	tally   *scrubStoreTally
	matches []scrubStoreMatch
}

// text with every value masked, all of it plain.
func (self *scrubStoreMatcher) maskText(text []byte, tally *scrubStoreTally) []byte {
	return scrubStoreApply(text, self.find(text), tally)
}

// line, which is valid JSON, with every value masked where shape lets one be; nil shape reads all of it as free.
func (self *scrubStoreMatcher) maskJson(line []byte, shape *scrubStoreShape, tally *scrubStoreTally) ([]byte, error) {
	mode := scrubStoreModeNamed
	if shape == nil {
		mode = scrubStoreModeFree
	}
	walk := &scrubStoreWalk{matcher: self, shape: shape, tally: tally}
	walk.value(&scrubStoreText{data: line}, 0, mode, 0)
	if len(walk.matches) == 0 {
		return line, nil
	}
	slices.SortFunc(walk.matches, func(a scrubStoreMatch, b scrubStoreMatch) int { return a.start - b.start })
	masked := scrubStoreApply(line, walk.matches, tally)
	if !json.Valid(masked) {
		return nil, errScrubStoreFormat
	}
	return masked, nil
}

// text with each of matches, sorted and apart, replaced by its marker, and counted.
func scrubStoreApply(text []byte, matches []scrubStoreMatch, tally *scrubStoreTally) []byte {
	if len(matches) == 0 {
		return text
	}
	masked := make([]byte, 0, len(text))
	at := 0
	for _, match := range matches {
		masked = append(append(masked, text[at:match.start]...), match.marker...)
		at = match.end
		tally.count += 1
		tally.note(match)
	}
	return append(masked, text[at:]...)
}

// Walks the JSON value at text.data[at:], and answers where it ends. text is known to be valid JSON.
func (self *scrubStoreWalk) value(text *scrubStoreText, at int, mode scrubStoreMode, depth int) int {
	data := text.data
	at = scrubStoreSkipSpace(data, at)
	switch data[at] {
	case '{':
		return self.object(text, at+1, mode, depth)
	case '[':
		for at += 1; ; {
			at = scrubStoreSkipSpace(data, at)
			switch data[at] {
			case ']':
				return at + 1
			case ',':
				at += 1
			default:
				at = self.value(text, at, mode, depth)
			}
		}
	case '"':
		end := scrubStoreStringEnd(data, at)
		self.leaf(text.unescaped(at+1, end-1), mode, depth)
		return end
	}
	end := at
	for end < len(data) && !bytes.ContainsRune([]byte(",]} \t\r\n"), rune(data[end])) {
		end += 1
	}
	// a marker is no number
	if self.matcher.holdsAsWritten(data[at:end]) {
		self.leave(data[at:end])
	}
	return end
}

// Walks an object from past its brace to past its end.
func (self *scrubStoreWalk) object(text *scrubStoreText, at int, mode scrubStoreMode, depth int) int {
	data := text.data
	seal, reasoning := false, false
	for {
		at = scrubStoreSkipSpace(data, at)
		if data[at] == ',' {
			at += 1
			continue
		}
		if data[at] == '}' {
			self.tally.sealed = self.tally.sealed || seal && reasoning
			return at + 1
		}
		end := scrubStoreStringEnd(data, at)
		key := text.unescaped(at+1, end-1)
		keyMode := scrubStoreModeLeft
		if mode == scrubStoreModeFree {
			keyMode = scrubStoreModeFree
		}
		self.leaf(key, keyMode, depth)
		// past the colon
		at = scrubStoreSkipSpace(data, scrubStoreSkipSpace(data, end)+1)
		next := mode
		if mode == scrubStoreModeNamed {
			name := string(key.data)
			next = self.shape.field(mode, name, data[at])
			seal = seal || self.shape.sealNames[name] && !bytes.HasPrefix(data[at:], []byte(`""`)) && !bytes.HasPrefix(data[at:], []byte("null"))
			before := len(self.matches)
			at = self.value(text, at, next, depth)
			reasoning = reasoning || self.shape.reasoningNames[name] && before < len(self.matches)
			continue
		}
		at = self.value(text, at, next, depth)
	}
}

// Masks one string, or counts it where it stays. JSON inside a string is walked as free JSON.
func (self *scrubStoreWalk) leaf(text *scrubStoreText, mode scrubStoreMode, depth int) {
	if len(text.data) < self.matcher.shortest {
		return
	}
	if mode == scrubStoreModeLeft {
		if 0 < len(self.matcher.find(text.data)) {
			self.leave(text.data)
		}
		return
	}
	if depth < self.matcher.settings.DecodeDepth && scrubStoreIsJson(text.data) {
		self.value(text, 0, scrubStoreModeFree, depth+1)
		return
	}
	for _, match := range self.matcher.find(text.data) {
		match.start, match.end = text.span(match.start, match.end)
		self.matches = append(self.matches, match)
	}
}

// Counts a place that keeps a value.
func (self *scrubStoreWalk) leave(data []byte) {
	self.tally.left += 1
	for _, match := range self.matcher.find(data) {
		self.tally.note(match)
	}
}

// Whether data is a JSON object or list, whole.
func scrubStoreIsJson(data []byte) bool {
	at := scrubStoreSkipSpace(data, 0)
	return at < len(data) && (data[at] == '{' || data[at] == '[') && json.Valid(data)
}

// The next byte of data from at that is no JSON space.
func scrubStoreSkipSpace(data []byte, at int) int {
	for at < len(data) && (data[at] == ' ' || data[at] == '\t' || data[at] == '\r' || data[at] == '\n') {
		at += 1
	}
	return at
}

// Past the end of the JSON string that opens at data[at].
func scrubStoreStringEnd(data []byte, at int) int {
	for at += 1; data[at] != '"'; at += 1 {
		if data[at] == '\\' {
			at += 1
		}
	}
	return at + 1
}

// The names in text, separated by spaces, as a set.
func scrubStoreNames(text string) map[string]bool {
	names := map[string]bool{}
	for _, name := range strings.Fields(text) {
		if names[name] {
			panic(fmt.Sprintf("redaction: the field %s is listed twice", name))
		}
		names[name] = true
	}
	return names
}
