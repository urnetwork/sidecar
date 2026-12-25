// The redactor's one pass over a text (DESIGN-COMPUTE §37.5, §37.8; D-SCRUB-1, D-SCRUB-4, D-SCRUB-5): every candidate
// the rules find as written and in each decoded form, a key pair's other halves, and the listed values and secret
// variables a window finds; then the spans to redact, each replaced by its marker, overlapping spans merged under the
// first's marker so no encoded form survives beside it.

package sidecar

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

// One value the redactor met: the span of the text it stands in (its encoded bytes, where it was decoded), its rule
// and class, its bytes as decoded, and the entry a window found it by.
type scrubCandidate struct {
	start int
	end   int
	rule  string
	class ScrubClass
	value []byte
	entry *RedactionEntry
	// the text either side, every match masked, for a new entry's card
	surroundings string
}

// One span to redact.
type scrubSpan struct {
	start  int
	end    int
	rule   string
	class  ScrubClass
	marker string
}

// Every candidate in text, sorted by start: the rules' matches as written, PII where pii; a key pair's other halves;
// each decoded form's matches, at the span of its encoded bytes; and with windows, what a window finds in the text
// and in every decoded form. A candidate inside a marker already there is left out, and a duplicate kept once.
func scrubFindCandidates(text []byte, pii bool, settings *ScrubSettings, windows func(data []byte) []scrubCandidate) []scrubCandidate {
	candidates := []scrubCandidate{}
	direct, _ := findRedactMatches(text, pii)
	direct = append(scrubPairMatches(text, direct, settings.PairLineCount), direct...)
	for _, match := range direct {
		candidates = append(candidates, scrubCandidate{start: match.Start, end: match.End, rule: match.Rule, class: match.Class,
			value: text[match.Start:match.End]})
	}
	if windows != nil {
		candidates = append(candidates, windows(text)...)
	}
	for _, decoded := range scrubDecodeAll(text, settings) {
		inner := []scrubCandidate{}
		if !decoded.isPlus() && settings.DecodePrintableFraction <= scrubPrintableFraction(decoded.data) {
			matches, _ := findRedactMatches(decoded.data, false)
			matches = append(scrubPairMatches(decoded.data, matches, settings.PairLineCount), matches...)
			for _, match := range matches {
				inner = append(inner, scrubCandidate{start: match.Start, end: match.End, rule: match.Rule, class: match.Class,
					value: decoded.data[match.Start:match.End]})
			}
		}
		if windows != nil {
			inner = append(inner, windows(decoded.data)...)
		}
		for _, candidate := range inner {
			candidate.start, candidate.end = decoded.sourceSpan(candidate.start, candidate.end)
			candidates = append(candidates, candidate)
		}
	}
	markers := redactMarkerPattern().FindAllIndex(text, -1)
	kept := candidates[:0]
	for _, candidate := range candidates {
		if !slices.ContainsFunc(markers, func(marker []int) bool { return marker[0] < candidate.end && candidate.start < marker[1] }) {
			kept = append(kept, candidate)
		}
	}
	slices.SortStableFunc(kept, func(a scrubCandidate, b scrubCandidate) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	return slices.CompactFunc(kept, func(a scrubCandidate, b scrubCandidate) bool {
		// A window can find the same value as a service-specific rule.
		// Keep the first match so one displayed marker has only one fill.
		return a.start == b.start && a.end == b.end && bytes.Equal(a.value, b.value)
	})
}

// text with each span replaced by its marker, spans that overlap merged under the first's marker; and the merged
// spans as what was covered, by rule and offset in text.
func scrubApply(text []byte, spans []scrubSpan) ([]byte, []RedactMatch) {
	if len(spans) == 0 {
		return bytes.Clone(text), nil
	}
	slices.SortStableFunc(spans, func(a scrubSpan, b scrubSpan) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	merged := []scrubSpan{}
	for _, span := range spans {
		if last := len(merged) - 1; 0 <= last && span.start < merged[last].end {
			merged[last].end = max(merged[last].end, span.end)
			continue
		}
		merged = append(merged, span)
	}
	out := make([]byte, 0, len(text))
	matches := make([]RedactMatch, 0, len(merged))
	at := 0
	for _, span := range merged {
		out = append(out, text[at:span.start]...)
		out = append(out, span.marker...)
		at = span.end
		matches = append(matches, RedactMatch{Rule: span.rule, Class: span.class, Start: span.start, End: span.end})
	}
	return append(out, text[at:]...), matches
}

// The mask a card shows in a value's place, and in every other match's near it.
const scrubSurroundingMask = "•••"

// The text either side of candidate, byteCount each way cut on code points, with the value and every other
// candidate in reach masked and line breaks read as spaces: what its card shows (§37.7's card row).
func scrubSurroundings(text []byte, candidate *scrubCandidate, candidates []scrubCandidate, byteCount int) string {
	if byteCount <= 0 {
		return scrubSurroundingMask
	}
	// Adjacent masked values consume no context budget. Otherwise a single
	// long key can hide the entire lead-in to a second key on the same card.
	start := max(0, candidate.start-byteCount)
	for i := len(candidates) - 1; i >= 0; i-- {
		other := candidates[i]
		if other.end <= start {
			break
		}
		if other.end <= candidate.start && other.start < start {
			start = max(0, other.start-(other.end-start))
		}
	}
	for start < candidate.start && !utf8.RuneStart(text[start]) {
		start += 1
	}
	end := min(len(text), candidate.end+byteCount)
	for end < len(text) && end > candidate.end && !utf8.RuneStart(text[end]) {
		end -= 1
	}
	spans := []scrubSpan{}
	for _, other := range candidates {
		if other.end <= start || end <= other.start {
			continue
		}
		spans = append(spans, scrubSpan{start: max(other.start, start) - start, end: min(other.end, end) - start, marker: scrubSurroundingMask})
	}
	spans = append(spans, scrubSpan{start: candidate.start - start, end: candidate.end - start, marker: scrubSurroundingMask})
	masked, _ := scrubApply(text[start:end], spans)
	masked = bytes.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, masked)
	return string(bytes.ToValidUTF8(masked, []byte("?")))
}
