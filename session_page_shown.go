//go:build !ios_extension && !sidecar_http

// What a view gets of a run's record once the person redacted a value of it (DESIGN-COMPUTE §37.11, D-SCRUB-13). What was sealed
// before the redaction holds the value as written until its rewrite reaches it (§37.9), which waits for each device that holds the
// run, and a view shows the marker from the redaction on:
//
//	page   each item with the value's marker, one that can't be checked withheld
//	part   a range of a long text likewise. A value can begin before the range or end after it, so the text around it is read
//	       too, and a value that ends after the range is whole in it: Count says where the next one begins
//	count  how many redactions this device's list took, by which a view that has no events of the run sees that it is to read it
//	       again
//
// What the record holds is left as it is, and a value that is asked about or kept shows as written.

package sidecar

import (
	"cmp"
	"slices"
)

// See the file header.
func (self *RedactionList) showPage(page *SessionPage) error {
	page.RedactedCount = self.redactedTold()
	redacts, err := self.redactsShown()
	if err != nil || !redacts {
		return err
	}
	projection := scrubHistory{RedactionList: self, keepReasoning: true}
	for _, node := range page.Nodes {
		if len(node.Item) == 0 {
			continue
		}
		item, _, err := projection.projectHistoryJson(node.Item)
		if err != nil {
			node.Item, node.Invalid = nil, err.Error()
			continue
		}
		node.Item = item
	}
	return nil
}

// See the file header. read answers at most count bytes of the same part from offset on.
func (self *RedactionList) showPart(part *SessionPartRange, read func(offset int64, count int) ([]byte, error)) error {
	redacts, err := self.redactsShown()
	if err != nil || !redacts {
		return err
	}
	text := func(from int64, to int64) ([]byte, error) {
		whole := []byte{}
		for from < to {
			piece, err := read(from, int(to-from))
			if err != nil {
				return nil, err
			}
			if len(piece) == 0 {
				break
			}
			whole = append(whole, piece...)
			from += int64(len(piece))
		}
		return whole, nil
	}
	reach := self.shownReach()
	end := part.Offset + int64(len(part.Data))
	before, err := text(max(part.Offset-reach, 0), part.Offset)
	if err != nil {
		return err
	}
	after, err := text(end, min(end+reach, part.Size))
	if err != nil {
		return err
	}
	shown, count := self.shownRange(slices.Concat(before, part.Data, after), len(before), len(before)+len(part.Data))
	if len(shown) != count {
		part.Count = int64(count)
	}
	part.Data = shown
	return nil
}

// How far a value that the list redacts can reach past the edge of a text that is cut in the middle of it. The list has loaded.
func (self *RedactionList) shownReach() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return int64(self.longestWithLock() * scrubEncodedByteCount)
}

// text[start:end] with each value the list redacts as its marker, also one of which the range has a part alone, and how many
// bytes from start on it stands for: more than the range's where a value ends after it. The list has loaded.
func (self *RedactionList) shownRange(text []byte, start int, end int) (shown []byte, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	spans := scrubHistory{RedactionList: self}.spansWithLock(text)
	slices.SortFunc(spans, func(a scrubSpan, b scrubSpan) int { return cmp.Compare(a.start, b.start) })
	inside := []scrubSpan{}
	for _, span := range spans {
		if span.end <= start || end <= span.start {
			continue
		}
		end = max(end, span.end)
		span.start, span.end = max(span.start, start)-start, span.end-start
		inside = append(inside, span)
	}
	shown, _ = scrubApply(text[start:end], inside)
	return shown, end - start
}
