//go:build !ios_extension && !sidecar_http

// One list of the policy's source, an array's elements or an object's members, taken apart so that a rule can be added,
// taken out or moved with what its writer wrote around it (acl_policy_edit.go). Put together again without a change, it
// is the same bytes.
//
//	head     what follows the opening bracket on its line
//	before   what stands above an item and apart from it: blank lines, and comments with a blank line below them
//	note     what stands directly above an item, a comment most often, with the item's own indentation
//	text     the item: a value, or a member's key and value
//	middle   what stands between an item and its comma
//	after    the rest of the item's last line, a comment beside it included
//	foot     what follows the last item's line
//
// A comment goes with the item it stands above. One above an item whose next line is another item without a comment of
// its own speaks of both, so it stays where it is.

package sidecar

import (
	"bytes"
	"slices"
)

// One item of a list, in the exact bytes around and in it: a list that nobody edited is written back as it was.
type aclEditItem struct {
	before []byte
	note   []byte
	text   []byte
	middle []byte
	comma  bool
	after  []byte
}

// A list of the document taken apart, with the bytes before its first item and after its last.
type aclEditList struct {
	head  []byte
	items []*aclEditItem
	foot  []byte
	// the last item had a comma, which HuJSON allows
	trailing bool
}

// The offset after the run of spaces and comments of source from i on, at to at the latest.
func aclEditSkipSpace(source []byte, i int, to int) int {
	for i < to {
		switch {
		case source[i] == ' ' || source[i] == '\t' || source[i] == '\r' || source[i] == '\n':
			i += 1
		case source[i] == '/' && i+1 < to && (source[i+1] == '/' || source[i+1] == '*'):
			i = aclEditSkipComment(source, i, to)
		default:
			return i
		}
	}
	return to
}

// The offset after the comment that opens at i, a line's without its line end.
func aclEditSkipComment(source []byte, i int, to int) int {
	end, size := []byte("\n"), 0
	if source[i+1] == '*' {
		end, size = []byte("*/"), 2
	}
	if length := bytes.Index(source[i+2:to], end); 0 <= length {
		return i + 2 + length + size
	}
	return to
}

// The offset after the line that i stands in, where only spaces, a comma's comment or nothing follow i on it; i itself
// where something else does, or the line ends past to.
func aclEditLineEnd(source []byte, i int, to int) int {
	for j := i; j < to; {
		switch {
		case source[j] == '\n':
			return j + 1
		case source[j] == ' ' || source[j] == '\t' || source[j] == '\r':
			j += 1
		case source[j] == '/' && j+1 < to && (source[j+1] == '/' || source[j+1] == '*'):
			end := aclEditSkipComment(source, j, to)
			if bytes.IndexByte(source[j:end], '\n') != -1 {
				// a block comment that goes on below is no part of this line
				return i
			}
			j = end
		default:
			return i
		}
	}
	return i
}

// Where what stands directly above an item begins, in the text between the line before it and the item: after the last
// blank line that is outside any comment.
func aclEditNoteStart(lead []byte) int {
	start := 0
	for i := 0; i < len(lead); {
		if lead[i] == '/' && i+1 < len(lead) && (lead[i+1] == '/' || lead[i+1] == '*') {
			i = aclEditSkipComment(lead, i, len(lead))
			continue
		}
		j, lineEnds, last := i, 0, 0
		for ; j < len(lead) && (lead[j] == ' ' || lead[j] == '\t' || lead[j] == '\r' || lead[j] == '\n'); j += 1 {
			if lead[j] == '\n' {
				lineEnds, last = lineEnds+1, j+1
			}
		}
		// the lead begins after a line's end, so one more there is a blank line
		if 1 < lineEnds || lineEnds == 1 && i == 0 {
			start = last
		}
		i = max(j, i+1)
	}
	return start
}

// The list between open and close, the offsets of its brackets in source, whose items span starts[i] to ends[i].
func newAclEditList(source []byte, open int, close int, starts []int, ends []int) *aclEditList {
	self := &aclEditList{}
	i := aclEditLineEnd(source, open+1, close)
	self.head = source[open+1 : i]
	for k, start := range starts {
		to := close
		if k+1 < len(starts) {
			to = starts[k+1]
		}
		lead := source[i:start]
		note := aclEditNoteStart(lead)
		item := &aclEditItem{before: lead[:note], note: lead[note:], text: source[start:ends[k]]}
		i = ends[k]
		if comma := aclEditSkipSpace(source, i, to); comma < to && source[comma] == ',' {
			item.middle, item.comma = source[i:comma], true
			i = comma + 1
		}
		end := aclEditLineEnd(source, i, to)
		item.after = source[i:end]
		i = end
		self.items = append(self.items, item)
	}
	self.foot = source[i:close]
	self.trailing = 0 < len(self.items) && self.items[len(self.items)-1].comma
	return self
}

// The array that starts at start in the scanner's text, as source has it, and the offsets of its brackets.
func (self *aclHujsonEditScanner) editArray(source []byte, start int) (*aclEditList, int, int, error) {
	array, err := self.array(start)
	if err != nil {
		return nil, 0, 0, err
	}
	starts, ends := make([]int, 0, len(array.elements)), make([]int, 0, len(array.elements))
	for _, element := range array.elements {
		starts, ends = append(starts, element.start), append(ends, element.end)
	}
	return newAclEditList(source, array.open, array.close, starts, ends), array.open, array.close, nil
}

// An object of scanner's text, as source has it, each item one member.
func (self *aclHujsonEditObject) editList(source []byte) *aclEditList {
	starts, ends := make([]int, 0, len(self.members)), make([]int, 0, len(self.members))
	for _, member := range self.members {
		starts, ends = append(starts, member.keyStart), append(ends, member.valueEnd)
	}
	return newAclEditList(source, self.open, self.close, starts, ends)
}

// The list's text between its brackets.
func (self *aclEditList) bytes() []byte {
	text := slices.Clone(self.head)
	for i, item := range self.items {
		last := i+1 == len(self.items)
		text = append(append(append(text, item.before...), item.note...), item.text...)
		switch {
		case last && !self.trailing:
			text = append(text, item.middle...)
		case item.comma:
			text = append(append(text, item.middle...), ',')
		default:
			// the comma goes right after the item, before a comment on its line
			text = append(append(text, ','), item.middle...)
		}
		text = append(text, item.after...)
	}
	return append(text, self.foot...)
}

// Whether the text holds a comment.
func aclEditHasComment(text []byte) bool {
	return len(bytes.TrimSpace(text)) != 0
}

// Whether an item at place would begin a line.
func (self *aclEditList) beginsLine(place int) bool {
	if place == 0 {
		return bytes.HasSuffix(self.head, []byte("\n"))
	}
	return bytes.HasSuffix(self.items[place-1].after, []byte("\n"))
}

// The spaces that an item's line begins with, of the items around place.
func (self *aclEditList) indentation(place int, fallback []byte) []byte {
	for _, near := range []int{place - 1, place, 0} {
		if 0 <= near && near < len(self.items) && self.beginsLine(near) {
			note := self.items[near].note
			return note[bytes.LastIndexByte(note, '\n')+1:]
		}
	}
	return fallback
}

// Puts a new item with text at place. An empty list opens for it over lines of its own, indented by indentation and
// one step more, where ownLine says so.
func (self *aclEditList) add(place int, text []byte, ownLine bool, indentation []byte) *aclEditItem {
	item := &aclEditItem{text: text}
	inner := append(slices.Clone(indentation), "  "...)
	if len(self.items) == 0 && ownLine && !self.beginsLine(0) {
		self.head = append(append(slices.Clone(self.head), bytes.TrimRight(self.foot, " \t")...), '\n')
		self.foot = indentation
	}
	switch {
	case self.beginsLine(place):
		item.note, item.after = self.indentation(place, inner), []byte("\n")
	case place != 0:
		item.note = []byte(" ")
	}
	if place == 0 && 0 < len(self.items) && !self.beginsLine(0) && !aclEditHasComment(self.items[0].note) {
		// [a] becomes [b, a]
		item.note, self.items[0].note = self.items[0].note, []byte(" ")
	}
	self.items = slices.Insert(self.items, place, item)
	return item
}

// Takes the item at place out of the list, and answers it with the comment that went with it.
func (self *aclEditList) take(place int) *aclEditItem {
	item := self.items[place]
	taken := *item
	last := place+1 == len(self.items)
	ownLine := self.beginsLine(place) && bytes.HasSuffix(item.after, []byte("\n"))
	var next *aclEditItem
	if !last {
		next = self.items[place+1]
	}
	shared := ownLine && next != nil && aclEditHasComment(item.note) && len(next.before) == 0 && !aclEditHasComment(next.note)
	if shared {
		// the comment speaks of the next one too
		next.note, taken.note = item.note, next.note
	}
	switch {
	case next == nil:
		self.foot = slices.Concat(item.before, self.foot)
	case place == 0 && !ownLine && !aclEditHasComment(next.note) && len(next.before) == 0:
		// [a, b] becomes [b]
		next.before, next.note = item.before, item.note
	default:
		next.before = slices.Concat(item.before, next.before)
	}
	if !ownLine && bytes.HasSuffix(item.after, []byte("\n")) && 0 < place {
		// the line's end stays with the line
		self.items[place-1].after = append(slices.Clone(self.items[place-1].after), '\n')
	}
	self.items = slices.Delete(self.items, place, place+1)
	return &taken
}

// Puts an item that take answered at place, with its comments.
func (self *aclEditList) put(place int, item *aclEditItem) {
	placed := *item
	placed.before = nil
	if self.beginsLine(place) && bytes.HasSuffix(placed.after, []byte("\n")) {
		self.items = slices.Insert(self.items, place, &placed)
		return
	}
	// among items of one line
	added := self.add(place, placed.text, false, nil)
	if note := bytes.TrimSpace(placed.note); len(note) != 0 {
		added.note = slices.Concat([]byte("\n"), note, []byte("\n"))
	}
	if after := bytes.TrimSpace(placed.after); len(after) != 0 {
		added.after = slices.Concat([]byte(" "), after, []byte("\n"))
	}
}

// The item's text with the comments that are its own, as a person reads it.
func (self *aclEditItem) shown() string {
	parts := [][]byte{}
	for _, line := range bytes.Split(bytes.TrimSpace(self.note), []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) != 0 {
			parts = append(parts, line)
		}
	}
	text := self.text
	if after := bytes.TrimSpace(self.after); len(after) != 0 {
		text = slices.Concat(text, []byte(" "), after)
	}
	return string(bytes.Join(append(parts, text), []byte("\n")))
}
