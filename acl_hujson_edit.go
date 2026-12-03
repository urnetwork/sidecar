//go:build !ios_extension

// Editing a HuJSON document in place, for the blocks a person's act changes without rewriting what they wrote: the
// compute block's disclosures (acl_compute_block_edit.go) and the tls block's route tables and invite lists
// (acl_tls_block_edit.go). The positions come from the standardized text, whose offsets are the source's
// (aclStandardizeHujson), and each change touches one member or element, leaving every other byte as written,
// comments, spacing, trailing commas and key order included:
//
//	add      a member after the object's last member, or after its opening brace where it has none; an element after
//	         the array's last element, or after its opening bracket where it has none
//	remove   a member or element with one comma, the one that separated it from a neighbour or, for the only one, its
//	         trailing comma; one that has its line to itself with the whole line, a comment beside it included, and
//	         one written inline without a comment of a neighbour's (aclHujsonEditRemove)
//
// The scanner meets only text json.Valid passed. Each caller reads its edit back through ParseAclPolicy, so no edit
// answers a source the readers would refuse. On every leg but the ios_extension legs, which edit no document.
// Package-level functions, safe for concurrent use; the caller's source is not changed.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
)

// One member of a JSON object in the standardized text: its key, decoded, the offset its key starts at and the span of
// its value.
type aclHujsonEditMember struct {
	key        string
	keyStart   int
	valueStart int
	valueEnd   int
}

// One object in the standardized text: the offset of its opening and closing braces, and its members in order.
type aclHujsonEditObject struct {
	open    int
	close   int
	members []aclHujsonEditMember
}

// The member keyed key, nil for none.
func (self *aclHujsonEditObject) member(key string) *aclHujsonEditMember {
	index := slices.IndexFunc(self.members, func(member aclHujsonEditMember) bool { return member.key == key })
	if index < 0 {
		return nil
	}
	return &self.members[index]
}

// One element of a JSON array in the standardized text: the span of its value.
type aclHujsonEditElement struct {
	start int
	end   int
}

// One array in the standardized text: the offset of its opening and closing brackets, and its elements in order.
type aclHujsonEditArray struct {
	open     int
	close    int
	elements []aclHujsonEditElement
}

// A scanner over standardized text that json.Valid passed, so it meets only well-formed JSON. invalid is what it
// answers for a value that is not the object or array asked for, its caller's error.
type aclHujsonEditScanner struct {
	text    []byte
	invalid error
}

// A scanner over source's standardized text and source's top-level object. An error wrapping invalid for a source that
// does not parse as HuJSON or whose top-level value is no object.
func newAclHujsonEditScanner(source []byte, invalid error) (*aclHujsonEditScanner, *aclHujsonEditObject, error) {
	standard, err := aclStandardizeHujson(source)
	if err != nil {
		return nil, nil, errors.Join(invalid, err)
	}
	if !json.Valid(standard) {
		return nil, nil, invalid
	}
	scanner := &aclHujsonEditScanner{text: standard, invalid: invalid}
	top, err := scanner.object(scanner.skipSpace(0))
	if err != nil {
		return nil, nil, err
	}
	return scanner, top, nil
}

// The offset of the first byte at or after i that is no JSON whitespace.
func (self *aclHujsonEditScanner) skipSpace(i int) int {
	for i < len(self.text) && (self.text[i] == ' ' || self.text[i] == '\t' || self.text[i] == '\n' || self.text[i] == '\r') {
		i += 1
	}
	return i
}

// The offset after the value starting at i.
func (self *aclHujsonEditScanner) skipValue(i int) int {
	switch self.text[i] {
	case '"':
		return aclSkipJsonString(self.text, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(self.text); {
			switch self.text[j] {
			case '"':
				j = aclSkipJsonString(self.text, j)
				continue
			case '{', '[':
				depth += 1
			case '}', ']':
				depth -= 1
				if depth == 0 {
					return j + 1
				}
			}
			j += 1
		}
		return len(self.text)
	}
	j := i
	for j < len(self.text) && !bytes.ContainsRune([]byte(",}] \t\r\n"), rune(self.text[j])) {
		j += 1
	}
	return j
}

// The object starting at i, its members' keys decoded.
func (self *aclHujsonEditScanner) object(i int) (*aclHujsonEditObject, error) {
	if i >= len(self.text) || self.text[i] != '{' {
		return nil, self.invalid
	}
	object := &aclHujsonEditObject{open: i}
	j := self.skipSpace(i + 1)
	for j < len(self.text) && self.text[j] != '}' {
		if self.text[j] == ',' {
			j = self.skipSpace(j + 1)
			continue
		}
		keyEnd := aclSkipJsonString(self.text, j)
		key := ""
		if err := json.Unmarshal(self.text[j:keyEnd], &key); err != nil {
			return nil, self.invalid
		}
		colon := self.skipSpace(keyEnd)
		if colon >= len(self.text) || self.text[colon] != ':' {
			return nil, self.invalid
		}
		valueStart := self.skipSpace(colon + 1)
		valueEnd := self.skipValue(valueStart)
		object.members = append(object.members, aclHujsonEditMember{key: key, keyStart: j, valueStart: valueStart, valueEnd: valueEnd})
		j = self.skipSpace(valueEnd)
	}
	if j >= len(self.text) {
		return nil, self.invalid
	}
	object.close = j
	return object, nil
}

// The array starting at i.
func (self *aclHujsonEditScanner) array(i int) (*aclHujsonEditArray, error) {
	if i >= len(self.text) || self.text[i] != '[' {
		return nil, self.invalid
	}
	array := &aclHujsonEditArray{open: i}
	j := self.skipSpace(i + 1)
	for j < len(self.text) && self.text[j] != ']' {
		if self.text[j] == ',' {
			j = self.skipSpace(j + 1)
			continue
		}
		end := self.skipValue(j)
		array.elements = append(array.elements, aclHujsonEditElement{start: j, end: end})
		j = self.skipSpace(end)
	}
	if j >= len(self.text) {
		return nil, self.invalid
	}
	array.close = j
	return array, nil
}

// A JSON member, "key": value, as an edit writes one.
func aclHujsonEditMemberText(key string, value []byte) []byte {
	return append(append(aclHujsonEditString(key), ": "...), value...)
}

// A JSON string as an edit writes one: encoding/json's escapes, but for <, > and &, which a person's text keeps.
func aclHujsonEditString(text string) []byte {
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	// a string always encodes
	_ = encoder.Encode(text)
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
}

// source with text inserted at offset.
func aclHujsonEditInsert(source []byte, offset int, text []byte) []byte {
	edited := slices.Clone(source[:offset])
	edited = append(edited, text...)
	return append(edited, source[offset:]...)
}

// source with member added to object: after its last member's value, or after its opening brace.
func aclHujsonEditAdd(source []byte, object *aclHujsonEditObject, member []byte) []byte {
	if len(object.members) == 0 {
		return aclHujsonEditInsert(source, object.open+1, member)
	}
	last := object.members[len(object.members)-1]
	return aclHujsonEditInsert(source, last.valueEnd, append([]byte(", "), member...))
}

// source with element appended to array: after its last element, or after its opening bracket.
func aclHujsonEditAppend(source []byte, array *aclHujsonEditArray, element []byte) []byte {
	if len(array.elements) == 0 {
		return aclHujsonEditInsert(source, array.open+1, element)
	}
	last := array.elements[len(array.elements)-1]
	return aclHujsonEditInsert(source, last.end, append([]byte(", "), element...))
}

// source with object's index-th member taken out, as the file header's remove row says.
func aclHujsonEditRemoveMember(source []byte, object *aclHujsonEditObject, index int) []byte {
	starts := make([]int, 0, len(object.members))
	ends := make([]int, 0, len(object.members))
	for _, member := range object.members {
		starts = append(starts, member.keyStart)
		ends = append(ends, member.valueEnd)
	}
	return aclHujsonEditRemove(source, starts, ends, index, object.close)
}

// source with array's index-th element taken out, as the file header's remove row says.
func aclHujsonEditRemoveElement(source []byte, array *aclHujsonEditArray, index int) []byte {
	starts := make([]int, 0, len(array.elements))
	ends := make([]int, 0, len(array.elements))
	for _, element := range array.elements {
		starts = append(starts, element.start)
		ends = append(ends, element.end)
	}
	return aclHujsonEditRemove(source, starts, ends, index, array.close)
}

// source with the index-th of a container's items taken out, each spanning starts[i] to ends[i], the container closing
// at close. An item that has its line to itself, only spaces before it and after it its comma, spaces and comments to
// the line's end, goes with the whole line, so a comment on its line goes with it and the lines beside it stay as they
// were. Otherwise: an item before another goes with its comma and the spaces after it, a comment after those staying
// with the next item; the last of several goes from the comma before it, so a comment beside the item before stays, a
// trailing comma after it staying as HuJSON allows; and the only item goes with its trailing comma, the one comma
// between it and the close outside any comment, which the standardized text blanked and the source keeps.
func aclHujsonEditRemove(source []byte, starts []int, ends []int, index int, close int) []byte {
	start, end := starts[index], ends[index]
	last := index+1 == len(starts)
	limit := close
	if !last {
		limit = starts[index+1]
	}
	// the first comma in [from, to) outside any comment, -1 for none
	commaIn := func(from int, to int) int {
		for i := from; i < to; {
			switch {
			case source[i] == ',':
				return i
			case source[i] == '/' && i+1 < to && source[i+1] == '/':
				lineEnd := bytes.IndexByte(source[i:to], '\n')
				if lineEnd < 0 {
					return -1
				}
				i += lineEnd
			case source[i] == '/' && i+1 < to && source[i+1] == '*':
				commentEnd := bytes.Index(source[i+2:to], []byte("*/"))
				if commentEnd < 0 {
					return -1
				}
				i += 2 + commentEnd + 2
			default:
				i += 1
			}
		}
		return -1
	}
	comma := commaIn(end, limit)

	// the whole line, where the item has it to itself
	lineStart := bytes.LastIndexByte(source[:start], '\n') + 1
	if len(bytes.Trim(source[lineStart:start], " \t")) == 0 && (last || 0 <= comma) {
		i := end
		if 0 <= comma {
			i = comma + 1
		}
		for i < limit {
			switch {
			case source[i] == ' ' || source[i] == '\t' || source[i] == '\r':
				i += 1
				continue
			case source[i] == '\n':
				return slices.Concat(source[:lineStart], source[i+1:])
			case source[i] == '/' && i+1 < limit && source[i+1] == '/':
				if lineEnd := bytes.IndexByte(source[i:limit], '\n'); 0 <= lineEnd {
					return slices.Concat(source[:lineStart], source[i+lineEnd+1:])
				}
			case source[i] == '/' && i+1 < limit && source[i+1] == '*':
				// a block comment within the line, one that ends the line being no part of what follows
				if commentEnd := bytes.Index(source[i+2:limit], []byte("*/")); 0 <= commentEnd && !bytes.Contains(source[i+2:i+2+commentEnd], []byte("\n")) {
					i += 2 + commentEnd + 2
					continue
				}
			}
			break
		}
	}

	switch {
	case !last && 0 <= comma:
		// through its comma and the spaces after it
		cut := comma + 1
		for cut < limit && (source[cut] == ' ' || source[cut] == '\t') {
			cut += 1
		}
		return slices.Concat(source[:start], source[cut:])
	case !last:
		// no comma outside a comment, which well-formed text always has between two items: up to the next item
		return slices.Concat(source[:start], source[limit:])
	case 0 < index:
		if commaBefore := commaIn(ends[index-1], start); 0 <= commaBefore {
			return slices.Concat(source[:commaBefore], source[end:])
		}
		return slices.Concat(source[:ends[index-1]], source[end:])
	case 0 <= comma:
		return slices.Concat(source[:start], source[end:comma], source[comma+1:])
	}
	return slices.Concat(source[:start], source[end:])
}
