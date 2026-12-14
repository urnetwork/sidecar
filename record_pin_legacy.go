//go:build !js && !ios_extension && !sidecar_http

// The v1 pin document has only two object shapes below its root. Recognize
// their grammar directly so even an unterminated string, number or name
// cannot make encoding/json retain an entire document. Syntax and type
// failures have the same public error. Scratch errors keep their own cause.
package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// The first error ends all parsing. The durable source was already drained.
type recordPinJSON struct {
	ctx     context.Context
	in      *bufio.Reader
	invalid error
	err     error
}

// Mark malformed input without replacing a previous local I/O error.
func (self *recordPinJSON) reject() {
	if self.err == nil {
		self.err = self.invalid
	}
}

// Read exactly one required byte, including inside a string literal.
func (self *recordPinJSON) read() byte {
	if self.err != nil {
		return 0
	}
	if self.in.Buffered() == 0 {
		if self.err = self.ctx.Err(); self.err != nil {
			return 0
		}
	}
	b, err := self.in.ReadByte()
	if err == io.EOF {
		self.reject()
	} else if err != nil {
		self.err = err
	}
	return b
}

// Look through the four JSON whitespace characters. Zero denotes EOF or
// failure. A literal zero byte is invalid even after the closing brace.
func (self *recordPinJSON) next() byte {
	for self.err == nil {
		if self.in.Buffered() == 0 {
			if self.err = self.ctx.Err(); self.err != nil {
				return 0
			}
		}
		b, err := self.in.Peek(1)
		if err == io.EOF {
			return 0
		}
		if err != nil {
			self.err = err
			return 0
		}
		switch b[0] {
		case ' ', '\t', '\n', '\r':
			self.read()
		case 0:
			self.reject()
		default:
			return b[0]
		}
	}
	return 0
}

// Consume a structural token only if present.
func (self *recordPinJSON) take(want byte) bool {
	if self.next() != want {
		return false
	}
	self.read()
	return self.err == nil
}

// A null assignment. The containing grammar checks the following delimiter.
func (self *recordPinJSON) null() bool {
	if !self.take('n') {
		return false
	}
	if self.read() != 'u' || self.read() != 'l' || self.read() != 'l' {
		self.reject()
	}
	return true
}

// A JSON field name matching a tag can use at most one six-byte Unicode
// escape per tag character. All tags are ASCII, with no supplementary
// code point in their simple case folds. Preserve the raw Id codec too.
func (self *recordPinJSON) quoted(value any) {
	var raw [2 + 6*len("sidecar_id")]byte
	if !self.take('"') {
		self.reject()
		return
	}
	raw[0] = '"'
	escaped := false
	for i := 1; i < len(raw) && self.err == nil; i++ {
		raw[i] = self.read()
		if !escaped && raw[i] == '"' {
			if json.Unmarshal(raw[:i+1], value) != nil {
				self.reject()
			}
			return
		}
		escaped = !escaped && raw[i] == '\\'
	}
	self.reject()
}

// Keep Go's integer widths, syntax, overflow and null handling. The longest
// possible integer literal here has twenty characters, including any sign.
func (self *recordPinJSON) integer(value any) {
	if self.null() {
		return
	}
	var raw [20]byte
	count := 0
	for count < len(raw) && self.err == nil {
		b, err := self.in.Peek(1)
		if err != nil {
			if err != io.EOF {
				self.err = err
			}
			break
		}
		if (b[0] < '0' || '9' < b[0]) && b[0] != '-' {
			break
		}
		raw[count] = self.read()
		count++
	}
	if count == 0 || json.Unmarshal(raw[:count], value) != nil {
		self.reject()
	}
}

// Keys are typed by the caller. A second assignment visits the same field.
func (self *recordPinJSON) object(field func(string)) {
	if !self.take('{') {
		self.reject()
		return
	}
	if self.take('}') {
		return
	}
	for self.err == nil {
		var name string
		self.quoted(&name)
		if !self.take(':') {
			self.reject()
			return
		}
		field(name)
		if self.take('}') {
			return
		}
		if !self.take(',') {
			self.reject()
			return
		}
	}
}

// Positional reuse happens before duplicate-id reduction. A null element
// discards the old pointer. A later object in its slot starts from zero.
func (self *recordPinJSON) row(slot *recordPinSlot, writer bool) {
	if self.null() {
		*slot = recordPinSlot{}
		return
	}
	slot.Present = true
	self.object(func(name string) {
		switch {
		case strings.EqualFold(name, "sidecar_id"):
			self.quoted(&slot.Id)
		case writer && strings.EqualFold(name, "seq"), !writer && strings.EqualFold(name, "version"):
			self.integer(&slot.Seq)
		case writer && strings.EqualFold(name, "leaf"):
			self.leaf(slot)
		default:
			self.reject()
		}
	})
}

// The final visible slices are the only ones reduced into maps by v1.
// Keep its Decode followed by More rule, including a trailing close token.
func (self *recordPinHost) legacyRows(ctx context.Context, raw *Blob, logId Id) mergeOrderSource {
	return func(emit mergeOrderVisit) (err error) {
		in := raw.Reader()
		defer in.Close()
		parse := &recordPinJSON{
			ctx: ctx, in: bufio.NewReader(in),
			invalid: fmt.Errorf("%w: pins of log %s", ErrRecordChainCorrupt, logId),
		}
		var version int
		var id Id
		var streams, writers recordPinSlots
		defer func() {
			err = recordMergeCloseError(err, streams.close())
			err = recordMergeCloseError(err, writers.close())
		}()
		budget := NewBlobBudget(0)
		parse.object(func(name string) {
			switch {
			case strings.EqualFold(name, "version"):
				parse.integer(&version)
			case strings.EqualFold(name, "log_id"):
				parse.quoted(&id)
			case strings.EqualFold(name, "streams"):
				parse.err = streams.update(parse, self.scratch, budget, false)
			case strings.EqualFold(name, "writers"):
				parse.err = writers.update(parse, self.scratch, budget, true)
			default:
				parse.reject()
			}
		})
		if tail := parse.next(); tail != 0 && tail != '}' && tail != ']' {
			parse.reject()
		}
		if parse.err != nil {
			return parse.err
		}
		if version != recordPinVersion || id != logId {
			return parse.invalid
		}
		if err := streams.emit(parse, false, emit); err != nil {
			return err
		}
		return writers.emit(parse, true, emit)
	}
}
