//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
)

// Numeric arrays reuse backing positions, even after a nonempty shorter
// assignment. Null numeric elements leave their earlier byte untouched.
// A null slice or empty array discards the entire backing store.
func (self *recordPinJSON) leaf(slot *recordPinSlot) {
	switch {
	case self.take('"'):
		self.leafString(slot)
	case self.null():
		clear(slot.Leaf[:])
		slot.Length = 0
	case self.take('['):
		if self.take(']') {
			clear(slot.Leaf[:])
			slot.Length = 0
			return
		}
		count := 0
		for self.err == nil {
			var extra byte
			value := &extra
			if count < len(slot.Leaf) {
				value = &slot.Leaf[count]
			}
			self.integer(value)
			count++
			if self.take(']') {
				slot.Length = byte(min(count, sha256.Size+1))
				return
			}
			if !self.take(',') {
				self.reject()
			}
		}
	default:
		self.reject()
	}
}

// The only escaped characters in a valid base64 string are slash, CR,
// LF and Unicode escapes for single ASCII bytes.
func (self *recordPinJSON) leafEscape() byte {
	switch b := self.read(); b {
	case '/':
		return '/'
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 'u':
		var value uint16
		for range 4 {
			c := self.read()
			value <<= 4
			switch {
			case '0' <= c && c <= '9':
				value += uint16(c - '0')
			case 'a' <= c && c <= 'f':
				value += uint16(c - 'a' + 10)
			case 'A' <= c && c <= 'F':
				value += uint16(c - 'A' + 10)
			default:
				self.reject()
				return 0
			}
		}
		if value < 128 {
			return byte(value)
		}
	}
	self.reject()
	return 0
}

// Validate one quantum at a time. A long value may be validly overwritten
// later. Keep the first 32 decoded bytes and validate the rest without
// growing a slice. A short assignment can leave observable hidden bytes,
// for example when followed by a 32-element array of nulls.
func (self *recordPinJSON) leafString(slot *recordPinSlot) {
	var quantum [4]byte
	var part [3]byte
	var prefix [sha256.Size]byte
	used, count, breaks := 0, 0, 0
	padded := false
	var small []byte
	for self.err == nil {
		b := self.read()
		if b == '"' {
			break
		}
		if b == '\\' {
			b = self.leafEscape()
		} else if b < ' ' || b >= 128 {
			self.reject()
			return
		}
		if b == '\n' || b == '\r' {
			breaks++
			// Go's base64 decoder tests for 8 or 4 bytes of source
			// and destination before a wide store. Keeping 64 line
			// breaks in any longer run leaves at least 48 bytes of
			// total output space and preserves each lookahead.
			if count < sha256.Size && breaks <= 2*sha256.Size {
				small = append(small, b)
			}
			continue
		}
		if padded {
			self.reject()
			return
		}
		breaks = 0
		if count < sha256.Size {
			small = append(small, b)
		}
		quantum[used] = b
		used++
		if used != len(quantum) {
			continue
		}
		used = 0
		n, err := base64.StdEncoding.Decode(part[:], quantum[:])
		if err != nil {
			self.reject()
			return
		}
		padded = n < len(part)
		if count < sha256.Size {
			copy(prefix[count:], part[:n])
		}
		count += n
	}
	if self.err != nil || used != 0 {
		self.reject()
		return
	}
	slot.Length = byte(min(count, sha256.Size+1))
	if count >= sha256.Size {
		slot.Leaf = prefix
		return
	}
	// Preserve both Go profiles. jsonv2 uses AppendDecode and Grow
	// retains capacity bytes. The original decoder allocates anew.
	// Let the selected decoder make its own writes past the visible
	// length. Only the first 32 positions can affect a surviving head.
	raw, err := json.Marshal(string(small))
	backing := slot.Leaf[:]
	if err != nil || json.Unmarshal(raw, &backing) != nil || len(backing) != count {
		self.reject()
		return
	}
	n := copy(slot.Leaf[:], backing[:cap(backing)])
	clear(slot.Leaf[n:])
}
