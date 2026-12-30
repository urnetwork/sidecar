// The keys of a line that is typed at a prompt of ur's own, read from the bytes that a terminal sends (line_editor.go).
package cli

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

type urLineKey int

const (
	urKeyText urLineKey = iota + 1
	urKeyPaste
	urKeyEnter
	urKeyTab
	urKeyBackspace
	urKeyDelete
	urKeyLeft
	urKeyRight
	urKeyWordLeft
	urKeyWordRight
	urKeyStart
	urKeyEnd
	urKeyUp
	urKeyDown
	urKeyCutWord
	urKeyCutBefore
	urKeyCutAfter
	urKeyClearScreen
	urKeyInterrupt
	urKeyLeave
)

// A key, with what it writes for urKeyText and urKeyPaste.
type urLinePress struct {
	key  urLineKey
	text string
}

// The keys that send one control character, those of every shell.
var urLineControls = map[byte]urLineKey{
	0x01: urKeyStart, 0x02: urKeyLeft, 0x03: urKeyInterrupt, 0x04: urKeyLeave, 0x05: urKeyEnd, 0x06: urKeyRight, 0x08: urKeyBackspace, '\t': urKeyTab, 0x0b: urKeyCutAfter, 0x0c: urKeyClearScreen,
	0x0e: urKeyDown, 0x10: urKeyUp, 0x15: urKeyCutBefore, 0x17: urKeyCutWord, 0x7f: urKeyBackspace,
}

// The keys that send an escape sequence, by what follows the escape. An O in the place of the [ is the same key.
var urLineSequences = map[string]urLineKey{
	"[A": urKeyUp, "[B": urKeyDown, "[C": urKeyRight, "[D": urKeyLeft, "[H": urKeyStart, "[F": urKeyEnd, "[1~": urKeyStart, "[7~": urKeyStart, "[4~": urKeyEnd, "[8~": urKeyEnd, "[3~": urKeyDelete,
	"[1;5C": urKeyWordRight, "[1;3C": urKeyWordRight, "[1;5D": urKeyWordLeft, "[1;3D": urKeyWordLeft, "b": urKeyWordLeft, "f": urKeyWordRight, "\x7f": urKeyCutWord,
}

const (
	urLinePasteBegin = "[200~"
	// Longer than any key's sequence: what is longer is none.
	urLineSequenceByteCount = 32
)

// Reads keys out of bytes that come in pieces of any size. What is begun waits for its rest.
type urLineKeys struct {
	// The most a paste may hold. A longer one is let go of whole.
	pasteByteCount int
	pending        []byte
	// The last byte was a return, whose newline is the same key.
	isReturned bool
}

// Takes what the terminal sent, and answers the keys that are whole.
func (self *urLineKeys) take(data []byte) []urLinePress {
	self.pending = append(self.pending, data...)
	presses := []urLinePress{}
	for 0 < len(self.pending) {
		press, count := self.next()
		if count == 0 {
			break
		}
		self.pending = self.pending[count:]
		if press.key != 0 {
			presses = append(presses, press)
		}
	}
	if len(self.pending) == 0 {
		self.pending = nil
	}
	return presses
}

// Nothing came for a while: an escape that waits was the key of that name, which does nothing.
func (self *urLineKeys) settle() {
	if len(self.pending) == 1 && self.pending[0] == '\x1b' {
		self.pending = nil
	}
}

// The first key of what waits, and how many bytes it is, 0 where it isn't whole. A press without a key is nothing.
func (self *urLineKeys) next() (press urLinePress, count int) {
	first := self.pending[0]
	wasReturned := self.isReturned
	self.isReturned = first == '\r'
	switch {
	case first == '\n' && wasReturned:
		return urLinePress{}, 1
	case first == '\r' || first == '\n':
		return urLinePress{key: urKeyEnter}, 1
	case first == '\x1b':
		return self.sequence()
	case first < 0x20 || first == 0x7f:
		return urLinePress{key: urLineControls[first]}, 1
	}
	if !utf8.FullRune(self.pending) {
		return urLinePress{}, 0
	}
	c, size := utf8.DecodeRune(self.pending)
	if c == utf8.RuneError || urSearchUnsafeRune(c) {
		return urLinePress{}, size
	}
	return urLinePress{key: urKeyText, text: string(c)}, size
}

func (self *urLineKeys) sequence() (press urLinePress, count int) {
	rest := self.pending[1:]
	if len(rest) == 0 {
		return urLinePress{}, 0
	}
	if rest[0] != '[' && rest[0] != 'O' {
		if rest[0] == '\x1b' {
			return urLinePress{}, 1
		}
		return urLinePress{key: urLineSequences[string(rest[:1])]}, 2
	}
	end := 1
	for end < len(rest) && (rest[end] < 0x40 || 0x7e < rest[end]) {
		if rest[end] < 0x20 || urLineSequenceByteCount < end {
			// no key's: what follows is read by itself
			return urLinePress{}, 1 + end
		}
		end += 1
	}
	if end == len(rest) {
		return urLinePress{}, 0
	}
	name := "[" + string(rest[1:end+1])
	if name == urLinePasteBegin {
		return self.paste(2 + end)
	}
	return urLinePress{key: urLineSequences[name]}, 2 + end
}

// A paste is text whatever it holds, so that nothing in it runs before the person has seen it.
func (self *urLineKeys) paste(begin int) (press urLinePress, count int) {
	body := self.pending[begin:]
	end := bytes.Index(body, []byte(urHarnessPasteEnd))
	if end < 0 {
		if self.pasteByteCount+len(urHarnessPasteEnd) < len(body) {
			// too much: only the start and what may be the end are kept
			self.pending = append(self.pending[:begin+self.pasteByteCount+1], body[len(body)-len(urHarnessPasteEnd):]...)
		}
		return urLinePress{}, 0
	}
	count = begin + end + len(urHarnessPasteEnd)
	if self.pasteByteCount < end {
		return urLinePress{}, count
	}
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(body[:end]))
	return urLinePress{key: urKeyPaste, text: strings.TrimSuffix(urTerminalText(text), "\n")}, count
}
