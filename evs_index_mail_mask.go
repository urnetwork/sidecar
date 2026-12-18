//go:build !ios_extension

// Mail index privacy (QD-1702). Both MIME extractors pass their joined, decoded text through the same bounded
// window before chunking, normalization, key generation and display rows. Spaces keep byte offsets and introduce
// no searchable marker. The source message and the separate code view stay intact.

package sidecar

import (
	"bytes"
	"io"
	"strings"
	"unicode/utf8"
)

// A rolling block and one block ahead. The lookbehind carries code words past a cut. Secret spans crossing a cut
// carry only their remaining length, or, for a link too long to classify, a flag through the next URL delimiter.
type indexMailMask struct {
	output      io.Writer
	window      int
	pending     []byte
	start       int
	asked       bool
	subjectCode string
	carry       int
	longLink    bool
}

// The longest direction around a code, plus room for its word, the candidate and its surrounding punctuation.
const indexMailMaskContext = 2 * (mailCodeAfterByteCount + mailCodeBeforeByteCount)

// The header asks for a sign-in link even when that link is relayed by an unrelated click host. Its last words
// may also identify a code right at the start of the message.
func newIndexMailMask(subject []byte, settings *IndexFormatSettings) *indexMailMask {
	mask := &indexMailMask{
		window:      max(indexMailMaskContext, settings.MailMaskWindowByteCount),
		asked:       mailSignInRules.asks(string(subject)),
		subjectCode: MailExtractOneTimeCode(string(subject), ""),
	}
	if 0 < len(subject) {
		mask.pending = append(mask.pending, subject[max(0, len(subject)-indexMailMaskContext+1):]...)
		mask.pending = append(mask.pending, '\n')
		mask.start = len(mask.pending)
	}
	return mask
}

// Each decoded header is already bounded. Its masks do not carry over to another header or the body.
func (self *indexMailMask) header(value []byte) []byte {
	header := &indexMailMask{pending: value, asked: self.asked, subjectCode: self.subjectCode}
	return header.mask(len(value), true)
}

// Fold arbitrarily sized decoded fragments into fixed blocks independent of MIME and transport boundaries.
func (self *indexMailMask) write(text []byte) {
	for 0 < len(text) {
		room := self.start + 2*self.window - len(self.pending)
		take := min(len(text), room)
		self.pending = append(self.pending, text[:take]...)
		text = text[take:]
		if take == room {
			end := self.start + self.window
			self.output.Write(self.mask(end, false))
			kept := copy(self.pending, self.pending[end-indexMailMaskContext:])
			self.pending = self.pending[:kept]
			self.start = indexMailMaskContext
		}
	}
}

// Flush the last body fragment, whose last token is now complete.
func (self *indexMailMask) finish() {
	if self.start < len(self.pending) {
		self.output.Write(self.mask(len(self.pending), true))
	}
	self.pending = nil
}

// Return just the current block. Only copy it when a secret needs replacing. Classification always sees the raw
// context, including a preceding code word that occurred in a masked span.
func (self *indexMailMask) mask(end int, final bool) []byte {
	raw := self.pending
	out := raw[self.start:end]
	copied := false
	carry := self.carry
	self.carry = 0
	blank := func(first int, last int) {
		if end <= first || last <= self.start {
			return
		}
		self.carry = max(self.carry, last-end)
		if !copied {
			out = bytes.Clone(out)
			copied = true
		}
		for i := max(first, self.start); i < min(last, end); i += 1 {
			out[i-self.start] = ' '
		}
	}
	if self.longLink {
		// Delimiters match mailSignInUrlPattern. A link open at the end of the lookahead can be arbitrarily long.
		stop := bytes.IndexAny(raw[self.start:], " \t\r\n\f<>\"'()[]{}")
		if stop < 0 {
			blank(self.start, len(raw))
			return out
		}
		blank(self.start, self.start+stop)
		self.longLink = false
	}
	blank(self.start, self.start+carry)
	if bytes.Contains(raw, []byte("://")) {
		for _, span := range mailSignInUrlPattern.FindAllIndex(raw, -1) {
			if end <= span[0] {
				break
			}
			if !final && span[1] == len(raw) {
				self.longLink = true
				blank(span[0], span[1])
				continue
			}
			link := strings.TrimRight(string(raw[span[0]:span[1]]), ".,;:!?")
			if mailSignInRules.link(link, self.asked) {
				blank(span[0], span[0]+len(link))
			}
		}
	}
	if !bytes.ContainsAny(raw, "0123456789") {
		return out
	}
	// A cut may land inside a rune. Keep invalid bytes as one space apiece so offsets still address the raw bytes.
	text := string(raw)
	if !utf8.ValidString(text) {
		valid := bytes.Clone(raw)
		for offset := 0; offset < len(valid); {
			r, width := utf8.DecodeRune(valid[offset:])
			if r == utf8.RuneError && width == 1 {
				valid[offset] = ' '
			}
			offset += width
		}
		text = string(valid)
	}
	lower := mailCodeLower(text)
	words := mailCodeWordSpans(lower)
	if 0 < len(words) || self.subjectCode != "" {
		for _, candidate := range mailCodeCandidates(text) {
			if candidate.code == self.subjectCode || mailCodeAccepted(lower, words, candidate) {
				blank(candidate.start, candidate.end)
			}
		}
	}
	return out
}
