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
	output   io.Writer
	window   int
	context  int
	pending  []byte
	start    int
	asked    bool
	codes    []*mailSignInMaskedCode
	classify *indexMailCodes
	brings   bool
	first    bool
	carry    int
	longLink bool
}

// The longest direction around a code, plus room for its word, the candidate and its surrounding punctuation.
func (self *MailSignInSettings) indexMailMaskContext() int {
	return 2 * (self.CodeAfterByteCount + self.CodeBeforeByteCount)
}

// Extractor 2 (QD-2067) learns the first code of the body, any opening code cued by the subject, and the one that a
// subject says its message brings, however far it stands from a code word (mailCodeBrought).
// Only these short strings pass from classification to indexing. The header code comes from the header itself.
type indexMailCodes struct {
	body    string
	opening string
	brought string
}

// During classification the MIME text goes only to the rolling code finder. No postings are emitted.
func indexMailCodeProbe(subject []byte, settings *IndexFormatSettings, codes *indexMailCodes) *indexMailMask {
	probe := newIndexMailMask(subject, settings)
	probe.classify = codes
	probe.brings = mailSignInRules.says(string(subject), mailSignInRules.CodeSubjectWords)
	probe.first = true
	return probe
}

// Add the already classified codes before touching even the first header, including formatted repetitions.
func (self *indexMailMask) remember(subject []byte, codes *indexMailCodes) {
	self.rememberCode(MailExtractOneTimeCode(string(subject), ""))
	self.rememberCode(codes.body)
	self.rememberCode(codes.opening)
	self.rememberCode(codes.brought)
}

// A retained entry may additionally know a code from outside the locally available snippet.
func (self *indexMailMask) rememberCode(code string) {
	if code == "" {
		return
	}
	for _, previous := range self.codes {
		if code == previous.code {
			return
		}
	}
	self.codes = append(self.codes, newMailSignInMaskedCode(code))
	// Each gap may hold a full run of four-byte punctuation, and the following digit decides the match.
	self.window = max(self.window, len(code)*(1+utf8.UTFMax*mailSignInRules.CodeSeparatorMaxCharacterCount)+1)
}

// The header asks for a sign-in link even when that link is relayed by an unrelated click host. Its last words
// may also identify a code right at the start of the message.
func newIndexMailMask(subject []byte, settings *IndexFormatSettings) *indexMailMask {
	context := mailSignInRules.indexMailMaskContext()
	mask := &indexMailMask{
		context: context,
		window:  max(context, settings.MailMaskWindowByteCount),
		asked:   mailSignInRules.asks(string(subject)),
	}
	if 0 < len(subject) {
		mask.pending = append(mask.pending, subject[max(0, len(subject)-context+1):]...)
		mask.pending = append(mask.pending, '\n')
		mask.start = len(mask.pending)
	}
	return mask
}

// Each decoded header is already bounded. Its masks do not carry over to another header or the body.
func (self *indexMailMask) header(value []byte) []byte {
	header := &indexMailMask{pending: value, asked: self.asked, codes: self.codes}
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
			self.consume(end, false)
			kept := copy(self.pending, self.pending[end-self.context:])
			self.pending = self.pending[:kept]
			self.start = self.context
		}
	}
}

// Flush the last body fragment, whose last token is now complete.
func (self *indexMailMask) finish() {
	if self.start < len(self.pending) {
		self.consume(len(self.pending), true)
	}
	self.pending = nil
}

// A body code is accepted only in the block where it begins. That block has full lookbehind and lookahead.
// The first block additionally considers the subject, separately from the standalone body classifier.
func (self *indexMailMask) consume(end int, final bool) {
	if self.classify == nil {
		self.output.Write(self.mask(end, final))
		return
	}
	raw, start := self.pending, self.start
	if self.first {
		self.first = false
		if start > 0 {
			self.classify.opening = indexMailFirstCode(raw, start, end)
		}
		raw, start, end = raw[start:], 0, end-start
	}
	if self.classify.body == "" {
		self.classify.body = indexMailFirstCode(raw, start, end)
	}
	if self.brings && self.classify.brought == "" {
		self.classify.brought = indexMailBroughtCode(raw, start, end)
	}
}

// The same first accepted candidate as the authorized one-time-code view, with the block's byte coordinates.
func indexMailFirstCode(raw []byte, start int, end int) string {
	if !bytes.ContainsAny(raw, "0123456789") {
		return ""
	}
	text := indexMailCodeText(raw)
	lower := mailCodeLower(text)
	words := mailCodeWordSpans(lower)
	if len(words) > 0 {
		for _, candidate := range mailCodeCandidates(text) {
			if start <= candidate.start && candidate.start < end && mailSignInRules.mailCodeAccepted(lower, words, candidate) {
				return strings.Clone(candidate.code)
			}
		}
	}
	return ""
}

// The first run with a code's shape that no rule refuses, as mailCodeBrought finds it in the whole text.
func indexMailBroughtCode(raw []byte, start int, end int) string {
	if !bytes.ContainsAny(raw, "0123456789") {
		return ""
	}
	text := indexMailCodeText(raw)
	lower := mailCodeLower(text)
	for _, candidate := range mailCodeCandidates(text) {
		if start <= candidate.start && candidate.start < end && !mailCodeRefused(lower, candidate) {
			return strings.Clone(candidate.code)
		}
	}
	return ""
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
	for _, code := range self.codes {
		code.each(string(raw), blank)
	}
	text := indexMailCodeText(raw)
	lower := mailCodeLower(text)
	words := mailCodeWordSpans(lower)
	if 0 < len(words) {
		for _, candidate := range mailCodeCandidates(text) {
			if mailSignInRules.mailCodeAccepted(lower, words, candidate) {
				blank(candidate.start, candidate.end)
			}
		}
	}
	return out
}

// The code matcher addresses original byte offsets, including at the ends of an input window.
func indexMailCodeText(raw []byte) string {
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
	return text
}
