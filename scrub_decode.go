// The redactor's decoding (DESIGN-COMPUTE §37.5's decodes row; D-SCRUB-1, Q-SCRUB-8): base64 at any offset inside a
// longer base64 string, percent encoding, hex, JSON and unicode escapes, HTML entities and UTF-16, nested up to
// ScrubSettings.DecodeDepth, before matching, as gitleaks and TruffleHog decode. Each decoded byte is traced to the span
// of the original text it came from, so a match inside a decoded form is redacted where its encoded bytes stand, and the
// encoded form never survives beside its marker.
//
// A text can be a session part of 64 MiB, on a phone or in a page as well, so nothing here is kept per byte beside the
// bytes themselves: where a decoded byte came from is worked out when a match asks, and runs too short to decode are
// passed over without a note.
//
// Every decoder is code alone over bytes: no model, no network. Their output together is bounded by
// ScrubSettings.DecodeByteMultiple times the text's length, past which the rest is matched only as written.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"iter"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// The forms a decoding names, for a coverage reader. Format values.
const (
	scrubFormBase64  = "base64"
	scrubFormPercent = "percent"
	scrubFormHex     = "hex"
	scrubFormEscape  = "escape"
	scrubFormHtml    = "html"
	scrubFormUtf16   = "utf16"
)

// What the HTML decoder reads, at the start of what it is given.
var scrubHtmlEntityPattern = &lazyRegexp{expression: `^&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|amp|lt|gt|quot|apos|#39);`}

// One decoded form of part of a text: its bytes, and where they stand in the text it was decoded from.
type scrubDecoded struct {
	data []byte
	// the encodings peeled to reach it, outermost first
	forms []string
	// what it was decoded from, nil for the text as written
	outer *scrubDecoded
	place scrubPlace
}

// Where the bytes of a decoded form stand in what it was decoded from.
type scrubPlace struct {
	// the first encoded byte, and the last
	first int
	last  int
	// 6 for base64, whose characters carry 6 bits each, 4 for hex and UTF-16, two encoded bytes to a decoded one, and 0
	// for a form that spells only some of its bytes, by spelling, which is read again from the nearest of points
	bits     int
	spelling *scrubSpelling
	points   []scrubPoint
}

// A place where both texts begin something new: the decoded form's byte, and the encoded one's.
type scrubPoint struct {
	data   int32
	source int32
}

// How far apart the points of a form are, in decoded bytes, and so how much is read again for one place.
const scrubPointByteCount = 1024

// A form that spells some bytes and leaves the others as they are: the byte every spelling begins with, and what the
// one at the start of text spells, in how many bytes; nil where that byte stands for itself.
type scrubSpelling struct {
	mark byte
	read func(text []byte) (value []byte, byteCount int)
}

// Every byte, for a spelling of one byte to answer with: a text can hold a million of them.
var scrubByteValues = func() (values [256]byte) {
	for i := range values {
		values[i] = byte(i)
	}
	return values
}()

// b alone, which the caller doesn't write to.
func scrubByteValue(b byte) []byte {
	return scrubByteValues[b : int(b)+1 : int(b)+1]
}

// Whether text spells anything.
func (self *scrubSpelling) isIn(text []byte) bool {
	for at := 0; at < len(text); at += 1 {
		next := bytes.IndexByte(text[at:], self.mark)
		if next < 0 {
			return false
		}
		at += next
		if value, _ := self.read(text[at:]); value != nil {
			return true
		}
	}
	return false
}

// text, which stands at first in the whole, with everything read as what it spells.
func (self *scrubSpelling) decode(text []byte, first int) ([]byte, scrubPlace) {
	data := make([]byte, 0, len(text))
	points := []scrubPoint{{}}
	for at := 0; at < len(text); {
		if scrubPointByteCount <= len(data)-int(points[len(points)-1].data) {
			points = append(points, scrubPoint{data: int32(len(data)), source: int32(at)})
		}
		value, byteCount := self.next(text[at:])
		data = append(data, value...)
		at += byteCount
	}
	return data, scrubPlace{first: first, last: first + len(text) - 1, spelling: self, points: points}
}

// What the start of text reads as, and how many bytes that takes: bytes that stand for themselves, at most a point's
// distance of them, or else what is spelled there.
func (self *scrubSpelling) next(text []byte) ([]byte, int) {
	near := text[:min(len(text), scrubPointByteCount)]
	count := bytes.IndexByte(near, self.mark)
	if count < 0 {
		count = len(near)
	}
	if count == 0 {
		if value, byteCount := self.read(text); value != nil {
			return value, byteCount
		}
		count = 1
	}
	return near[:count], count
}

// The first and the last byte of text, what the form was decoded from, that decoded byte i was read from.
func (self *scrubPlace) of(text []byte, i int) (int, int) {
	if self.bits != 0 {
		return self.first + i*8/self.bits, min(self.first+(i*8+7)/self.bits, self.last)
	}
	next, _ := slices.BinarySearchFunc(self.points, i, func(point scrubPoint, i int) int {
		if int(point.data) <= i {
			return -1
		}
		return 1
	})
	data, at := int(self.points[next-1].data), self.first+int(self.points[next-1].source)
	text = text[:self.last+1]
	for {
		value, byteCount := self.spelling.next(text[at:])
		if i < data+len(value) {
			if len(value) == byteCount {
				// as it stands: whatever is spelled takes more bytes than it is
				return at + i - data, at + i - data
			}
			return at, at + byteCount - 1
		}
		data, at = data+len(value), at+byteCount
	}
}

// The original span data[start:end] came from.
func (self *scrubDecoded) sourceSpan(start int, end int) (int, int) {
	first, last := start, end-1
	for decoded := self; decoded.outer != nil; decoded = decoded.outer {
		first, _ = decoded.place.of(decoded.outer.data, first)
		_, last = decoded.place.of(decoded.outer.data, last)
	}
	return first, last + 1
}

// What one text's decodings may still spend.
type scrubDecodeBudget struct {
	remaining int
	omitted   bool
}

// Takes byteCount from the budget: false, and nothing taken, past it.
func (self *scrubDecodeBudget) take(byteCount int) bool {
	if self.remaining < byteCount {
		self.omitted = true
		return false
	}
	self.remaining -= byteCount
	return true
}

// Every decoded form of text to settings' depth, each different from what it was decoded from, outermost first; the
// text as written is not among them.
func scrubDecodeAll(text []byte, settings *ScrubSettings) []*scrubDecoded {
	decoded, _ := scrubDecodeChecked(text, settings)
	return decoded
}

// Reopening an old answer requires knowing whether the decoder skipped
// candidates after reaching its byte limit. Ordinary scans retain their
// bounded decoded prefix and keep matching the raw spelling.
func scrubDecodeChecked(text []byte, settings *ScrubSettings) ([]*scrubDecoded, bool) {
	if len(text) == 0 {
		return nil, true
	}
	if settings.DecodeDepth <= 0 || settings.DecodeByteMultiple <= 0 {
		return nil, false
	}
	budget := &scrubDecodeBudget{remaining: settings.DecodeByteMultiple * len(text)}
	decoded := []*scrubDecoded{}
	layer := []*scrubDecoded{{data: text}}
	for depth := 0; depth < settings.DecodeDepth && 0 < len(layer); depth += 1 {
		next := []*scrubDecoded{}
		for _, outer := range layer {
			next = append(next, scrubDecodeOnce(outer, settings, budget)...)
		}
		decoded = append(decoded, next...)
		layer = next
	}
	return decoded, !budget.omitted
}

// The decodings one layer down from outer.
func scrubDecodeOnce(outer *scrubDecoded, settings *ScrubSettings, budget *scrubDecodeBudget) []*scrubDecoded {
	minRun := settings.DecodeMinRunByteCount
	if minRun <= 0 {
		minRun = DefaultScrubSettings().DecodeMinRunByteCount
	}
	decoded := []*scrubDecoded{}
	add := func(form string, data []byte, place scrubPlace) {
		if len(data) == 0 || !budget.take(len(data)) {
			return
		}
		forms := append(append([]string{}, outer.forms...), form)
		decoded = append(decoded, &scrubDecoded{data: data, forms: forms, outer: outer, place: place})
	}
	text := outer.data
	// hex first: a hex run is base64's alphabet too, and its hex reading is the likelier
	hexSpans := map[[2]int]bool{}
	for start, end := range scrubRuns(text, scrubIsHex, 0) {
		if end-start < minRun {
			continue
		}
		data := make([]byte, (end-start)/2)
		if _, err := hex.Decode(data, text[start:start+2*len(data)]); err != nil {
			continue
		}
		hexSpans[[2]int{start, end}] = true
		add(scrubFormHex, data, scrubPlace{first: start, last: start + 2*len(data) - 1, bits: 4})
	}
	for start, end := range scrubRuns(text, scrubIsBase64, 2) {
		if end-start < minRun || hexSpans[[2]int{start, end}] {
			continue
		}
		run := bytes.TrimRight(text[start:end], "=")
		// the run's own alignment first; a run cut mid-quantum reads at one of the other three
		for offset := 0; offset < 4; offset += 1 {
			data, place := scrubDecodeBase64(run[min(offset, len(run)):], start+offset)
			if len(data) == 0 {
				continue
			}
			add(scrubFormBase64, data, place)
			if settings.DecodePrintableFraction <= scrubPrintableFraction(data) {
				break
			}
		}
	}
	for start, end := range scrubRuns(text, scrubIsPercentText, 0) {
		if scrubPercentSpelling.isIn(text[start:end]) {
			data, place := scrubPercentSpelling.decode(text[start:end], start)
			add(scrubFormPercent, data, place)
		}
	}
	for _, form := range []struct {
		name     string
		spelling *scrubSpelling
	}{{name: scrubFormEscape, spelling: scrubEscapeSpelling}, {name: scrubFormHtml, spelling: scrubHtmlSpelling}} {
		if form.spelling.isIn(text) {
			data, place := form.spelling.decode(text, 0)
			add(form.name, data, place)
		}
	}
	if bytes.IndexByte(text, 0) >= 0 {
		for _, littleEndian := range []bool{true, false} {
			for _, run := range scrubUtf16Runs(text, littleEndian, minRun/2) {
				data := scrubDecodeUtf16(text[run[0]:run[1]], littleEndian)
				add(scrubFormUtf16, data, scrubPlace{first: run[0], last: run[1] - 1, bits: 4})
			}
		}
	}
	return decoded
}

// The longest runs of text's bytes that is says yes to, each with up to tailCount "=" after it, from first to end.
func scrubRuns(text []byte, is func(b byte) bool, tailCount int) iter.Seq2[int, int] {
	return func(yield func(int, int) bool) {
		for i := 0; i < len(text); {
			if !is(text[i]) {
				i += 1
				continue
			}
			start := i
			for i < len(text) && is(text[i]) {
				i += 1
			}
			for tail := 0; tail < tailCount && i < len(text) && text[i] == '='; tail += 1 {
				i += 1
			}
			if !yield(start, i) {
				return
			}
		}
	}
}

// Whether b is of either base64 alphabet, padding aside.
func scrubIsBase64(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9' || b == '+' || b == '/' || b == '-' || b == '_'
}

// Whether b can stand in percent-encoded text: anything but white space, a quote or an angle bracket.
func scrubIsPercentText(b byte) bool {
	switch b {
	case '\t', '\n', '\f', '\r', ' ', '"', '\'', '<', '>':
		return false
	}
	return true
}

// How many characters are translated to the standard alphabet at once. Whole quanta.
const scrubBase64ChunkByteCount = 4096

// run read as base64, its first character at at, with the characters that carry each byte's bits. Both alphabets are
// read, and a trailing partial quantum is dropped.
func scrubDecodeBase64(run []byte, at int) ([]byte, scrubPlace) {
	usable := len(run) - len(run)%4
	if len(run)%4 == 2 || len(run)%4 == 3 {
		usable = len(run)
	}
	if usable < 2 {
		return nil, scrubPlace{}
	}
	data := make([]byte, 0, base64.RawStdEncoding.DecodedLen(usable))
	var chunk [scrubBase64ChunkByteCount]byte
	for encoded := run[:usable]; 0 < len(encoded); {
		count := copy(chunk[:], encoded)
		encoded = encoded[count:]
		for i, b := range chunk[:count] {
			switch b {
			case '-':
				chunk[i] = '+'
			case '_':
				chunk[i] = '/'
			}
		}
		var err error
		if data, err = base64.RawStdEncoding.AppendDecode(data, chunk[:count]); err != nil {
			return nil, scrubPlace{}
		}
	}
	return data, scrubPlace{first: at, last: at + usable - 1, bits: 6}
}

// %XX, a byte.
var scrubPercentSpelling = &scrubSpelling{mark: '%', read: func(text []byte) ([]byte, int) {
	code, ok := scrubHexValue(text, 1, 2)
	if !ok {
		return nil, 0
	}
	return scrubByteValue(byte(code)), 3
}}

// JSON's and unicode's backslash escapes: \" \\ \/ \b \f \n \r \t, \uXXXX (with surrogate pairs) and \xXX.
var scrubEscapeSpelling = &scrubSpelling{mark: '\\', read: func(text []byte) ([]byte, int) {
	if len(text) < 2 {
		return nil, 0
	}
	switch next := text[1]; next {
	case '"', '\\', '/', '\'':
		return scrubByteValue(next), 2
	case 'b', 'f', 'n', 'r', 't':
		return scrubByteValue(scrubControlEscape(next)), 2
	case 'u':
		code, ok := scrubHexValue(text, 2, 4)
		if !ok {
			return nil, 0
		}
		r := rune(code)
		if utf16.IsSurrogate(r) {
			if low, ok := scrubHexValue(text, 8, 4); ok && text[6] == '\\' && text[7] == 'u' {
				return utf8.AppendRune(nil, utf16.DecodeRune(r, rune(low))), 12
			}
		}
		return utf8.AppendRune(nil, r), 6
	case 'x':
		code, ok := scrubHexValue(text, 2, 2)
		if !ok {
			return nil, 0
		}
		return scrubByteValue(byte(code)), 4
	}
	return nil, 0
}}

// The entities scrubHtmlEntityPattern names, each its character. One of a number that is none is left as it is.
var scrubHtmlSpelling = &scrubSpelling{mark: '&', read: func(text []byte) ([]byte, int) {
	span := scrubHtmlEntityPattern.FindIndex(text[:min(len(text), scrubHtmlEntityByteCount)])
	if span == nil {
		return nil, 0
	}
	switch entity := string(text[1 : span[1]-1]); entity {
	case "amp":
		return scrubByteValue('&'), span[1]
	case "lt":
		return scrubByteValue('<'), span[1]
	case "gt":
		return scrubByteValue('>'), span[1]
	case "quot":
		return scrubByteValue('"'), span[1]
	case "apos":
		return scrubByteValue('\''), span[1]
	default:
		number, base := entity[1:], 10
		if number[0] == 'x' || number[0] == 'X' {
			number, base = number[1:], 16
		}
		code, err := strconv.ParseUint(number, base, 32)
		if err != nil || utf8.MaxRune < code {
			return nil, 0
		}
		return utf8.AppendRune(nil, rune(code)), span[1]
	}
}}

// The longest entity, &# and seven digits or &#x and six, with its semicolon.
const scrubHtmlEntityByteCount = 10

// A pair of bytes that encodes printable ASCII or line whitespace.
// Preserve line breaks inside multiline values such as PEM blocks.
func scrubUtf16Pair(a byte, b byte, littleEndian bool) bool {
	if !littleEndian {
		a, b = b, a
	}
	return b == 0 && (0x20 <= a && a < 0x7f || a == '\t' || a == '\r' || a == '\n')
}

// The spans of text that read as UTF-16 of printable text, in the byte order given, at least minChars code units.
func scrubUtf16Runs(text []byte, littleEndian bool, minChars int) [][2]int {
	runs := [][2]int{}
	minChars = max(minChars, 1)
	for parity := 0; parity < 2; parity += 1 {
		for i := parity; i+1 < len(text); {
			start := i
			for i+1 < len(text) && scrubUtf16Pair(text[i], text[i+1], littleEndian) {
				i += 2
			}
			end := i
			i += 2
			if end-start < 2*minChars {
				continue
			}
			// The interior of a run also reads in the other byte order,
			// shifted one byte. That drops its first and last characters,
			// turning a UUID into a match or changing a marker's rule.
			if 0 < start && end < len(text) &&
				scrubUtf16Pair(text[start-1], text[start], !littleEndian) &&
				scrubUtf16Pair(text[end-1], text[end], !littleEndian) {
				continue
			}
			runs = append(runs, [2]int{start, end})
		}
	}
	return runs
}

// run read as UTF-16 in the byte order given.
func scrubDecodeUtf16(run []byte, littleEndian bool) []byte {
	data := make([]byte, 0, len(run)/2)
	for i := 0; i+1 < len(run); i += 2 {
		value := run[i]
		if !littleEndian {
			value = run[i+1]
		}
		data = append(data, value)
	}
	return data
}

// The byte a JSON control escape's letter stands for: b, f, n, r or t.
func scrubControlEscape(letter byte) byte {
	switch letter {
	case 'b':
		return '\b'
	case 'f':
		return '\f'
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	}
	return '\t'
}

// Whether b is a hex digit.
func scrubIsHex(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}

// The value of text[at:at+count] read as hex, false where it is short or not hex.
func scrubHexValue(text []byte, at int, count int) (uint64, bool) {
	if len(text) < at+count {
		return 0, false
	}
	for _, b := range text[at : at+count] {
		if !scrubIsHex(b) {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(string(text[at:at+count]), 16, 32)
	return value, err == nil
}

// The share of data's bytes that are printable ASCII or whitespace, or part of valid UTF-8 beyond ASCII.
func scrubPrintableFraction(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	printable := 0
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
		case r == '\n' || r == '\r' || r == '\t' || (0x20 <= r && r < 0x7f) || 0x7f < r:
			printable += size
		}
		i += max(size, 1)
	}
	return float64(printable) / float64(len(data))
}
