// The redactor's decoding (DESIGN-COMPUTE §37.5's decodes row; D-SCRUB-1, Q-SCRUB-8): base64 at any offset inside a
// longer base64 string, percent encoding, hex, JSON and unicode escapes, HTML entities and UTF-16, nested up to
// ScrubSettings.DecodeDepth, before matching, as gitleaks and TruffleHog decode. Base64 and hex are read across the
// lines base64 and xxd print them in too. A form's value, its spaces as plus signs, is read for the listed values
// alone, since a rule would take the part of a random token before its own plus sign for a value. Each decoded byte
// keeps the span of the original text it came from, so a match inside a decoded form is redacted where its encoded
// bytes stand, and the encoded form never survives beside its marker.
//
// Every decoder is code alone over bytes: no model, no network. Their output together is bounded by
// ScrubSettings.DecodeByteMultiple times the text's length, past which the rest is matched only as written.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	scrubFormPlus    = "plus"
)

var (
	scrubPercentRunPattern = regexp.MustCompile(`[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*`)
	// a form's or a query's value that holds a plus sign, which stands for a space there
	scrubPlusRunPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`=[^\s"'<>&=]*\+[^\s"'<>&=]*`)
	})
	scrubHtmlEntityPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|amp|lt|gt|quot|apos|#39);`)
	})
)

// One decoded form of part of a text: its bytes, and for each byte the span of the original text it came from.
type scrubDecoded struct {
	data []byte
	// for data[i], the original text's bytes starts[i] up to ends[i]; both nil for the text as written, whose every
	// byte is its own, since the two take eight times a text's bytes
	starts []int32
	ends   []int32
	// the encodings peeled to reach it, outermost first
	forms []string
}

// Whether this is a reading of plus signs as spaces, for the listed values alone (the file's comment).
func (self *scrubDecoded) isPlus() bool {
	return 0 < len(self.forms) && self.forms[len(self.forms)-1] == scrubFormPlus
}

// The original span data[start:end] came from.
func (self *scrubDecoded) sourceSpan(start int, end int) (int, int) {
	return int(self.startAt(start)), int(self.endAt(end - 1))
}

// Where the original span data[at] came from starts.
func (self *scrubDecoded) startAt(at int) int32 {
	if self.starts == nil {
		return int32(at)
	}
	return self.starts[at]
}

// Where the original span data[at] came from ends.
func (self *scrubDecoded) endAt(at int) int32 {
	if self.ends == nil {
		return int32(at + 1)
	}
	return self.ends[at]
}

// The runs of a value that line breaks cut, read as the one run they were, each byte at its own place.
func (self *scrubDecoded) unwrap(wrap [][2]int) *scrubDecoded {
	byteCount := 0
	for _, run := range wrap {
		byteCount += run[1] - run[0]
	}
	joined := &scrubDecoded{data: make([]byte, 0, byteCount), starts: make([]int32, 0, byteCount), ends: make([]int32, 0, byteCount)}
	for _, run := range wrap {
		joined.data = append(joined.data, self.data[run[0]:run[1]]...)
		for at := run[0]; at < run[1]; at += 1 {
			joined.starts, joined.ends = append(joined.starts, self.startAt(at)), append(joined.ends, self.endAt(at))
		}
	}
	return joined
}

// The text as written, as the decoding every other starts from.
func scrubIdentity(text []byte) *scrubDecoded {
	return &scrubDecoded{data: text}
}

// The longest runs of text's bytes that member takes, each with up to padCount '=' after it, of at least minRun bytes
// in all: what the base64 and hex decoders try. A shorter one is not kept, as nearly every word of a text is one.
func scrubRuns(text []byte, member func(b byte) bool, padCount int, minRun int) [][2]int {
	runs := [][2]int{}
	for at := 0; at < len(text); at += 1 {
		start := at
		for at < len(text) && member(text[at]) {
			at += 1
		}
		if start == at {
			continue
		}
		for pad := 0; pad < padCount && at < len(text) && text[at] == '='; pad += 1 {
			at += 1
		}
		if minRun <= at-start {
			runs = append(runs, [2]int{start, at})
		}
		// the byte at at may start the next run
		at -= 1
	}
	return runs
}

// The values that line breaks cut, as base64 and xxd print a long one: each the runs of its lines in order, of which only
// the first and the last may be of another length than the rest, their indentation aside. runs are text's own, by
// scrubRuns, and only one of those begins a value, as a word at the end of a line does not.
func scrubWraps(text []byte, runs [][2]int, member func(b byte) bool, padCount int) [][][2]int {
	wraps := [][][2]int{}
	end := 0
	for _, run := range runs {
		if run[0] < end {
			continue
		}
		wrap := [][2]int{run}
		for width := 0; ; {
			last := wrap[len(wrap)-1]
			next, ok := scrubRunOnNextLine(text, last[1], member, padCount)
			if !ok || text[last[1]-1] == '=' || 0 < width && width < next[1]-next[0] {
				break
			}
			wrap = append(wrap, next)
			if next[1]-next[0] < width {
				break
			}
			width = next[1] - next[0]
		}
		if 1 < len(wrap) {
			wraps = append(wraps, wrap)
			end = wrap[len(wrap)-1][1]
		}
	}
	return wraps
}

// The run that begins the line after at, false where at ends no line or the next begins with something else.
func scrubRunOnNextLine(text []byte, at int, member func(b byte) bool, padCount int) ([2]int, bool) {
	if at < len(text) && text[at] == '\r' {
		at += 1
	}
	if len(text) <= at || text[at] != '\n' {
		return [2]int{}, false
	}
	at += 1
	for at < len(text) && (text[at] == ' ' || text[at] == '\t') {
		at += 1
	}
	start := at
	for at < len(text) && member(text[at]) {
		at += 1
	}
	if start == at {
		return [2]int{}, false
	}
	for pad := 0; pad < padCount && at < len(text) && text[at] == '='; pad += 1 {
		at += 1
	}
	return [2]int{start, at}, true
}

// Whether text ends in a line that ends in one run of at least minRun bytes, as base64 and xxd print a long value: the
// next line may go on with it, and a value across the two shows in neither alone. A line ends at its "\r" too, whose "\n"
// may come only with the next delta.
func scrubWrapsAfter(text string, minRun int) bool {
	body := strings.TrimRight(text, " \t")
	line := strings.TrimSuffix(strings.TrimSuffix(body, "\n"), "\r")
	if len(line) == len(body) || len(line) < minRun {
		return false
	}
	for _, b := range []byte(line[len(line)-minRun:]) {
		if !scrubIsBase64(b) {
			return false
		}
	}
	return true
}

// Whether b is of either base64 alphabet, padding aside.
func scrubIsBase64(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9' || b == '+' || b == '/' || b == '_' || b == '-'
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
	layer := []*scrubDecoded{scrubIdentity(text)}
	for depth := 0; depth < settings.DecodeDepth && 0 < len(layer); depth += 1 {
		next := []*scrubDecoded{}
		for _, outer := range layer {
			next = append(next, scrubDecodeOnce(outer, settings, budget)...)
		}
		decoded = append(decoded, next...)
		layer = slices.DeleteFunc(next, (*scrubDecoded).isPlus)
	}
	return decoded, !budget.omitted
}

// The decodings one layer down from outer.
func scrubDecodeOnce(outer *scrubDecoded, settings *ScrubSettings, budget *scrubDecodeBudget) []*scrubDecoded {
	minRun := settings.decodeMinRun()
	decoded := []*scrubDecoded{}
	add := func(form string, data []byte, starts []int32, ends []int32) {
		if len(data) == 0 || !budget.take(len(data)) {
			return
		}
		forms := append(append([]string{}, outer.forms...), form)
		decoded = append(decoded, &scrubDecoded{data: data, starts: starts, ends: ends, forms: forms})
	}
	text := outer.data
	addHex := func(from *scrubDecoded, start int, end int) bool {
		end -= (end - start) % 2
		data := make([]byte, (end-start)/2)
		if _, err := hex.Decode(data, from.data[start:end]); err != nil {
			return false
		}
		starts := make([]int32, len(data))
		ends := make([]int32, len(data))
		for i := range data {
			starts[i], ends[i] = from.startAt(start+2*i), from.endAt(start+2*i+1)
		}
		add(scrubFormHex, data, starts, ends)
		return true
	}
	addBase64 := func(from *scrubDecoded, start int, end int) {
		run := bytes.TrimRight(from.data[start:end], "=")
		// the run's own alignment first; a run cut mid-quantum reads at one of the other three
		for offset := 0; offset < 4; offset += 1 {
			data, starts, ends := scrubDecodeBase64(run[min(offset, len(run)):], from, start+offset)
			if len(data) == 0 {
				continue
			}
			add(scrubFormBase64, data, starts, ends)
			if settings.DecodePrintableFraction <= scrubPrintableFraction(data) {
				break
			}
		}
	}
	// hex first: a hex run is base64's alphabet too, and its hex reading is the likelier
	hexSpans := map[[2]int]bool{}
	hexRuns := scrubRuns(text, scrubIsHex, 0, minRun)
	for _, span := range hexRuns {
		if addHex(outer, span[0], span[1]) {
			hexSpans[span] = true
		}
	}
	base64Runs := scrubRuns(text, scrubIsBase64, 2, minRun)
	for _, span := range base64Runs {
		if !hexSpans[span] {
			addBase64(outer, span[0], span[1])
		}
	}
	if bytes.IndexByte(text, '%') >= 0 {
		for _, span := range scrubPercentRunPattern.FindAllIndex(text, -1) {
			data, starts, ends := scrubDecodePercent(text[span[0]:span[1]], outer, span[0])
			add(scrubFormPercent, data, starts, ends)
		}
	}
	if bytes.IndexByte(text, '+') >= 0 {
		for _, span := range scrubPlusRunPattern().FindAllIndex(text, -1) {
			data, starts, ends := scrubDecodePercent(bytes.ReplaceAll(text[span[0]:span[1]], []byte("+"), []byte(" ")), outer, span[0])
			add(scrubFormPlus, data, starts, ends)
		}
	}
	if bytes.IndexByte(text, '\\') >= 0 {
		if data, starts, ends, changed := scrubDecodeEscapes(text, outer); changed {
			add(scrubFormEscape, data, starts, ends)
		}
	}
	if bytes.IndexByte(text, '&') >= 0 && scrubHtmlEntityPattern().Match(text) {
		data, starts, ends := scrubDecodeHtml(text, outer)
		add(scrubFormHtml, data, starts, ends)
	}
	if bytes.IndexByte(text, 0) >= 0 {
		for _, littleEndian := range []bool{true, false} {
			for _, run := range scrubUtf16Runs(text, littleEndian, minRun/2) {
				data, starts, ends := scrubDecodeUtf16(text[run[0]:run[1]], outer, run[0], littleEndian)
				add(scrubFormUtf16, data, starts, ends)
			}
		}
	}
	// last, so that what the lines read alone never lacks the budget these take: a value across a line break, which
	// neither of its lines holds whole
	hexWraps := map[[2]int][2]int{}
	for _, wrap := range scrubWraps(text, hexRuns, scrubIsHex, 0) {
		joined := outer.unwrap(wrap)
		if addHex(joined, 0, len(joined.data)) {
			hexWraps[wrap[0]] = wrap[len(wrap)-1]
		}
	}
	for _, wrap := range scrubWraps(text, base64Runs, scrubIsBase64, 2) {
		if last, ok := hexWraps[wrap[0]]; !ok || last != wrap[len(wrap)-1] {
			joined := outer.unwrap(wrap)
			addBase64(joined, 0, len(joined.data))
		}
	}
	return decoded
}

// run read as base64, its first character at outer's index at, with each byte's span: the characters that carry its
// bits. Both alphabets are read, and a trailing partial quantum is dropped.
func scrubDecodeBase64(run []byte, outer *scrubDecoded, at int) ([]byte, []int32, []int32) {
	usable := len(run) - len(run)%4
	if len(run)%4 == 2 || len(run)%4 == 3 {
		usable = len(run)
	}
	if usable < 2 {
		return nil, nil, nil
	}
	normalized := bytes.Map(func(r rune) rune {
		switch r {
		case '-':
			return '+'
		case '_':
			return '/'
		}
		return r
	}, run[:usable])
	data, err := base64.RawStdEncoding.DecodeString(string(normalized))
	if err != nil || len(data) == 0 {
		return nil, nil, nil
	}
	starts := make([]int32, len(data))
	ends := make([]int32, len(data))
	for i := range data {
		first := at + (i*8)/6
		last := min(at+(i*8+7)/6, at+usable-1)
		starts[i], ends[i] = outer.startAt(first), outer.endAt(last)
	}
	return data, starts, ends
}

// run with each %XX read as its byte; every other byte as written.
func scrubDecodePercent(run []byte, outer *scrubDecoded, at int) ([]byte, []int32, []int32) {
	data := make([]byte, 0, len(run))
	starts := make([]int32, 0, len(run))
	ends := make([]int32, 0, len(run))
	for i := 0; i < len(run); {
		if run[i] == '%' && i+2 < len(run) && scrubIsHex(run[i+1]) && scrubIsHex(run[i+2]) {
			value, _ := strconv.ParseUint(string(run[i+1:i+3]), 16, 8)
			data = append(data, byte(value))
			starts, ends = append(starts, outer.startAt(at+i)), append(ends, outer.endAt(at+i+2))
			i += 3
			continue
		}
		data = append(data, run[i])
		starts, ends = append(starts, outer.startAt(at+i)), append(ends, outer.endAt(at+i))
		i += 1
	}
	return data, starts, ends
}

// text with JSON's and unicode's backslash escapes read: \" \\ \/ \b \f \n \r \t, \uXXXX (with surrogate pairs) and
// \xXX. changed is false where nothing was an escape.
func scrubDecodeEscapes(text []byte, outer *scrubDecoded) ([]byte, []int32, []int32, bool) {
	data := make([]byte, 0, len(text))
	starts := make([]int32, 0, len(text))
	ends := make([]int32, 0, len(text))
	changed := false
	appendRun := func(value []byte, first int, last int) {
		for range value {
			starts, ends = append(starts, outer.startAt(first)), append(ends, outer.endAt(last))
		}
		data = append(data, value...)
	}
	for i := 0; i < len(text); {
		if text[i] != '\\' || i+1 == len(text) {
			appendRun(text[i:i+1], i, i)
			i += 1
			continue
		}
		switch next := text[i+1]; next {
		case '"', '\\', '/', '\'':
			appendRun([]byte{next}, i, i+1)
			i += 2
			changed = true
		case 'b', 'f', 'n', 'r', 't':
			appendRun([]byte{scrubControlEscape(next)}, i, i+1)
			i += 2
			changed = true
		case 'u':
			code, ok := scrubHexValue(text, i+2, 4)
			if !ok {
				appendRun(text[i:i+1], i, i)
				i += 1
				continue
			}
			last := i + 5
			r := rune(code)
			if utf16.IsSurrogate(r) {
				if low, ok := scrubHexValue(text, i+8, 4); ok && i+7 < len(text) && text[i+6] == '\\' && text[i+7] == 'u' {
					r = utf16.DecodeRune(r, rune(low))
					last = i + 11
				}
			}
			appendRun(utf8.AppendRune(nil, r), i, last)
			i = last + 1
			changed = true
		case 'x':
			code, ok := scrubHexValue(text, i+2, 2)
			if !ok {
				appendRun(text[i:i+1], i, i)
				i += 1
				continue
			}
			appendRun([]byte{byte(code)}, i, i+3)
			i += 4
			changed = true
		default:
			appendRun(text[i:i+1], i, i)
			i += 1
		}
	}
	return data, starts, ends, changed
}

// text with each HTML entity scrubHtmlEntityPattern names read as its character.
func scrubDecodeHtml(text []byte, outer *scrubDecoded) ([]byte, []int32, []int32) {
	data := make([]byte, 0, len(text))
	starts := make([]int32, 0, len(text))
	ends := make([]int32, 0, len(text))
	at := 0
	for _, span := range scrubHtmlEntityPattern().FindAllIndex(text, -1) {
		for i := at; i < span[0]; i += 1 {
			data = append(data, text[i])
			starts, ends = append(starts, outer.startAt(i)), append(ends, outer.endAt(i))
		}
		entity := string(text[span[0]+1 : span[1]-1])
		var value []byte
		switch entity {
		case "amp":
			value = []byte("&")
		case "lt":
			value = []byte("<")
		case "gt":
			value = []byte(">")
		case "quot":
			value = []byte("\"")
		case "apos", "#39":
			value = []byte("'")
		default:
			number := entity[1:]
			base := 10
			if number[0] == 'x' || number[0] == 'X' {
				number, base = number[1:], 16
			}
			code, err := strconv.ParseUint(number, base, 32)
			if err != nil || utf8.MaxRune < code {
				value = text[span[0]:span[1]]
			} else {
				value = utf8.AppendRune(nil, rune(code))
			}
		}
		for range value {
			starts, ends = append(starts, outer.startAt(span[0])), append(ends, outer.endAt(span[1]-1))
		}
		data = append(data, value...)
		at = span[1]
	}
	for i := at; i < len(text); i += 1 {
		data = append(data, text[i])
		starts, ends = append(starts, outer.startAt(i)), append(ends, outer.endAt(i))
	}
	return data, starts, ends
}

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

// run read as UTF-16 in the byte order given, its first byte at outer's index at.
func scrubDecodeUtf16(run []byte, outer *scrubDecoded, at int, littleEndian bool) ([]byte, []int32, []int32) {
	data := make([]byte, 0, len(run)/2)
	starts := make([]int32, 0, len(run)/2)
	ends := make([]int32, 0, len(run)/2)
	for i := 0; i+1 < len(run); i += 2 {
		value := run[i]
		if !littleEndian {
			value = run[i+1]
		}
		data = append(data, value)
		starts, ends = append(starts, outer.startAt(at+i)), append(ends, outer.endAt(at+i+1))
	}
	return data, starts, ends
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
