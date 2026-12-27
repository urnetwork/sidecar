package filedoc

// pdf_read.go -- the objects of a PDF file: read where the file's table of them says they are, and written behind the
// file's end. What the file has stays where it is, byte for byte.

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type (
	pdfName string
	// a number as it is written
	pdfNumber string
	pdfString []byte
	pdfArray  []any
	pdfRef    struct{ number, generation int }
	pdfEntry  struct {
		name  pdfName
		value any
	}
	// In the file's order. Never changed: with and without make another.
	pdfDict []pdfEntry
	// Its bytes as they are in the file, packed.
	pdfStream struct {
		dict pdfDict
		data []byte
	}
	// an operator of a page's drawing
	pdfWord string
)

func (self pdfDict) get(name pdfName) any {
	for _, one := range self {
		if one.name == name {
			return one.value
		}
	}
	return nil
}

func (self pdfDict) with(name pdfName, value any) pdfDict {
	changed := slices.Clone(self)
	for i, one := range changed {
		if one.name == name {
			changed[i].value = value
			return changed
		}
	}
	return append(changed, pdfEntry{name: name, value: value})
}

func (self pdfDict) without(names ...pdfName) pdfDict {
	return slices.DeleteFunc(slices.Clone(self), func(one pdfEntry) bool { return slices.Contains(names, one.name) })
}

func pdfInt(value any) (int, bool) {
	held, isNumber := value.(pdfNumber)
	number, err := strconv.Atoi(string(held))
	return number, isNumber && err == nil
}

func pdfFloat(value any) (float64, bool) {
	held, isNumber := value.(pdfNumber)
	number, err := strconv.ParseFloat(string(held), 64)
	return number, isNumber && err == nil && !math.IsNaN(number) && math.Abs(number) < 1e9
}

// Where a PDF file's first line is, -1 for a file that is none.
func pdfHeader(content []byte) int {
	return bytes.Index(content[:min(len(content), 1024)], []byte("%PDF-"))
}

func isPdfSpace(one byte) bool {
	return one == ' ' || one == '\n' || one == '\r' || one == '\t' || one == '\f' || one == 0
}

func isPdfDelimiter(one byte) bool { return strings.IndexByte("()<>[]{}/%", one) >= 0 }

// Reads values one after the other.
type pdfScanner struct {
	data []byte
	at   int
	// R makes a reference of the two numbers before it
	hasRefs bool
}

func (self *pdfScanner) space() {
	for self.at < len(self.data) {
		switch one := self.data[self.at]; {
		case isPdfSpace(one):
			self.at += 1
		case one == '%':
			for self.at < len(self.data) && self.data[self.at] != '\n' && self.data[self.at] != '\r' {
				self.at += 1
			}
		default:
			return
		}
	}
}

func (self *pdfScanner) plain() string {
	start := self.at
	for self.at < len(self.data) && !isPdfSpace(self.data[self.at]) && !isPdfDelimiter(self.data[self.at]) {
		self.at += 1
	}
	return string(self.data[start:self.at])
}

func (self *pdfScanner) value(depth int) (any, error) {
	self.space()
	if self.at >= len(self.data) || depth > 60 {
		return nil, errPdf
	}
	switch one := self.data[self.at]; {
	case one == '/':
		self.at += 1
		return pdfName(readPdfName(self.plain())), nil
	case one == '(':
		return self.text()
	case one == '<' && self.at+1 < len(self.data) && self.data[self.at+1] == '<':
		self.at += 2
		dict := pdfDict{}
		seen := map[pdfName]bool{}
		for {
			self.space()
			if bytes.HasPrefix(self.data[self.at:], []byte(">>")) {
				self.at += 2
				return dict, nil
			}
			name, err := self.value(depth + 1)
			if err != nil {
				return nil, err
			}
			held, isName := name.(pdfName)
			if !isName {
				return nil, errPdf
			}
			value, err := self.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if !seen[held] {
				seen[held] = true
				dict = append(dict, pdfEntry{name: held, value: value})
			}
		}
	case one == '<':
		end := bytes.IndexByte(self.data[self.at:], '>')
		if end < 0 {
			return nil, errPdf
		}
		out := pdfString{}
		digits := 0
		for _, digit := range self.data[self.at+1 : self.at+end] {
			value := strings.IndexByte("0123456789abcdef", digit|0x20)
			if isPdfSpace(digit) {
				continue
			}
			if value < 0 {
				return nil, errPdf
			}
			if digits%2 == 0 {
				out = append(out, byte(value<<4))
			} else {
				out[len(out)-1] |= byte(value)
			}
			digits += 1
		}
		self.at += end + 1
		return out, nil
	case one == '[':
		self.at += 1
		array := pdfArray{}
		for {
			self.space()
			if self.at < len(self.data) && self.data[self.at] == ']' {
				self.at += 1
				return array, nil
			}
			value, err := self.value(depth + 1)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
	case isPdfDelimiter(one):
		return nil, errPdf
	}
	word := self.plain()
	switch word {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	}
	if word[0] == '+' || word[0] == '-' || word[0] == '.' || word[0] >= '0' && word[0] <= '9' {
		if self.hasRefs && word[0] >= '0' && word[0] <= '9' {
			at := self.at
			self.space()
			generation := self.plain()
			self.space()
			if self.plain() == "R" {
				number, err := strconv.Atoi(word)
				held, err2 := strconv.Atoi(generation)
				if err == nil && err2 == nil && held >= 0 {
					return pdfRef{number: number, generation: held}, nil
				}
			}
			self.at = at
		}
		return pdfNumber(word), nil
	}
	return pdfWord(word), nil
}

func (self *pdfScanner) text() (any, error) {
	out := pdfString{}
	depth := 0
	for self.at < len(self.data) {
		one := self.data[self.at]
		self.at += 1
		switch one {
		case '(':
			if depth += 1; depth == 1 {
				continue
			}
		case ')':
			if depth -= 1; depth == 0 {
				return out, nil
			}
		case '\r':
			if self.at < len(self.data) && self.data[self.at] == '\n' {
				self.at += 1
			}
			one = '\n'
		case '\\':
			if self.at >= len(self.data) {
				return nil, errPdf
			}
			one = self.data[self.at]
			self.at += 1
			switch one {
			case 'n':
				one = '\n'
			case 'r':
				one = '\r'
			case 't':
				one = '\t'
			case 'b':
				one = '\b'
			case 'f':
				one = '\f'
			case '\r':
				if self.at < len(self.data) && self.data[self.at] == '\n' {
					self.at += 1
				}
				continue
			case '\n':
				continue
			case '0', '1', '2', '3', '4', '5', '6', '7':
				value := int(one - '0')
				for range 2 {
					if self.at < len(self.data) && self.data[self.at] >= '0' && self.data[self.at] <= '7' {
						value = value*8 + int(self.data[self.at]-'0')
						self.at += 1
					}
				}
				one = byte(value)
			}
		}
		out = append(out, one)
	}
	return nil, errPdf
}

func readPdfName(raw string) string {
	if !strings.Contains(raw, "#") {
		return raw
	}
	out := []byte{}
	for i := 0; i < len(raw); i += 1 {
		if raw[i] == '#' && i+2 < len(raw) {
			if value, err := strconv.ParseUint(raw[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(value))
				i += 2
				continue
			}
		}
		out = append(out, raw[i])
	}
	return string(out)
}

func appendPdf(out []byte, value any) []byte {
	switch value := value.(type) {
	case nil:
		return append(out, "null"...)
	case bool:
		return strconv.AppendBool(out, value)
	case pdfNumber:
		return append(out, value...)
	case int:
		return strconv.AppendInt(out, int64(value), 10)
	case float64:
		return append(out, strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(value, 'f', 3, 64), "0"), ".")...)
	case pdfName:
		out = append(out, '/')
		for _, one := range []byte(value) {
			if one <= ' ' || one > '~' || one == '#' || isPdfDelimiter(one) {
				out = fmt.Appendf(out, "#%02X", one)
			} else {
				out = append(out, one)
			}
		}
		return out
	case pdfString:
		if slices.ContainsFunc(value, func(one byte) bool { return one < ' ' || one > '~' }) {
			return fmt.Appendf(out, "<%X>", []byte(value))
		}
		out = append(out, '(')
		for _, one := range value {
			if one == '(' || one == ')' || one == '\\' {
				out = append(out, '\\')
			}
			out = append(out, one)
		}
		return append(out, ')')
	case pdfRef:
		return fmt.Appendf(out, "%d %d R", value.number, value.generation)
	case pdfArray:
		out = append(out, '[')
		for i, one := range value {
			if i > 0 {
				out = append(out, ' ')
			}
			out = appendPdf(out, one)
		}
		return append(out, ']')
	case pdfDict:
		out = append(out, "<<"...)
		for _, one := range value {
			out = appendPdf(out, one.name)
			out = append(out, ' ')
			out = appendPdf(out, one.value)
		}
		return append(out, ">>"...)
	case *pdfStream:
		out = appendPdf(out, value.dict.with("Length", len(value.data)))
		out = append(out, "\nstream\n"...)
		out = append(out, value.data...)
		return append(out, "\nendstream"...)
	}
	return append(out, "null"...)
}

// The letters of PDFDocEncoding that aren't those of Latin-1.
var pdfLetters = map[byte]rune{0x18: '˘', 0x19: 'ˇ', 0x1a: 'ˆ', 0x1b: '˙', 0x1c: '˝', 0x1d: '˛', 0x1e: '˚', 0x1f: '˜',
	0x80: '•', 0x81: '†', 0x82: '‡', 0x83: '…', 0x84: '—', 0x85: '–', 0x86: 'ƒ', 0x87: '⁄', 0x88: '‹', 0x89: '›', 0x8a: '−', 0x8b: '‰', 0x8c: '„', 0x8d: '“', 0x8e: '”', 0x8f: '‘',
	0x90: '’', 0x91: '‚', 0x92: '™', 0x93: 'ﬁ', 0x94: 'ﬂ', 0x95: 'Ł', 0x96: 'Œ', 0x97: 'Š', 0x98: 'Ÿ', 0x99: 'Ž', 0x9a: 'ı', 0x9b: 'ł', 0x9c: 'œ', 0x9d: 'š', 0x9e: 'ž', 0xa0: '€'}

// A text for people. Its line breaks are "\n".
func readPdfText(value any) string {
	data, isText := value.(pdfString)
	if !isText {
		if name, isName := value.(pdfName); isName {
			return string(name)
		}
		return ""
	}
	out := strings.Builder{}
	switch {
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}), bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		units := []uint16{}
		high, low := 0, 1
		if data[0] == 0xff {
			high, low = 1, 0
		}
		for i := 2; i+1 < len(data); i += 2 {
			units = append(units, uint16(data[i+high])<<8|uint16(data[i+low]))
		}
		out.WriteString(string(utf16.Decode(units)))
	case bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}):
		out.WriteString(strings.ToValidUTF8(string(data[3:]), "\ufffd"))
	default:
		for _, one := range data {
			if letter, ok := pdfLetters[one]; ok {
				out.WriteRune(letter)
			} else {
				out.WriteRune(rune(one))
			}
		}
	}
	text := strings.ReplaceAll(strings.ReplaceAll(out.String(), "\r\n", "\n"), "\r", "\n")
	return strings.Map(func(one rune) rune {
		if one < ' ' && one != '\n' && one != '\t' {
			return -1
		}
		return one
	}, text)
}

func writePdfText(text string) pdfString {
	if !strings.ContainsFunc(text, func(one rune) bool { return one > '~' || one < ' ' && one != '\n' }) {
		return pdfString(strings.ReplaceAll(text, "\n", "\r"))
	}
	out := pdfString{0xfe, 0xff}
	for _, unit := range utf16.Encode([]rune(strings.ReplaceAll(text, "\n", "\r"))) {
		out = append(out, byte(unit>>8), byte(unit))
	}
	return out
}

var errPdf = openError(ReadOnlyDamaged)

type pdfPlace struct {
	// in the file, or in the stream of objects with this number
	offset     int
	generation int
	stream     int
	index      int
	isFree     bool
}

type pdfObjects struct {
	data    []byte
	limits  *Limits
	places  map[int]pdfPlace
	trailer pdfDict
	// the newest table of objects is a stream
	isStream bool
	lastXref int
	held     map[int]any
	streams  map[int]*pdfPacked
	// how many bytes were unpacked
	byteCount int64
	reading   map[int]bool
}

// A stream of objects, unpacked.
type pdfPacked struct {
	data    []byte
	numbers []int
	starts  []int
}

func openPdfObjects(content []byte, limits *Limits) (*pdfObjects, error) {
	objects := &pdfObjects{data: content, limits: limits, places: map[int]pdfPlace{}, held: map[int]any{}, streams: map[int]*pdfPacked{}, reading: map[int]bool{}}
	tail := max(len(content)-2048, 0)
	start := bytes.LastIndex(content[tail:], []byte("startxref"))
	if start < 0 {
		return nil, errPdf
	}
	scanner := &pdfScanner{data: content, at: tail + start + len("startxref")}
	scanner.space()
	at, err := strconv.Atoi(scanner.plain())
	if err != nil {
		return nil, errPdf
	}
	objects.lastXref = at
	seen := map[int]bool{}
	for isFirst := true; ; isFirst = false {
		if at < 0 || at >= len(content) || seen[at] || len(seen) > 4096 {
			return nil, errPdf
		}
		seen[at] = true
		trailer, isStream, err := objects.readTable(at)
		if err != nil {
			return nil, err
		}
		if isFirst {
			objects.trailer, objects.isStream = trailer, isStream
		}
		if trailer.get("Encrypt") != nil {
			return nil, openError(ReadOnlyPassword)
		}
		if other, ok := pdfInt(trailer.get("XRefStm")); ok && !isStream && !seen[other] && other >= 0 && other < len(content) {
			seen[other] = true
			if _, _, err := objects.readTable(other); err != nil {
				return nil, err
			}
		}
		before, ok := pdfInt(trailer.get("Prev"))
		if !ok {
			return objects, nil
		}
		at = before
	}
}

func (self *pdfObjects) place(number int, one pdfPlace) error {
	if _, ok := self.places[number]; ok || number < 0 {
		return nil
	}
	if len(self.places) >= self.limits.ObjectCount {
		return openError(ReadOnlyTooLarge)
	}
	self.places[number] = one
	return nil
}

func (self *pdfObjects) readTable(at int) (pdfDict, bool, error) {
	scanner := &pdfScanner{data: self.data, at: at, hasRefs: true}
	scanner.space()
	if !bytes.HasPrefix(self.data[scanner.at:], []byte("xref")) {
		value, _, err := self.readObject(at, -1)
		stream, isStream := value.(*pdfStream)
		if err != nil || !isStream || stream.dict.get("Type") != pdfName("XRef") {
			return nil, true, errPdf
		}
		return stream.dict, true, self.readStreamTable(stream)
	}
	scanner.at += len("xref")
	for {
		scanner.space()
		first := scanner.plain()
		if first == "trailer" {
			value, err := scanner.value(0)
			trailer, isDict := value.(pdfDict)
			if err != nil || !isDict {
				return nil, false, errPdf
			}
			return trailer, false, nil
		}
		scanner.space()
		number, err := strconv.Atoi(first)
		count, err2 := strconv.Atoi(scanner.plain())
		if err != nil || err2 != nil || number < 0 || count < 0 {
			return nil, false, errPdf
		}
		for i := range count {
			scanner.space()
			offset, err := strconv.Atoi(scanner.plain())
			scanner.space()
			generation, err2 := strconv.Atoi(scanner.plain())
			scanner.space()
			kind := scanner.plain()
			if err != nil || err2 != nil || kind != "n" && kind != "f" {
				return nil, false, errPdf
			}
			if err := self.place(number+i, pdfPlace{offset: offset, generation: generation, isFree: kind == "f"}); err != nil {
				return nil, false, err
			}
		}
	}
}

func (self *pdfObjects) readStreamTable(stream *pdfStream) error {
	data, err := self.unpack(stream)
	if err != nil {
		return err
	}
	widths, _ := stream.dict.get("W").(pdfArray)
	sizes := []int{}
	all := 0
	for _, one := range widths {
		size, ok := pdfInt(one)
		if !ok || size < 0 || size > 8 {
			return errPdf
		}
		sizes = append(sizes, size)
		all += size
	}
	if len(sizes) != 3 || all == 0 {
		return errPdf
	}
	index, isArray := stream.dict.get("Index").(pdfArray)
	if !isArray {
		index = pdfArray{pdfNumber("0"), stream.dict.get("Size")}
	}
	for i := 0; i+1 < len(index); i += 2 {
		number, ok := pdfInt(index[i])
		count, ok2 := pdfInt(index[i+1])
		if !ok || !ok2 || count < 0 {
			return errPdf
		}
		for j := range count {
			if len(data) < all {
				return nil
			}
			fields := [3]int{1, 0, 0}
			at := 0
			for k, size := range sizes {
				if size > 0 {
					fields[k] = 0
				}
				for _, one := range data[at : at+size] {
					fields[k] = fields[k]<<8 | int(one)
				}
				at += size
			}
			data = data[all:]
			held := pdfPlace{isFree: true}
			switch fields[0] {
			case 1:
				held = pdfPlace{offset: fields[1], generation: fields[2]}
				if fields[1] < 0 || fields[2] < 0 {
					return errPdf
				}
			case 2:
				held = pdfPlace{stream: fields[1], index: fields[2]}
				// eight bytes can make a number below 0
				if fields[1] <= 0 || fields[2] < 0 {
					return errPdf
				}
			}
			if err := self.place(number+j, held); err != nil {
				return err
			}
		}
	}
	return nil
}

// The object that stands at a place in the file. number -1 takes any.
func (self *pdfObjects) readObject(at int, number int) (any, int, error) {
	if at < 0 || at >= len(self.data) {
		return nil, 0, errPdf
	}
	scanner := &pdfScanner{data: self.data, at: at, hasRefs: true}
	scanner.space()
	held, err := strconv.Atoi(scanner.plain())
	scanner.space()
	generation, err2 := strconv.Atoi(scanner.plain())
	scanner.space()
	if err != nil || err2 != nil || scanner.plain() != "obj" || number >= 0 && held != number {
		return nil, 0, errPdf
	}
	value, err := scanner.value(0)
	if err != nil {
		return nil, 0, err
	}
	dict, isDict := value.(pdfDict)
	scanner.space()
	if !isDict || !bytes.HasPrefix(self.data[scanner.at:], []byte("stream")) {
		return value, generation, nil
	}
	scanner.at += len("stream")
	if scanner.at < len(self.data) && self.data[scanner.at] == '\r' {
		scanner.at += 1
	}
	if scanner.at < len(self.data) && self.data[scanner.at] == '\n' {
		scanner.at += 1
	}
	size, ok := pdfInt(self.resolve(dict.get("Length")))
	if !ok || size < 0 || size > len(self.data)-scanner.at {
		// a wrong length: up to where it says that it ends
		if size = bytes.Index(self.data[scanner.at:], []byte("endstream")); size < 0 {
			return nil, 0, errPdf
		}
	}
	return &pdfStream{dict: dict, data: self.data[scanner.at : scanner.at+size]}, generation, nil
}

// What a value leads to, nil for something that isn't there or can't be read.
func (self *pdfObjects) resolve(value any) any {
	for range 32 {
		ref, isRef := value.(pdfRef)
		if !isRef {
			return value
		}
		value = self.object(ref.number)
	}
	return nil
}

func (self *pdfObjects) object(number int) any {
	if held, ok := self.held[number]; ok {
		return held
	}
	place, ok := self.places[number]
	if !ok || place.isFree || self.reading[number] {
		return nil
	}
	self.reading[number] = true
	defer delete(self.reading, number)
	var value any
	if place.stream == 0 {
		value, _, _ = self.readObject(place.offset, number)
	} else if packed := self.packed(place.stream); packed != nil && place.index >= 0 && place.index < len(packed.numbers) && packed.numbers[place.index] == number {
		scanner := &pdfScanner{data: packed.data, at: packed.starts[place.index], hasRefs: true}
		value, _ = scanner.value(0)
	}
	self.held[number] = value
	return value
}

func (self *pdfObjects) packed(number int) *pdfPacked {
	if held, ok := self.streams[number]; ok {
		return held
	}
	self.streams[number] = nil
	if place := self.places[number]; place.stream != 0 {
		return nil
	}
	stream, isStream := self.object(number).(*pdfStream)
	if !isStream {
		return nil
	}
	data, err := self.unpack(stream)
	first, ok := pdfInt(self.resolve(stream.dict.get("First")))
	count, ok2 := pdfInt(self.resolve(stream.dict.get("N")))
	if err != nil || !ok || !ok2 || first < 0 || first > len(data) || count < 0 {
		return nil
	}
	packed := &pdfPacked{data: data}
	scanner := &pdfScanner{data: data[:first]}
	for range min(count, first) {
		scanner.space()
		held, err := strconv.Atoi(scanner.plain())
		scanner.space()
		start, err2 := strconv.Atoi(scanner.plain())
		if err != nil || err2 != nil || start < 0 || start > len(data)-first {
			break
		}
		packed.numbers = append(packed.numbers, held)
		packed.starts = append(packed.starts, first+start)
	}
	self.streams[number] = packed
	return packed
}

func (self *pdfObjects) dict(value any) pdfDict {
	switch held := self.resolve(value).(type) {
	case pdfDict:
		return held
	case *pdfStream:
		return held.dict
	}
	return nil
}

func (self *pdfObjects) array(value any) pdfArray {
	held, _ := self.resolve(value).(pdfArray)
	return held
}

// The bytes of a stream that isn't packed or by zlib, the only two kinds that hold what is needed here.
func (self *pdfObjects) unpack(stream *pdfStream) ([]byte, error) {
	filters := self.array(stream.dict.get("Filter"))
	if name, isName := self.resolve(stream.dict.get("Filter")).(pdfName); isName {
		filters = pdfArray{name}
	}
	if len(filters) == 0 {
		return stream.data, nil
	}
	if held, _ := self.resolve(filters[0]).(pdfName); len(filters) > 1 || held != "FlateDecode" && held != "Fl" {
		return nil, errPdf
	}
	reader, err := zlib.NewReader(bytes.NewReader(stream.data))
	if err != nil {
		return nil, errPdf
	}
	defer reader.Close()
	most := min(self.limits.PartByteCount, self.limits.TotalByteCount-self.byteCount)
	data, err := io.ReadAll(io.LimitReader(reader, most+1))
	if int64(len(data)) > most {
		return nil, openError(ReadOnlyTooLarge)
	}
	self.byteCount += int64(len(data))
	if err != nil && len(data) == 0 {
		return nil, errPdf
	}
	parms := self.dict(stream.dict.get("DecodeParms"))
	if held := self.array(stream.dict.get("DecodeParms")); len(held) == 1 {
		parms = self.dict(held[0])
	}
	if kind, _ := pdfInt(self.resolve(parms.get("Predictor"))); kind >= 10 {
		return withoutPredictor(data, parms, self)
	} else if kind == 2 {
		return nil, errPdf
	}
	return data, nil
}

// Undoes what PNG does to each line before it packs.
func withoutPredictor(data []byte, parms pdfDict, objects *pdfObjects) ([]byte, error) {
	number := func(name pdfName, usual int) int {
		if held, ok := pdfInt(objects.resolve(parms.get(name))); ok {
			return held
		}
		return usual
	}
	columns, colors, bits := number("Columns", 1), number("Colors", 1), number("BitsPerComponent", 8)
	if columns < 1 || columns > 1<<20 || colors < 1 || colors > 32 || bits < 1 || bits > 16 {
		return nil, errPdf
	}
	size, step := (columns*colors*bits+7)/8, max(colors*bits/8, 1)
	out := make([]byte, 0, len(data))
	before := make([]byte, size)
	for len(data) > 1 {
		kind := data[0]
		line := slices.Clone(data[1:min(1+size, len(data))])
		data = data[1+len(line):]
		for i := range line {
			left, corner := 0, 0
			if i >= step {
				left, corner = int(line[i-step]), int(before[i-step])
			}
			up := int(before[i])
			switch kind {
			case 1:
				line[i] += byte(left)
			case 2:
				line[i] += byte(up)
			case 3:
				line[i] += byte((left + up) / 2)
			case 4:
				guess := left + up - corner
				one, two, three := absInt(guess-left), absInt(guess-up), absInt(guess-corner)
				switch {
				case one <= two && one <= three:
					line[i] += byte(left)
				case two <= three:
					line[i] += byte(up)
				default:
					line[i] += byte(corner)
				}
			}
		}
		out = append(out, line...)
		if len(line) == size {
			before = line
		}
	}
	return out, nil
}

func absInt(one int) int { return max(one, -one) }

// The file with objects written behind it, and a table that leads to them.
func (self *pdfObjects) written(changed map[int]any) []byte {
	if len(changed) == 0 {
		return self.data
	}
	numbers := []int{}
	for number := range changed {
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)
	out := bytes.NewBuffer(make([]byte, 0, len(self.data)+4096))
	out.Write(self.data)
	if last := self.data[len(self.data)-1]; last != '\n' && last != '\r' {
		out.WriteByte('\n')
	}
	places := map[int]pdfPlace{}
	generation := func(number int) int {
		if place := self.places[number]; place.stream == 0 && !place.isFree {
			return place.generation
		}
		return 0
	}
	for _, number := range numbers {
		places[number] = pdfPlace{offset: out.Len(), generation: generation(number)}
		fmt.Fprintf(out, "%d %d obj\n", number, generation(number))
		out.Write(appendPdf(nil, changed[number]))
		out.WriteString("\nendobj\n")
	}
	size := max(self.nextNumber(), numbers[len(numbers)-1]+1)
	trailer := pdfDict{}
	for _, name := range []pdfName{"Root", "Info", "ID"} {
		if value := self.trailer.get(name); value != nil {
			trailer = append(trailer, pdfEntry{name: name, value: value})
		}
	}
	trailer = append(trailer, pdfEntry{name: "Prev", value: self.lastXref})
	start := out.Len()
	if self.isStream {
		places[size] = pdfPlace{offset: start}
		numbers = append(numbers, size)
		index, table := pdfArray{}, []byte{}
		for i, number := range numbers {
			if i == 0 || number != numbers[i-1]+1 {
				index = append(index, number, 0)
			}
			index[len(index)-1] = index[len(index)-1].(int) + 1
			offset := places[number].offset
			table = append(table, 1, byte(offset>>32), byte(offset>>24), byte(offset>>16), byte(offset>>8), byte(offset), byte(places[number].generation>>8), byte(places[number].generation))
		}
		dict := append(pdfDict{{name: "Type", value: pdfName("XRef")}, {name: "Size", value: size + 1}, {name: "W", value: pdfArray{1, 5, 2}}, {name: "Index", value: index}}, trailer...)
		fmt.Fprintf(out, "%d 0 obj\n", size)
		out.Write(appendPdf(nil, &pdfStream{dict: dict, data: table}))
		out.WriteString("\nendobj\n")
	} else {
		// some readers take a table that doesn't begin with object 0 for one whose numbers are wrong
		out.WriteString("xref\n0 1\n0000000000 65535 f\r\n")
		for i := 0; i < len(numbers); {
			end := i + 1
			for end < len(numbers) && numbers[end] == numbers[end-1]+1 {
				end += 1
			}
			fmt.Fprintf(out, "%d %d\n", numbers[i], end-i)
			for _, number := range numbers[i:end] {
				fmt.Fprintf(out, "%010d %05d n\r\n", places[number].offset, places[number].generation)
			}
			i = end
		}
		out.WriteString("trailer\n")
		out.Write(appendPdf(nil, append(pdfDict{{name: "Size", value: size}}, trailer...)))
		out.WriteByte('\n')
	}
	fmt.Fprintf(out, "startxref\n%d\n%%%%EOF\n", start)
	return out.Bytes()
}

// A number that no object of the file has.
func (self *pdfObjects) nextNumber() int {
	next, _ := pdfInt(self.trailer.get("Size"))
	for number := range self.places {
		next = max(next, number+1)
	}
	return max(next, 1)
}

// text in the letters of WinAnsi, the ones that the form's font has. Not ok where a letter isn't among them.
func winAnsi(text string) (out []byte, ok bool) {
	for at, letter := range text {
		switch {
		case letter == '\n', letter >= ' ' && letter <= '~', letter >= 0xa0 && letter <= 0xff:
			out = append(out, byte(letter))
		case letter == '\t':
			out = append(out, ' ')
		case letter == utf8.RuneError && !utf8.ValidString(text[at:min(at+3, len(text))]):
			return nil, false
		default:
			place := slices.Index(winAnsiMore[:], letter)
			if place < 0 || letter == 0 {
				return nil, false
			}
			out = append(out, byte(0x80+place))
		}
	}
	return out, true
}

var winAnsiMore = [32]rune{'€', 0, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', 0, 'Ž', 0, 0, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', 0, 'ž', 'Ÿ'}

// How wide Helvetica's letters are, in thousandths of their size, from the space on.
var helvetica = [224]int{278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 350,
	556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
	278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
	667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
	556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500}

// How wide a line is, letters of size 1.
func helveticaWidth(line []byte) float64 {
	width := 0
	for _, one := range line {
		if one >= ' ' {
			width += helvetica[one-' ']
		}
	}
	return float64(width) / 1000
}
