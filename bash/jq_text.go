package bash

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A mistake in a JSON text, in jq's words.
type jsonMistake struct {
	text string
	// Where in the value it is, for --stream-errors.
	path []any
}

func (self *jsonMistake) Error() string { return self.text }

// One open array or object of a text that is read.
type jsonFrame struct {
	object map[string]any
	names  []string
	array  []any
	// An object's name that waits for its value.
	name    string
	named   bool
	hasName bool
	// How many values it has so far, for the forms of --stream.
	count int
}

// Reads JSON texts a piece at a time, as jq does: what it takes, and where it says that a text is wrong.
type jsonReader struct {
	order *jsonOrder
	// Values come as the events of --stream, or are separate by a record sign.
	streams, isSequence bool
	most                int64

	stack []*jsonFrame
	// The value that was read last and hasn't its place yet.
	next    any
	hasNext bool
	token   []byte
	// Between quotes, and right after a backslash there.
	inString, escaped bool
	line, column      int
	// Values that are whole, and with --stream the events.
	ready []any
	// After a mistake in a sequence, nothing counts up to the next record.
	waits   bool
	begun   bool
	size    int64
	isBlank bool
}

func newJsonReader(order *jsonOrder, most int64) *jsonReader {
	return &jsonReader{order: order, most: most, line: 1, isBlank: true}
}

func (self *jsonReader) reset() {
	self.stack, self.next, self.hasNext, self.token, self.inString, self.escaped, self.size = nil, nil, false, nil, false, false, 0
}

func (self *jsonReader) top() *jsonFrame {
	if len(self.stack) == 0 {
		return nil
	}
	return self.stack[len(self.stack)-1]
}

// Where the value is that comes next, for --stream.
func (self *jsonReader) path() []any {
	path := []any{}
	for _, frame := range self.stack {
		if frame.object != nil {
			path = append(path, frame.name)
		} else {
			path = append(path, frame.count)
		}
	}
	return path
}

func (self *jsonReader) event(values ...any) { self.ready = append(self.ready, values) }

func (self *jsonReader) value(value any) string {
	if self.hasNext {
		return "Expected separator between values"
	}
	self.next, self.hasNext = value, true
	return ""
}

// Puts the value that was read last where it belongs.
func (self *jsonReader) put(frame *jsonFrame) {
	if self.streams {
		_, isOpen := self.next.(*jsonFrame)
		if !isOpen {
			self.event(self.path(), self.next)
		}
		if frame.count += 1; frame.object != nil {
			frame.named = false
		}
	} else if frame.object != nil {
		if _, ok := frame.object[frame.name]; !ok {
			frame.names = append(frame.names, frame.name)
		}
		frame.object[frame.name] = self.next
		frame.count += 1
		frame.named = false
	} else {
		frame.array = append(frame.array, self.next)
		frame.count += 1
	}
	self.next, self.hasNext = nil, false
}

// Ends the innermost array or object.
func (self *jsonReader) close(frame *jsonFrame) {
	self.stack = self.stack[:len(self.stack)-1]
	var value any = frame.array
	if frame.object != nil {
		value = frame.object
		self.order.keep(frame.object, frame.names)
	}
	if self.streams {
		if frame.count == 0 {
			// an empty one is a value like others
			self.next, self.hasNext = value, true
			return
		}
		last := self.path()
		if frame.object != nil {
			last = append(last, frame.name)
		} else {
			last = append(last, frame.count-1)
		}
		self.event(last)
		value = frame
	}
	self.next, self.hasNext = value, true
}

func (self *jsonReader) sign(c byte) string {
	frame := self.top()
	switch c {
	case '[', '{':
		const deepest = 10000
		switch {
		case deepest <= len(self.stack):
			return "Exceeds depth limit for parsing"
		case self.hasNext:
			return "Expected separator between values"
		}
		open := &jsonFrame{array: []any{}}
		if c == '{' {
			open = &jsonFrame{object: map[string]any{}}
		}
		self.stack = append(self.stack, open)
	case ':':
		name, isText := self.next.(string)
		switch {
		case !self.hasNext:
			return "Expected string key before ':'"
		case frame == nil || frame.object == nil || frame.named:
			return "':' not as part of an object"
		case !isText:
			return "Object keys must be strings"
		}
		if frame.name, frame.named, self.next, self.hasNext = name, true, nil, false; self.streams {
			self.order.add([]string{name})
		}
	case ',':
		switch {
		case !self.hasNext:
			return "Expected value before ','"
		case frame == nil:
			return "',' not as part of an object or array"
		case frame.object != nil && !frame.named:
			return "Objects must consist of key:value pairs"
		}
		self.put(frame)
	case ']':
		switch {
		case frame == nil || frame.object != nil:
			return "Unmatched ']'"
		case self.hasNext:
			self.put(frame)
		case 0 < frame.count:
			return "Expected another array element"
		}
		self.close(frame)
	case '}':
		switch {
		case frame == nil || frame.object == nil:
			return "Unmatched '}'"
		case self.hasNext && !frame.named:
			return "Objects must consist of key:value pairs"
		case self.hasNext:
			self.put(frame)
		case frame.named:
			return "Unmatched '}'"
		case 0 < frame.count:
			return "Expected another key-value pair"
		}
		self.close(frame)
	}
	return ""
}

// Reads a word that stands without quotes.
func (self *jsonReader) word() string {
	if len(self.token) == 0 {
		return ""
	}
	word := string(self.token)
	self.token = self.token[:0]
	switch word[0] {
	case 't':
		if word == "true" {
			return self.value(true)
		}
		return "Invalid literal"
	case 'f':
		if word == "false" {
			return self.value(false)
		}
		return "Invalid literal"
	case 'n':
		switch word {
		case "null":
			return self.value(nil)
		case "nan":
			return self.value(math.NaN())
		}
		return "Invalid literal"
	}
	number, ok := jsonNumberOf(word)
	if !ok {
		return "Invalid numeric literal"
	}
	return self.value(number)
}

// A number as jq reads one, which takes more than JSON does: +1, 01, .5 and Infinity.
func jsonNumberOf(word string) (any, bool) {
	if json.Valid([]byte(word)) {
		return json.Number(word), true
	}
	plain := strings.TrimLeft(word, "+-")
	if 1 < len(word)-len(plain) || plain == "" {
		return nil, false
	}
	switch strings.ToLower(plain) {
	case "nan":
		return math.NaN(), true
	case "infinity", "inf":
		if word[0] == '-' {
			return math.Inf(-1), true
		}
		return math.Inf(1), true
	}
	if strings.Trim(plain, "0123456789.eE+-") != "" {
		return nil, false
	}
	value, err := strconv.ParseFloat(word, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, false
	}
	return value, true
}

// Reads what stood between quotes.
func (self *jsonReader) text() string {
	raw := self.token
	self.token = self.token[:0]
	if bytes.IndexByte(raw, '\\') < 0 {
		for _, c := range raw {
			if c < ' ' {
				return "Invalid string: control characters from U+0000 through U+001F must be escaped"
			}
		}
		return self.value(strings.ToValidUTF8(string(raw), "\ufffd"))
	}
	out := make([]byte, 0, len(raw))
	unit := func(at int) (rune, bool) {
		if len(raw) < at+4 {
			return 0, false
		}
		value, err := strconv.ParseUint(string(raw[at:at+4]), 16, 32)
		return rune(value), err == nil
	}
	for at := 0; at < len(raw); at++ {
		c := raw[at]
		if c != '\\' {
			if c < ' ' {
				return "Invalid string: control characters from U+0000 through U+001F must be escaped"
			}
			out = append(out, c)
			continue
		}
		if at += 1; at == len(raw) {
			return "Expected escape character at end of string"
		}
		if found := strings.IndexByte(`\"/bfnrt`, raw[at]); 0 <= found {
			out = append(out, "\\\"/\b\f\n\r\t"[found])
			continue
		}
		if raw[at] != 'u' {
			return "Invalid escape"
		}
		code, ok := unit(at + 1)
		if !ok {
			return "Invalid \\uXXXX escape"
		}
		at += 4
		if 0xd800 <= code && code < 0xdc00 {
			second, ok := rune(0), false
			if at+2 < len(raw) && raw[at+1] == '\\' && raw[at+2] == 'u' {
				second, ok = unit(at + 3)
			}
			if !ok || second < 0xdc00 || 0xdfff < second {
				return "Invalid \\uXXXX\\uXXXX surrogate pair escape"
			}
			code = 0x10000 + (code-0xd800)<<10 + (second - 0xdc00)
			at += 6
		} else if 0xdc00 <= code && code < 0xe000 {
			code = utf8.RuneError
		}
		out = utf8.AppendRune(out, code)
	}
	return self.value(strings.ToValidUTF8(string(out), "\ufffd"))
}

// Hands on a value that is whole.
func (self *jsonReader) finish() {
	if len(self.stack) != 0 || !self.hasNext {
		return
	}
	if self.streams {
		if _, isOpen := self.next.(*jsonFrame); !isOpen {
			self.event([]any{}, self.next)
		}
	} else {
		self.ready = append(self.ready, self.next)
	}
	self.next, self.hasNext, self.size = nil, false, 0
}

func (self *jsonReader) scan(c byte) string {
	if self.column += 1; c == '\n' {
		self.line, self.column = self.line+1, 0
	}
	if self.size += 1; self.most < self.size {
		return "A value is " + errHoldLimit.Error()
	}
	if c == 0x1e && self.isSequence {
		if self.inString || 0 < len(self.stack) {
			self.reset()
			return "Truncated value"
		}
		number := !self.isBlank && 0 < len(self.token)
		if said := self.word(); said != "" {
			return said
		}
		if number {
			if _, isNumber := self.next.(json.Number); isNumber {
				self.reset()
				return "Potentially truncated top-level numeric value"
			}
		}
		self.finish()
		return ""
	}
	if self.inString {
		if c == '"' && !self.escaped {
			self.inString = false
			said := self.text()
			if said == "" {
				self.finish()
			}
			return said
		}
		self.escaped = c == '\\' && !self.escaped
		self.token = append(self.token, c)
		return ""
	}
	self.isBlank = c == ' ' || c == '\t' || c == '\r' || c == '\n'
	switch {
	case self.isBlank:
		if len(self.token) == 0 {
			return ""
		}
		if said := self.word(); said != "" {
			return said
		}
	case strings.IndexByte("[{:,]}", c) >= 0:
		if said := self.word(); said != "" {
			return said
		}
		// a number right before a bracket is whole
		self.finish()
		if said := self.sign(c); said != "" {
			return said
		}
	case c == '"':
		if said := self.word(); said != "" {
			return said
		}
		self.finish()
		self.inString = true
		return ""
	default:
		self.token = append(self.token, c)
		return ""
	}
	self.finish()
	return ""
}

// Reads a piece of the texts, up to the first mistake in it.
func (self *jsonReader) feed(piece []byte) error {
	if !self.begun && 0 < len(piece) {
		self.begun = true
		piece = bytes.TrimPrefix(piece, []byte("\xef\xbb\xbf"))
	}
	for _, c := range piece {
		if self.waits {
			if self.scanWaiting(c); self.waits {
				continue
			}
		}
		if said := self.scan(c); said != "" {
			if self.isSequence {
				mistake := &jsonMistake{text: fmt.Sprintf("%s at line %d, column %d", said, self.line, self.column)}
				if c != 0x1e {
					mistake.text += " (need RS to resync)"
					self.waits = true
				}
				self.reset()
				self.ready = append(self.ready, mistake)
				continue
			}
			path := self.path()
			self.reset()
			return &jsonMistake{text: fmt.Sprintf("%s at line %d, column %d", said, self.line, self.column), path: path}
		}
	}
	return nil
}

func (self *jsonReader) scanWaiting(c byte) {
	if self.column += 1; c == '\n' {
		self.line, self.column = self.line+1, 0
	}
	if c == 0x1e {
		self.waits = false
	}
}

// Ends the texts, whose last may not be whole.
func (self *jsonReader) end() error {
	fail := func(said string) error {
		self.reset()
		return &jsonMistake{text: fmt.Sprintf("%s at EOF at line %d, column %d", said, self.line, self.column)}
	}
	switch {
	case self.waits:
		return fail("Unfinished abandoned text")
	case self.inString:
		return fail("Unfinished string")
	}
	isNumber := 0 < len(self.token) && self.isSequence
	if said := self.word(); said != "" {
		return fail(said)
	}
	if 0 < len(self.stack) {
		return fail("Unfinished JSON term")
	}
	if _, ok := self.next.(json.Number); isNumber && ok {
		return fail("Potentially truncated top-level numeric value")
	}
	self.finish()
	return nil
}

// Reads one text whole, as fromjson and --argjson do.
func (self *jsonOrder) parse(text string, most int64) (any, error) {
	reader := newJsonReader(self, most)
	err := reader.feed([]byte(text))
	if err == nil {
		err = reader.end()
	}
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w (while parsing '%s')", err, text)
	case 1 < len(reader.ready):
		return nil, fmt.Errorf("Unexpected extra JSON values (while parsing '%s')", text)
	case len(reader.ready) == 0:
		return nil, nil
	}
	return reader.ready[0], nil
}

// The order of an object's names, which gojq doesn't keep, and which jq prints them in. An object that was read or made
// here is known by itself. One that gojq made of another keeps the order of the names that came together, and else goes by
// where each was first seen.
type jsonOrder struct {
	known    map[uintptr]jsonNames
	setNames map[string][]string
	ranks    map[string]int
	// Lists of names that came lately, one of which the next object is likely to have.
	recent [8][]string
	turn   int
}

type jsonNames struct {
	// Held, so that no other object gets its place in memory.
	object map[string]any
	names  []string
}

func newJsonOrder() *jsonOrder {
	return &jsonOrder{known: map[uintptr]jsonNames{}, setNames: map[string][]string{}, ranks: map[string]int{}}
}

func (self *jsonOrder) keep(object map[string]any, names []string) {
	const most = 1024 * 1024
	if len(self.known) == most {
		clear(self.known)
	}
	isNew := true
	for _, known := range self.recent {
		if known != nil && slices.Equal(names, known) {
			names, isNew = known, false
			break
		}
	}
	if isNew {
		self.add(names)
		self.recent[self.turn] = names
		self.turn = (self.turn + 1) % len(self.recent)
	}
	self.known[reflect.ValueOf(object).Pointer()] = jsonNames{object: object, names: names}
}

// Forgets the objects of an input that is done with.
func (self *jsonOrder) forget() { clear(self.known) }

func (self *jsonOrder) add(names []string) {
	for _, name := range names {
		if _, ok := self.ranks[name]; !ok {
			self.ranks[name] = len(self.ranks)
		}
	}
	self.setNames[nameSet(names)] = names
}

func nameSet(names []string) string {
	return strings.Join(slices.Sorted(slices.Values(names)), "\x00")
}

func (self *jsonOrder) of(value map[string]any) []string {
	if known, ok := self.known[reflect.ValueOf(value).Pointer()]; ok && len(known.names) == len(value) {
		return known.names
	}
	names := slices.Collect(maps.Keys(value))
	if kept := self.setNames[nameSet(names)]; kept != nil {
		return kept
	}
	rank := func(name string) int {
		if rank, ok := self.ranks[name]; ok {
			return rank
		}
		return math.MaxInt
	}
	slices.SortFunc(names, func(a string, b string) int {
		if x, y := rank(a), rank(b); x != y {
			if x < y {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	return names
}

// A copy of an object with more names after its own.
func (self *jsonOrder) merged(x map[string]any, y map[string]any, join func(x any, y any) any) map[string]any {
	out, names := maps.Clone(x), slices.Clone(self.of(x))
	if out == nil {
		out = map[string]any{}
	}
	for _, name := range self.of(y) {
		if old, ok := out[name]; !ok {
			names = append(names, name)
			out[name] = y[name]
		} else {
			out[name] = join(old, y[name])
		}
	}
	self.keep(out, names)
	return out
}

// How a part looks in color, by its kind, as JQ_COLORS can set it.
type jsonColors struct {
	null, no, yes, number, text, array, object, name string
}

func newJsonColors(set string) *jsonColors {
	colors := &jsonColors{null: "0;90", no: "0;39", yes: "0;39", number: "0;39", text: "0;32", array: "1;39", object: "1;39", name: "1;34"}
	if strings.Trim(set, "0123456789;:") == "" && set != "" {
		places := []*string{&colors.null, &colors.no, &colors.yes, &colors.number, &colors.text, &colors.array, &colors.object, &colors.name}
		for i, color := range strings.Split(set, ":") {
			if i < len(places) {
				*places[i] = color
			}
		}
	}
	return colors
}

// How jq writes a value.
type jsonWriter struct {
	order  *jsonOrder
	sorted bool
	ascii  bool
	// One level's step, "" for one line.
	step string
	// nil for none.
	colors *jsonColors
}

// A value on one line, as tojson and a message have it.
func (self *jsonOrder) text(value any) string {
	out := &bytes.Buffer{}
	(&jsonWriter{order: self}).write(out, value, 0)
	return out.String()
}

func (self *jsonWriter) write(out *bytes.Buffer, value any, depth int) {
	line := func(depth int) {
		if self.step != "" {
			out.WriteByte('\n')
			for range depth {
				out.WriteString(self.step)
			}
		}
	}
	color, plain := func(string) {}, func() {}
	colors := self.colors
	if colors == nil {
		colors = &jsonColors{}
	} else {
		color = func(color string) { out.WriteString("\x1b[" + color + "m") }
		plain = func() { out.WriteString("\x1b[0m") }
	}
	switch value := value.(type) {
	case map[string]any:
		color(colors.object)
		defer plain()
		if len(value) == 0 {
			out.WriteString("{}")
			return
		}
		names := self.order.of(value)
		if self.sorted {
			names = slices.Sorted(maps.Keys(value))
		}
		out.WriteByte('{')
		for i, name := range names {
			if 0 < i {
				color(colors.object)
				out.WriteByte(',')
			}
			line(depth + 1)
			plain()
			color(colors.name)
			self.quote(out, name)
			plain()
			color(colors.object)
			if out.WriteByte(':'); self.step != "" {
				out.WriteByte(' ')
			}
			plain()
			self.write(out, value[name], depth+1)
		}
		color(colors.object)
		line(depth)
		color(colors.object)
		out.WriteByte('}')
	case []any:
		color(colors.array)
		defer plain()
		if len(value) == 0 {
			out.WriteString("[]")
			return
		}
		out.WriteByte('[')
		for i, member := range value {
			if 0 < i {
				color(colors.array)
				out.WriteByte(',')
			}
			line(depth + 1)
			self.write(out, member, depth+1)
		}
		color(colors.array)
		line(depth)
		color(colors.array)
		out.WriteByte(']')
	case string:
		color(colors.text)
		self.quote(out, value)
		plain()
	case bool:
		if value {
			color(colors.yes)
		} else {
			color(colors.no)
		}
		out.WriteString(strconv.FormatBool(value))
		plain()
	default:
		text := jsonNumberText(value)
		if text == "null" {
			color(colors.null)
		} else {
			color(colors.number)
		}
		out.WriteString(text)
		plain()
	}
}

func (self *jsonWriter) quote(out *bytes.Buffer, text string) {
	out.WriteByte('"')
	for _, c := range text {
		switch {
		case c == '"' || c == '\\':
			out.WriteByte('\\')
			out.WriteRune(c)
		case c == '\n':
			out.WriteString(`\n`)
		case c == '\t':
			out.WriteString(`\t`)
		case c == '\r':
			out.WriteString(`\r`)
		case c == '\b':
			out.WriteString(`\b`)
		case c == '\f':
			out.WriteString(`\f`)
		case c < ' ' || c == 0x7f || self.ascii && 0x80 <= c && c < 0x10000:
			fmt.Fprintf(out, `\u%04x`, c)
		case self.ascii && 0x10000 <= c:
			c -= 0x10000
			fmt.Fprintf(out, `\u%04x\u%04x`, 0xd800+c>>10, 0xdc00+c&0x3ff)
		default:
			out.WriteRune(c)
		}
	}
	out.WriteByte('"')
}

// A number as jq writes it: one of the input as it came, with its exponent in one form, and one that was reckoned with 17
// digits.
func jsonNumberText(value any) string {
	const whole = 1 << 53
	switch value := value.(type) {
	case nil:
		return "null"
	case json.Number:
		return canonicalNumber(string(value))
	case int:
		// where an int has 32 bits, gojq has any larger number as a *big.Int, which below makes the same text
		if wide := int64(value); -whole <= wide && wide <= whole {
			return strconv.Itoa(value)
		}
		return doubleText(float64(value))
	case *big.Int:
		double, _ := new(big.Float).SetInt(value).Float64()
		return doubleText(double)
	case float64:
		return doubleText(value)
	}
	return fmt.Sprint(value)
}

func doubleText(value float64) string {
	switch {
	case math.IsNaN(value):
		return "null"
	case math.IsInf(value, 0):
		value = math.Copysign(math.MaxFloat64, value)
	case value == 0:
		if math.Signbit(value) {
			return "-0"
		}
		return "0"
	}
	text := strconv.FormatFloat(value, 'e', -1, 64)
	sign := ""
	if text[0] == '-' {
		sign, text = "-", text[1:]
	}
	mantissa, exponent, _ := strings.Cut(text, "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	power, _ := strconv.Atoi(exponent)
	point := power + 1
	const most = 15
	switch {
	case point <= -4 || len(digits)+most < point:
		if power < 0 {
			return fmt.Sprintf("%s%se-%02d", sign, mantissa, -power)
		}
		return fmt.Sprintf("%s%se+%02d", sign, mantissa, power)
	case point <= 0:
		return sign + "0." + strings.Repeat("0", -point) + digits
	case len(digits) <= point:
		return sign + digits + strings.Repeat("0", point-len(digits))
	}
	return sign + digits[:point] + "." + digits[point:]
}

// A number that a text has, as a decimal number is written: 1e3 is 1E+3, and 1.10 stays.
func canonicalNumber(text string) string {
	if strings.IndexAny(text, "eE") < 0 {
		return text
	}
	sign, plain := "", text
	if text[0] == '-' {
		sign, plain = "-", text[1:]
	}
	mantissa, power, _ := strings.Cut(strings.ToLower(plain), "e")
	exponent, err := strconv.ParseInt(power, 10, 64)
	if err != nil {
		return text
	}
	before, after, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(before+after, "0")
	if digits == "" {
		digits = "0"
	}
	exponent -= int64(len(after))
	adjusted := exponent + int64(len(digits)) - 1
	const least = -6
	if exponent <= 0 && least <= adjusted {
		if exponent == 0 {
			return sign + digits
		}
		places := int(-exponent)
		if missing := 1 + places - len(digits); 0 < missing {
			digits = strings.Repeat("0", missing) + digits
		}
		return sign + digits[:len(digits)-places] + "." + digits[len(digits)-places:]
	}
	if 1 < len(digits) {
		digits = digits[:1] + "." + digits[1:]
	}
	return fmt.Sprintf("%s%sE%+d", sign, digits, adjusted)
}
