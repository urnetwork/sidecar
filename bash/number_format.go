package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// numfmt: numbers with units, as people read them.

// How many bits a number has here, and how many digits it is sure to have because of them.
const (
	unitNumberBits   = 113
	unitNumberDigits = 33
)

const unitLetters = "KMGTPEZYRQ"

var errNumberSaid = errors.New("a wrong number, which has been said")

type unitFormat struct {
	call     *Call
	from, to string
	// what is done with a wrong number: abort, fail, warn or ignore
	invalid, round   string
	fromUnit, toUnit *big.Float
	before, after    string
	suffix           string
	// 0 for as wide as the field was, less than 0 for text on the left
	width, zeros int
	// -1 for as many as the number has
	precision int
	delimiter string
	hasMark   bool
	ranges    [][2]int
}

func unitNumber(value float64) *big.Float {
	return new(big.Float).SetPrec(unitNumberBits).SetFloat64(value)
}

func unitPower(base float64, count int) *big.Float {
	power := unitNumber(1)
	for range count {
		power.Mul(power, unitNumber(base))
	}
	return power
}

// Brings a number under the base, and says how often it was divided.
func scaleDown(value *big.Float, base float64) (*big.Float, int) {
	scaled, power := new(big.Float).Copy(value), 0
	for new(big.Float).Abs(scaled).Cmp(unitNumber(base)) >= 0 {
		scaled.Quo(scaled, unitNumber(base))
		power += 1
	}
	return scaled, power
}

// Rounds to a whole number, the way --round says.
func (self *unitFormat) rounded(value *big.Float) *big.Float {
	whole, accuracy := value.Int(nil)
	if accuracy == big.Exact {
		return value
	}
	step := int64(value.Sign())
	rest := new(big.Float).Sub(value, new(big.Float).SetInt(whole))
	isAway := map[string]bool{"up": 0 < step, "down": step < 0, "towards-zero": false, "nearest": rest.Abs(rest).Cmp(big.NewFloat(0.5)) >= 0}
	if away, ok := isAway[self.round]; ok && !away {
		step = 0
	}
	return new(big.Float).SetPrec(unitNumberBits).SetInt(whole.Add(whole, big.NewInt(step)))
}

func (self *unitFormat) roundedTo(value *big.Float, places int) *big.Float {
	power := unitPower(10, places)
	return new(big.Float).Quo(self.rounded(new(big.Float).Mul(value, power)), power)
}

func (self *unitFormat) fail(format string, values ...any) error {
	if self.invalid != "ignore" {
		self.call.Fail(format, values...)
	}
	return errNumberSaid
}

// Reads a number, and says how many digits it has after its point.
func (self *unitFormat) read(word string) (*big.Float, int, error) {
	quoted, text := quoteOperand(word), strings.TrimPrefix(word, "-")
	digits := func() string {
		end := 0
		for end < len(text) && '0' <= text[end] && text[end] <= '9' {
			end += 1
		}
		found := text[:end]
		text = text[end:]
		return found
	}
	whole, fraction := digits(), ""
	if whole == "" && !strings.HasPrefix(text, ".") {
		return nil, 0, self.fail("invalid number: %s", quoted)
	}
	if rest, ok := strings.CutPrefix(text, "."); ok {
		if text = rest; text == "" || text[0] < '0' || '9' < text[0] {
			return nil, 0, self.fail("invalid number: %s", quoted)
		}
		fraction = digits()
	}
	if unitNumberDigits < len(strings.TrimLeft(whole, "0")) || unitNumberDigits < len(strings.TrimLeft(fraction, "0")) {
		return nil, 0, self.fail("value too large to be converted: %s", quoted)
	}
	value, _, err := big.ParseFloat("0"+whole+"."+fraction+"0", 10, unitNumberBits, big.ToNearestEven)
	if err != nil {
		return nil, 0, self.fail("invalid number: %s", quoted)
	}
	places := len(fraction)
	if text != "" {
		unit := strings.TrimLeft(text, " \t")
		power := 0
		if unit != "" {
			power = strings.IndexByte(unitLetters, unit[0]) + 1
			if unit[0] == 'k' {
				power = 1
			}
		}
		if power == 0 {
			return nil, 0, self.fail("invalid suffix in input: %s", quoted)
		}
		if self.from == "none" {
			return nil, 0, self.fail("rejecting suffix in input: %s (consider using --from)", quoted)
		}
		base := map[string]float64{"iec": 1024, "iec-i": 1024, "si": 1000, "auto": 1000}[self.from]
		rest, hasLetter := strings.CutPrefix(unit[1:], "i")
		switch {
		case self.from == "auto" && hasLetter:
			base = 1024
		case self.from == "iec-i" && !hasLetter:
			return nil, 0, self.fail("missing 'i' suffix in input: %s (e.g Ki/Mi/Gi)", quoted)
		case self.from != "iec-i":
			rest = unit[1:]
		}
		if rest != "" {
			return nil, 0, self.fail("invalid suffix in input %s: %s", quoted, quoteOperand(rest))
		}
		value.Mul(value, unitPower(base, power))
		places = 0
	}
	if strings.HasPrefix(word, "-") {
		value.Neg(value)
	}
	return value, places, nil
}

// Writes a number with the unit that --to asks for.
func (self *unitFormat) write(value *big.Float, places int) (string, error) {
	if 0 <= self.precision {
		places = self.precision
	}
	_, digits := scaleDown(value, 10)
	short := func() string {
		shown, _ := value.Float64()
		return (&conversion{letter: 'g', precision: -1}).float(shown)
	}
	switch {
	case self.to == "none" && unitNumberDigits < digits+places && places != 0:
		return "", self.fail("value/precision too large to be printed: '%s/%d' (consider using --to)", short(), places)
	case self.to == "none" && unitNumberDigits < digits+places:
		return "", self.fail("value too large to be printed: '%s' (consider using --to)", short())
	case 32 < digits:
		return "", self.fail("value too large to be handled: '%s' (cannot handle values > 999Q)", short())
	}
	number := func(value *big.Float, places int) string {
		text := value.Text('f', places)
		sign := ""
		if rest, ok := strings.CutPrefix(text, "-"); ok {
			sign, text = "-", rest
		}
		return sign + strings.Repeat("0", max(0, self.zeros-len(sign)-len(text))) + text
	}
	if self.to == "none" {
		return number(self.roundedTo(value, places), places), nil
	}
	base := map[string]float64{"iec": 1024, "iec-i": 1024, "si": 1000}[self.to]
	scaled, power := scaleDown(value, base)
	size := func() *big.Float { return new(big.Float).Abs(scaled) }
	adjusted := 0
	if 0 <= self.precision {
		adjusted = min(3*power, self.precision)
	} else if size().Cmp(unitNumber(10)) < 0 {
		adjusted = 1
	}
	scaled = self.roundedTo(scaled, adjusted)
	if size().Cmp(unitNumber(base)) >= 0 {
		scaled.Quo(scaled, unitNumber(base))
		power += 1
	}
	shown := 0
	if 0 <= self.precision {
		shown = self.precision
	} else if scaled.Sign() != 0 && size().Cmp(unitNumber(10)) < 0 && 0 < power {
		shown = 1
	}
	text := number(scaled, shown)
	if 0 < power {
		letter := unitLetters[power-1 : power]
		if self.to == "si" && power == 1 {
			letter = "k"
		}
		text += letter
		if self.to == "iec-i" {
			text += "i"
		}
	}
	return text, nil
}

// Changes one field, which has the spaces before it, and answers it as it is with an error where it is no number.
func (self *unitFormat) field(field string, at int) (string, error) {
	if !inRanges(self.ranges, at) {
		return field, nil
	}
	text := field
	if self.suffix != "" && len(self.suffix) < len(text) {
		text = strings.TrimSuffix(text, self.suffix)
	}
	word := strings.TrimLeft(text, " \t")
	width := self.width
	if width == 0 && !self.hasMark && (len(word) < len(text) || 1 < at) {
		width = len(text)
	}
	value, places, err := self.read(word)
	if err != nil {
		return field, err
	}
	value.Quo(value.Mul(value, self.fromUnit), self.toUnit)
	out, err := self.write(value, places)
	if err != nil {
		return field, err
	}
	out += self.suffix
	if missing := strings.Repeat(" ", max(0, max(width, -width)-len(out))); width < 0 {
		out += missing
	} else {
		out = missing + out
	}
	return self.before + out + self.after, nil
}

// Splits a line at spaces, where every one but the first of a row belongs to the next field, or at the delimiter.
func (self *unitFormat) fields(line string) []string {
	if self.hasMark {
		if self.delimiter == "" {
			return []string{line}
		}
		return strings.Split(line, self.delimiter)
	}
	fields := []string{}
	for {
		start := len(line) - len(strings.TrimLeft(line, " \t\n"))
		end := strings.IndexAny(line[start:], " \t\n")
		if end < 0 {
			return append(fields, line)
		}
		fields, line = append(fields, line[:start+end]), line[start+end+1:]
	}
}

// Reads --format, as %10.2f with a text before and after it.
func (self *unitFormat) layout(text string) (isGrouped bool, status int) {
	quoted, at := quoteOperand(text), 0
	for ; at < len(text) && (text[at] != '%' || strings.HasPrefix(text[at+1:], "%")); at++ {
		if text[at] == '%' {
			at += 1
		}
		self.before += text[at : at+1]
	}
	if len(text) <= at {
		return false, self.call.Fail("format %s has no %% directive", quoted)
	}
	rest, isZero := text[at+1:], false
	for {
		trimmed := strings.TrimLeft(rest, " ")
		if strings.HasPrefix(trimmed, "'") {
			isGrouped, trimmed = true, trimmed[1:]
		} else if strings.HasPrefix(trimmed, "0") {
			isZero, trimmed = true, trimmed[1:]
		}
		if trimmed == rest {
			break
		}
		rest = trimmed
	}
	number := func() string {
		end := 0
		if end < len(rest) && (rest[end] == '-' || rest[end] == '+') && end+1 < len(rest) && '0' <= rest[end+1] && rest[end+1] <= '9' {
			end += 1
		}
		for end < len(rest) && '0' <= rest[end] && rest[end] <= '9' {
			end += 1
		}
		found := rest[:end]
		rest = rest[end:]
		return found
	}
	if width := number(); width != "" {
		value, err := strconv.Atoi(width)
		if most := self.call.Settings.LineByteCount; err != nil || value < -most || most < value {
			return false, self.call.Fail("invalid format %s (width overflow)", quoted)
		}
		if isZero && 0 < value {
			self.zeros = value
		} else if value != 0 {
			self.width = value
		}
	}
	if rest == "" {
		return false, self.call.Fail("format %s ends in %%", quoted)
	}
	if strings.HasPrefix(rest, ".") {
		rest = rest[1:]
		isBad := rest != "" && strings.IndexByte(" \t+-", rest[0]) >= 0
		value, err := strconv.Atoi("0" + strings.TrimLeft(number(), "+-"))
		if isBad || err != nil || self.call.Settings.LineByteCount < value {
			return false, self.call.Fail("invalid precision in format %s", quoted)
		}
		self.precision = value
	}
	if !strings.HasPrefix(rest, "f") {
		return false, self.call.Fail("invalid format %s, directive must be %%[0]['][-][N][.][N]f", quoted)
	}
	self.after = rest[1:]
	if strings.Contains(strings.ReplaceAll(self.after, "%%", ""), "%") {
		return false, self.call.Fail("format %s has too many %% directives", quoted)
	}
	return isGrouped, 0
}

// The size of --from-unit and --to-unit: a number, a letter of a thousand or Ki of 1024, or both.
func unitSize(text string) (*big.Float, bool) {
	digits := text[:len(text)-len(strings.TrimLeft(text, "0123456789"))]
	unit, base, count := text[len(digits):], 1000.0, unitNumber(1)
	if digits != "" {
		if _, ok := count.SetString(digits); !ok || count.Sign() == 0 {
			return nil, false
		}
	}
	if unit == "" {
		return count, digits != ""
	}
	if rest, ok := strings.CutSuffix(unit, "i"); ok {
		unit, base = rest, 1024
	}
	power := strings.Index(unitLetters, strings.ToUpper(unit)) + 1
	if len(unit) != 1 || power == 0 {
		return nil, false
	}
	return count.Mul(count, unitPower(base, power)), true
}

// What is wrong with a list of fields.
func fieldTrouble(text string) string {
	for _, part := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || c == ' ' }) {
		first, last, _ := strings.Cut(part, "-")
		from, fromErr := strconv.Atoi(first)
		to, toErr := strconv.Atoi(last)
		switch {
		case first != "" && fromErr != nil || last != "" && toErr != nil:
			return "invalid field value " + quoteOperand(part)
		case first != "" && from == 0 || last != "" && to == 0:
			return "fields are numbered from 1"
		case last != "" && to < from:
			return "invalid decreasing range"
		}
	}
	return "invalid field value " + quoteOperand(text)
}

var unitScales = [][]string{{"none"}, {"auto"}, {"si"}, {"iec"}, {"iec-i"}}

func numberFormat(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "d:z", long: map[string]string{"delimiter=": "d", "field=": "field", "format=": "format", "from=": "from", "from-unit=": "from-unit",
		"to=": "to", "to-unit=": "to-unit", "grouping": "grouping", "header?": "header", "invalid=": "invalid", "padding=": "padding", "round=": "round", "suffix=": "suffix", "zero-terminated": "z", "debug": "debug"}})
	if parsed == nil {
		return status
	}
	form := &unitFormat{call: call, from: "none", to: "none", invalid: "abort", round: "from-zero", fromUnit: unitNumber(1), toUnit: unitNumber(1), precision: -1, ranges: [][2]int{{1, 1}},
		suffix: parsed.value("suffix", "")}
	header, end, hasField := 0, byte('\n'), false
	for _, given := range parsed.given {
		var ok bool
		var err error
		quoted := quoteOperand(given.value)
		switch given.name {
		case "from":
			form.from, ok = call.matchArgument("--from", given.value, unitScales)
		case "to":
			form.to, ok = call.matchArgument("--to", given.value, slices.Concat(unitScales[:1], unitScales[2:]))
		case "round":
			form.round, ok = call.matchArgument("--round", given.value, [][]string{{"up"}, {"down"}, {"from-zero"}, {"towards-zero"}, {"nearest"}})
		case "invalid":
			form.invalid, ok = call.matchArgument("--invalid", given.value, [][]string{{"abort"}, {"fail"}, {"warn"}, {"ignore"}})
		case "from-unit", "to-unit":
			size, isSize := unitSize(given.value)
			if !isSize {
				return call.Fail("invalid unit size: %s", quoted)
			}
			if ok = true; given.name == "from-unit" {
				form.fromUnit = size
			} else {
				form.toUnit = size
			}
		case "padding":
			form.width, err = strconv.Atoi(given.value)
			if most := call.Settings.LineByteCount; err != nil || form.width == 0 || form.width < -most || most < form.width {
				return call.Fail("invalid padding value %s", quoted)
			}
			ok = true
		case "field":
			if hasField {
				return call.Fail("multiple field specifications")
			}
			hasField = true
			if given.value == "-" {
				given.value = "1-"
			}
			if form.ranges, err = parseRanges(given.value); err != nil {
				return call.Fail("%s", fieldTrouble(given.value))
			}
			ok = true
		case "d":
			if 1 < len(given.value) {
				return call.Fail("the delimiter must be a single character")
			}
			form.delimiter, form.hasMark, ok = given.value, true, true
		case "header":
			if header = 1; given.value != "" {
				if header, err = strconv.Atoi(given.value); err != nil || header < 1 {
					return call.Fail("invalid header value %s", quoted)
				}
			}
			ok = true
		case "z":
			end, ok = 0, true
		default:
			ok = true
		}
		if !ok {
			return 1
		}
	}
	isGrouped := parsed.has("grouping")
	if parsed.has("format") {
		if isGrouped {
			return call.Fail("--grouping cannot be combined with --format")
		}
		if isGrouped, status = form.layout(parsed.value("format", "")); status != 0 {
			return status
		}
	} else if parsed.has("debug") && form.from == "none" && form.to == "none" && !isGrouped && form.width == 0 {
		call.Fail("no conversion option specified")
	}
	if isGrouped && form.to != "none" {
		return call.Fail("grouping cannot be combined with --to")
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	mark := form.delimiter
	if !form.hasMark {
		mark = " "
	}
	line := func(text string, ended bool) error {
		for i, field := range form.fields(text) {
			if 0 < i {
				out.WriteString(mark)
			}
			shown, err := form.field(field, i+1)
			if err != nil {
				if form.invalid == "abort" {
					status = 2
					return err
				}
				if form.invalid == "fail" {
					status = 2
				}
			}
			out.WriteString(shown)
		}
		if ended {
			out.WriteByte(end)
		}
		return ctx.Err()
	}
	for _, word := range parsed.operands {
		if line(word, true) != nil {
			return max(1, status)
		}
	}
	if 0 < len(parsed.operands) {
		return status
	}
	err := call.lines(call.Stdin, end).each(func(content []byte, ended bool) error {
		if 0 < header {
			header -= 1
			fmt.Fprintf(out, "%s%c", content, end)
			return nil
		}
		return line(string(content), ended)
	})
	if err != nil && status == 0 {
		return call.Fail("error reading input: %s", errorText(err))
	}
	return status
}
