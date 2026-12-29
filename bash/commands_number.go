package bash

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Commands that reckon: expr, bc, numfmt and cal.
var numberCommands = map[string]Command{
	"expr":   expression,
	"bc":     calculate,
	"numfmt": numberFormat,
	"cal":    calendar,
	"ncal":   calendar,
}

// expr's words, read by precedence: | & comparisons + - * / % and :. What | and & don't need is read and not reckoned.
type expressionParser struct {
	ctx   context.Context
	call  *Call
	words []string
	at    int
}

func (self *expressionParser) takes(word string) bool {
	if self.at < len(self.words) && self.words[self.at] == word {
		self.at += 1
		return true
	}
	return false
}

// Fails where no word is left, naming the last.
func (self *expressionParser) wants() error {
	if self.at < len(self.words) {
		return nil
	}
	return fmt.Errorf("syntax error: missing argument after %s", quoteOperand(self.words[self.at-1]))
}

func isNull(value string) bool {
	return value == "" || value != "-" && strings.Trim(strings.TrimPrefix(value, "-"), "0") == ""
}

// A value as a number, nil for a text.
func expressionNumber(value string) *big.Int {
	if !isDigits(strings.TrimPrefix(value, "-")) {
		return nil
	}
	number, _ := new(big.Int).SetString(value, 10)
	return number
}

var expressionOperators = [][]string{{"|"}, {"&"}, {"<", "<=", "=", "==", "!=", ">=", ">"}, {"+", "-"}, {"*", "/", "%"}, {":"}}

func (self *expressionParser) parse(level int, reckons bool) (string, error) {
	if level == len(expressionOperators) {
		return self.word(reckons)
	}
	left, err := self.parse(level+1, reckons)
	for err == nil && self.at < len(self.words) && slices.Contains(expressionOperators[level], self.words[self.at]) {
		if err := self.ctx.Err(); err != nil {
			return "", err
		}
		operator := self.words[self.at]
		self.at += 1
		needs := reckons && !(operator == "|" && !isNull(left)) && !(operator == "&" && isNull(left))
		var right string
		if right, err = self.parse(level+1, needs); err != nil {
			break
		}
		if reckons {
			left, err = self.value(operator, left, right)
		}
	}
	return left, err
}

func (self *expressionParser) value(operator string, left string, right string) (string, error) {
	x, y := expressionNumber(left), expressionNumber(right)
	yes := func(value bool) (string, error) {
		if value {
			return "1", nil
		}
		return "0", nil
	}
	switch operator {
	case "|":
		if !isNull(left) {
			return left, nil
		}
		if isNull(right) {
			return "0", nil
		}
		return right, nil
	case "&":
		if isNull(left) || isNull(right) {
			return "0", nil
		}
		return left, nil
	case ":":
		return self.match(left, right)
	case "<", "<=", "=", "==", "!=", ">=", ">":
		order := strings.Compare(left, right)
		if x != nil && y != nil {
			order = x.Cmp(y)
		}
		return yes(map[string]bool{"<": order < 0, "<=": order <= 0, "=": order == 0, "==": order == 0, "!=": order != 0, ">=": 0 <= order, ">": 0 < order}[operator])
	}
	if x == nil || y == nil {
		return "", errors.New("non-integer argument")
	}
	switch operator {
	case "+":
		return x.Add(x, y).String(), nil
	case "-":
		return x.Sub(x, y).String(), nil
	case "*":
		return x.Mul(x, y).String(), nil
	}
	if y.Sign() == 0 {
		return "", errors.New("division by zero")
	}
	if operator == "/" {
		return x.Quo(x, y).String(), nil
	}
	return x.Rem(x, y).String(), nil
}

// How much of a text a pattern matches from its start, or what its group holds.
func (self *expressionParser) match(text string, pattern string) (string, error) {
	compiled, err := regexArgs{kind: regexBasic, begins: true, bytes: !self.call.unicode(), ctx: self.ctx, settings: self.call.Settings}.compile(pattern)
	if err != nil {
		return "", err
	}
	place := compiled.FindSubmatchIndex([]byte(text))
	if 0 < compiled.NumSubexp() {
		if place == nil || place[2] < 0 {
			return "", nil
		}
		return text[place[2]:place[3]], nil
	}
	if place == nil {
		return "0", nil
	}
	return strconv.Itoa(len(self.characters(text[:place[1]]))), nil
}

// The characters of a text: bytes, where the locale has no others.
func (self *expressionParser) characters(text string) []string {
	parts := make([]string, 0, len(text))
	for text != "" {
		size := 1
		if self.call.unicode() {
			_, size = utf8.DecodeRuneInString(text)
		}
		parts, text = append(parts, text[:size]), text[size:]
	}
	return parts
}

func (self *expressionParser) word(reckons bool) (string, error) {
	take := func(values ...*string) error {
		for _, value := range values {
			if err := self.wants(); err != nil {
				return err
			}
			var err error
			if *value, err = self.word(reckons); err != nil {
				return err
			}
		}
		return nil
	}
	var first, second, third string
	switch {
	case self.takes("+"):
		if err := self.wants(); err != nil {
			return "", err
		}
	case self.takes("length"):
		err := take(&first)
		return strconv.Itoa(len(self.characters(first))), err
	case self.takes("match"):
		if err := take(&first, &second); err != nil || !reckons {
			return "", err
		}
		return self.match(first, second)
	case self.takes("index"):
		if err := take(&first, &second); err != nil {
			return "", err
		}
		sought := self.characters(second)
		return strconv.Itoa(1 + slices.IndexFunc(self.characters(first), func(one string) bool { return slices.Contains(sought, one) })), nil
	case self.takes("substr"):
		if err := take(&first, &second, &third); err != nil {
			return "", err
		}
		from, length, parts := expressionNumber(second), expressionNumber(third), self.characters(first)
		if from == nil || length == nil || from.Sign() <= 0 || length.Sign() <= 0 || from.Cmp(big.NewInt(int64(len(parts)))) > 0 {
			return "", nil
		}
		start := int(from.Int64()) - 1
		if length.Cmp(big.NewInt(int64(len(parts)-start))) < 0 {
			parts = parts[:start+int(length.Int64())]
		}
		return strings.Join(parts[start:], ""), nil
	default:
		if err := self.wants(); err != nil {
			return "", err
		}
		if self.takes("(") {
			value, err := self.parse(0, reckons)
			switch {
			case err != nil:
				return "", err
			case self.at == len(self.words):
				return "", fmt.Errorf("syntax error: expecting ')' after %s", quoteOperand(self.words[self.at-1]))
			case !self.takes(")"):
				return "", fmt.Errorf("syntax error: expecting ')' instead of %s", quoteOperand(self.words[self.at]))
			}
			return value, nil
		}
		if self.takes(")") {
			return "", errors.New("syntax error: unexpected ')'")
		}
	}
	self.at += 1
	return self.words[self.at-1], nil
}

func expression(ctx context.Context, call *Call) int {
	words := call.Args
	if len(words) == 1 && (words[0] == "--help" || words[0] == "--version") {
		return call.about(&options{given: []option{{name: words[0][2:]}}}, optionSpec{long: map[string]string{"help": "help", "version": "version"}}, "Usage: expr EXPRESSION\n  or:  expr OPTION", "9.7")
	}
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		call.Fail("missing operand")
		return 2
	}
	parser := &expressionParser{ctx: ctx, call: call, words: words}
	value, err := parser.parse(0, true)
	if err == nil && parser.at < len(words) {
		err = fmt.Errorf("syntax error: unexpected argument %s", quoteOperand(words[parser.at]))
	}
	if err != nil {
		call.Fail("%s", err)
		return 2
	}
	call.print("%s\n", value)
	if isNull(value) {
		return 1
	}
	return 0
}

func numberFormat(ctx context.Context, call *Call) int {
	// a negative number is an operand
	parsed, status := call.options(optionSpec{usage: 1, short: "d:z", long: map[string]string{"delimiter=": "d", "field=": "field", "format=": "format", "from=": "from", "from-unit=": "from-unit",
		"to=": "to", "to-unit=": "to-unit", "grouping": "grouping", "header?": "header", "invalid=": "invalid", "padding=": "padding", "round=": "round", "suffix=": "suffix", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	base := func(kind string) float64 { return map[string]float64{"iec": 1024, "iec-i": 1024, "si": 1000}[kind] }
	units := "KMGTPEZY"
	ranges, err := parseRanges(parsed.value("field", "1"))
	if parsed.value("field", "") == "-" {
		ranges, err = [][2]int{{1, math.MaxInt}}, nil
	}
	if err != nil {
		return call.Fail("invalid field value %s", quoteOperand(parsed.value("field", "")))
	}
	padding, _ := strconv.Atoi(parsed.value("padding", "0"))
	convert := func(word string) (string, error) {
		text := strings.TrimSuffix(word, parsed.value("suffix", "\x00"))
		scale, from := 1.0, parsed.value("from", "none")
		if from != "none" && text != "" {
			trimmed := strings.TrimSuffix(text, "i")
			if at := strings.IndexByte(units, trimmed[len(trimmed)-1]&^0x20); 0 <= at && strings.IndexByte("0123456789.", trimmed[len(trimmed)-1]) < 0 {
				unit := base(from)
				if from == "auto" {
					if unit = 1000; trimmed != text {
						unit = 1024
					}
				}
				scale, text = math.Pow(unit, float64(at+1)), trimmed[:len(trimmed)-1]
			}
		}
		value, err := strconv.ParseFloat(text, 64)
		if err != nil {
			if from == "none" && word != "" && strings.IndexByte(units, word[len(word)-1]) >= 0 {
				return "", fmt.Errorf("rejecting suffix in input: %s (consider using --from)", quoteOperand(word))
			}
			return "", fmt.Errorf("invalid number: %s", quoteOperand(word))
		}
		value *= scale
		if unit, err := parseSize(parsed.value("from-unit", "1")); err == nil {
			value *= float64(unit)
		}
		if unit, err := parseSize(parsed.value("to-unit", "1")); err == nil && 0 < unit {
			value /= float64(unit)
		}
		round := func(value float64) float64 {
			switch parsed.value("round", "from-zero") {
			case "up":
				return math.Ceil(value)
			case "down":
				return math.Floor(value)
			case "towards-zero":
				return math.Trunc(value)
			case "nearest":
				return math.Round(value)
			}
			if value < 0 {
				return math.Floor(value)
			}
			return math.Ceil(value)
		}
		to, places := parsed.value("to", "none"), 0
		if _, fraction, ok := strings.Cut(text, "."); ok && scale == 1 {
			places = len(fraction)
		}
		out := strconv.FormatFloat(value, 'f', places, 64)
		if to != "none" {
			unit, power := base(to), 0
			for power < len(units) && unit <= math.Abs(value) {
				value /= unit
				power += 1
			}
			if shown := round(value); unit <= math.Abs(shown) && power < len(units) {
				// rounding took it to the next unit
				value = shown / unit
				power += 1
			}
			if tenths := round(value * 10); math.Abs(tenths) < 100 && 0 < power {
				out = strconv.FormatFloat(tenths/10, 'f', 1, 64)
			} else {
				out = strconv.FormatFloat(round(value), 'f', 0, 64)
			}
			if 0 < power {
				letter := units[power-1 : power]
				if to == "si" && power == 1 {
					letter = "k"
				}
				out += letter
				if to == "iec-i" {
					out += "i"
				}
			}
		} else if layout := parsed.value("format", ""); layout != "" {
			before, rest, _ := strings.Cut(layout, "%")
			one, after, err := parseConversion(rest, "f", nil)
			if err != nil {
				return "", fmt.Errorf("invalid format %s", quoteOperand(layout))
			}
			out = before + one.float(value) + after
		}
		out += parsed.value("suffix", "")
		if missing := max(padding, -padding) - len(out); 0 < missing {
			if padding < 0 {
				out += strings.Repeat(" ", missing)
			} else {
				out = strings.Repeat(" ", missing) + out
			}
		}
		return out, nil
	}
	failed := 0
	line := func(text string) {
		delimiter := parsed.value("d", "")
		fields, begins := []string{}, []string{}
		if parsed.has("d") {
			fields = strings.Split(text, delimiter)
		} else {
			for text != "" {
				word := strings.TrimLeft(text, " \t")
				begins = append(begins, text[:len(text)-len(word)])
				end := strings.IndexAny(word, " \t")
				if end < 0 {
					end = len(word)
				}
				fields = append(fields, word[:end])
				text = word[end:]
			}
		}
		out := strings.Builder{}
		for i, field := range fields {
			value := field
			if inRanges(ranges, i+1) && failed == 0 {
				converted, err := convert(field)
				if err != nil {
					call.Fail("%s", err)
					failed = 2
				} else {
					value = converted
				}
			}
			switch {
			case parsed.has("d") && 0 < i:
				out.WriteString(delimiter)
			case !parsed.has("d"):
				// a number that grew shorter keeps its column
				begin := begins[i]
				if missing := len(field) - len(value); 0 < missing && 0 < i && 1 < len(begin) {
					begin += strings.Repeat(" ", missing)
				}
				out.WriteString(begin)
			}
			out.WriteString(value)
		}
		if failed == 0 {
			call.print("%s\n", out.String())
		}
	}
	if 0 < len(parsed.operands) {
		for _, word := range parsed.operands {
			if line(word); failed != 0 {
				return failed
			}
		}
		return 0
	}
	lines, status := call.allLines(ctx, nil, '\n')
	header := 0
	if parsed.has("header") {
		header = 1
		if count, err := strconv.Atoi(parsed.value("header", "")); err == nil {
			header = count
		}
	}
	for i, text := range lines {
		if i < header {
			call.print("%s\n", text)
			continue
		}
		if line(text); failed != 0 {
			return failed
		}
	}
	return status
}

func calendar(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "13hjmyA:B:bC", long: map[string]string{}})
	if parsed == nil {
		return status
	}
	now := call.now().In(call.zone())
	year, month, whole := now.Year(), now.Month(), parsed.has("y")
	for i, word := range parsed.operands {
		value, err := strconv.Atoi(word)
		if err != nil || 2 < len(parsed.operands) {
			return call.Fail("%s is neither a month number (1..12) nor a name", quoteOperand(word))
		}
		if len(parsed.operands) == 2 && i == 0 {
			if value < 1 || 12 < value {
				return call.Fail("%s is neither a month number (1..12) nor a name", quoteOperand(word))
			}
			month = time.Month(value)
			continue
		}
		if year = value; len(parsed.operands) == 1 {
			whole = true
		}
	}
	block := func(year int, month time.Month, title string) []string {
		lines := []string{centered(title, 20), "Su Mo Tu We Th Fr Sa"}
		first := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
		row := strings.Repeat("   ", int(first.Weekday()))
		for day := first; day.Month() == first.Month(); day = day.AddDate(0, 0, 1) {
			row += fmt.Sprintf("%2d", day.Day())
			if day.Weekday() == time.Saturday {
				lines, row = append(lines, row), ""
			} else {
				row += " "
			}
		}
		lines = append(lines, row)
		for len(lines) < 8 {
			lines = append(lines, "")
		}
		return lines[:8]
	}
	beside := func(blocks [][]string) {
		for i := range blocks[0] {
			row := ""
			for _, one := range blocks {
				row += fmt.Sprintf("%-20s  ", one[i])
			}
			call.print("%s\n", row)
		}
	}
	switch {
	case whole:
		call.print("%s\n", centered(strconv.Itoa(year), 64))
		for from := time.January; from <= time.December; from += 3 {
			beside([][]string{block(year, from, from.String()), block(year, from+1, (from + 1).String()), block(year, from+2, (from + 2).String())})
		}
	case parsed.has("3"):
		blocks := [][]string{}
		for step := -1; step <= 1; step++ {
			at := time.Date(year, month+time.Month(step), 1, 0, 0, 0, 0, time.UTC)
			blocks = append(blocks, block(at.Year(), at.Month(), at.Format("January 2006")))
		}
		beside(blocks)
	default:
		beside([][]string{block(year, month, fmt.Sprintf("%s %d", month, year))})
	}
	return 0
}

func centered(text string, width int) string {
	return strings.Repeat(" ", max(0, (width-len(text))/2)) + text
}
