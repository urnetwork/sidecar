package bash

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// Commands that reckon: expr, bc, numfmt and cal.
var numberCommands = map[string]Command{
	"expr":   expression,
	"bc":     calculate,
	"numfmt": numberFormat,
	"cal":    calendar,
	"ncal":   calendar,
}

// expr's words, read by precedence: | & comparisons + - * / % and :.
type expressionParser struct {
	words []string
}

var errExpression = errors.New("syntax error")

func (self *expressionParser) next() string {
	if len(self.words) == 0 {
		return ""
	}
	return self.words[0]
}

func isNull(value string) bool {
	number, ok := new(big.Int).SetString(value, 10)
	return value == "" || ok && number.Sign() == 0
}

func (self *expressionParser) parse(level int) (string, error) {
	operators := []string{"|", "&", "< <= = == != >= >", "+ -", "* / %", ":"}
	if level == len(operators) {
		return self.word()
	}
	left, err := self.parse(level + 1)
	for err == nil && 0 < len(self.words) && strings.Contains(" "+operators[level]+" ", " "+self.next()+" ") {
		operator := self.words[0]
		self.words = self.words[1:]
		var right string
		if right, err = self.parse(level + 1); err != nil {
			break
		}
		left, err = expressionValue(operator, left, right)
	}
	return left, err
}

func expressionValue(operator string, left string, right string) (string, error) {
	x, okX := new(big.Int).SetString(left, 10)
	y, okY := new(big.Int).SetString(right, 10)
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
		return expressionMatch(left, right)
	case "<", "<=", "=", "==", "!=", ">=", ">":
		order := strings.Compare(left, right)
		if okX && okY {
			order = x.Cmp(y)
		}
		return yes(map[string]bool{"<": order < 0, "<=": order <= 0, "=": order == 0, "==": order == 0, "!=": order != 0, ">=": 0 <= order, ">": 0 < order}[operator])
	}
	if !okX || !okY {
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
func expressionMatch(text string, pattern string) (string, error) {
	compiled, err := compileRegex("^"+strings.TrimPrefix(pattern, "^"), regexBasic, false, false)
	if err != nil {
		return "", err
	}
	place := compiled.FindStringSubmatchIndex(text)
	if 0 < compiled.NumSubexp() {
		if place == nil || place[2] < 0 {
			return "", nil
		}
		return text[place[2]:place[3]], nil
	}
	if place == nil {
		return "0", nil
	}
	return strconv.Itoa(len([]rune(text[:place[1]]))), nil
}

func (self *expressionParser) word() (string, error) {
	if len(self.words) == 0 {
		return "", errExpression
	}
	word := self.words[0]
	self.words = self.words[1:]
	take := func() (string, error) { return self.parse(5) }
	switch word {
	case "(":
		value, err := self.parse(0)
		if err == nil && self.next() != ")" {
			err = errors.New("syntax error: expecting ')'")
		}
		if err == nil {
			self.words = self.words[1:]
		}
		return value, err
	case ")":
		return "", errors.New("syntax error: unexpected ')'")
	case "+":
		if len(self.words) == 0 {
			return "", errors.New("syntax error: missing argument after '+'")
		}
		word = self.words[0]
		self.words = self.words[1:]
	case "length", "match", "index", "substr":
		if len(self.words) == 0 {
			return word, nil
		}
		first, err := take()
		if err != nil || word == "length" {
			return strconv.Itoa(len([]rune(first))), err
		}
		second, err := take()
		if err != nil {
			return "", err
		}
		switch word {
		case "match":
			return expressionMatch(first, second)
		case "index":
			return strconv.Itoa(strings.IndexAny(first, second) + 1), nil
		}
		third, err := take()
		if err != nil {
			return "", err
		}
		from, fromErr := strconv.Atoi(second)
		length, lengthErr := strconv.Atoi(third)
		runes := []rune(first)
		if fromErr != nil || lengthErr != nil || from < 1 || length < 1 || len(runes) < from {
			return "", nil
		}
		return string(runes[from-1 : min(len(runes), from-1+length)]), nil
	}
	return word, nil
}

func expression(ctx context.Context, call *Call) int {
	words := call.Args
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		call.Fail("missing operand")
		return 2
	}
	parser := &expressionParser{words: words}
	value, err := parser.parse(0)
	if err == nil && 0 < len(parser.words) {
		err = fmt.Errorf("syntax error: unexpected argument %s", quoteOperand(parser.words[0]))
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

// bc's numbers, with as many places as they have or as scale gives.
type decimal struct {
	value *big.Int
	scale int
}

func power10(count int) *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(count)), nil)
}

func (self decimal) to(scale int) decimal {
	if self.scale <= scale {
		return decimal{value: new(big.Int).Mul(self.value, power10(scale-self.scale)), scale: scale}
	}
	return decimal{value: new(big.Int).Quo(self.value, power10(self.scale-scale)), scale: scale}
}

func (self decimal) String() string {
	digits := new(big.Int).Abs(self.value).String()
	if self.value.Sign() == 0 {
		return "0"
	}
	if len(digits) <= self.scale {
		digits = strings.Repeat("0", self.scale-len(digits)+1) + digits
	}
	text := digits
	if 0 < self.scale {
		whole := strings.TrimPrefix(digits[:len(digits)-self.scale], "0")
		text = whole + "." + digits[len(digits)-self.scale:]
	}
	if self.value.Sign() < 0 {
		return "-" + text
	}
	return text
}

func (self decimal) float() float64 {
	value, _ := new(big.Rat).SetFrac(self.value, power10(self.scale)).Float64()
	return value
}

func decimalOf(value float64, scale int) decimal {
	number, ok := new(big.Rat).SetString(strconv.FormatFloat(value, 'f', -1, 64))
	if !ok {
		return decimal{value: new(big.Int)}
	}
	number.Mul(number, new(big.Rat).SetInt(power10(scale)))
	return decimal{value: new(big.Int).Quo(number.Num(), number.Denom()), scale: scale}
}

// A calculator for bc's expressions and assignments. Its statements and functions aren't here.
type calculator struct {
	text       string
	scale      int
	nameValues map[string]decimal
	places     int
	math       bool
}

var errCalculator = errors.New("syntax error")

func (self *calculator) skip() { self.text = strings.TrimLeft(self.text, " \t") }

func (self *calculator) takes(word string) bool {
	self.skip()
	if strings.HasPrefix(self.text, word) {
		self.text = self.text[len(word):]
		return true
	}
	return false
}

func (self *calculator) compare() (decimal, error) {
	left, err := self.sum()
	for err == nil {
		operator := ""
		self.skip()
		for _, one := range []string{"==", "!=", "<=", ">=", "<", ">", "&&", "||"} {
			if operator == "" && self.takes(one) {
				operator = one
			}
		}
		if operator == "" {
			return left, nil
		}
		var right decimal
		if right, err = self.sum(); err != nil {
			break
		}
		scale := max(left.scale, right.scale)
		order := left.to(scale).value.Cmp(right.to(scale).value)
		yes := map[string]bool{"==": order == 0, "!=": order != 0, "<=": order <= 0, ">=": 0 <= order, "<": order < 0, ">": 0 < order,
			"&&": left.value.Sign() != 0 && right.value.Sign() != 0, "||": left.value.Sign() != 0 || right.value.Sign() != 0}[operator]
		if left = (decimal{value: new(big.Int)}); yes {
			left.value.SetInt64(1)
		}
	}
	return left, err
}

func (self *calculator) sum() (decimal, error) {
	left, err := self.product()
	for err == nil {
		self.skip()
		plus := strings.HasPrefix(self.text, "+")
		if !plus && !strings.HasPrefix(self.text, "-") {
			break
		}
		self.text = self.text[1:]
		var right decimal
		if right, err = self.product(); err != nil {
			break
		}
		scale := max(left.scale, right.scale)
		x, y := left.to(scale), right.to(scale)
		if plus {
			left = decimal{value: x.value.Add(x.value, y.value), scale: scale}
		} else {
			left = decimal{value: x.value.Sub(x.value, y.value), scale: scale}
		}
	}
	return left, err
}

func (self *calculator) product() (decimal, error) {
	left, err := self.power()
	for err == nil {
		self.skip()
		if self.text == "" || strings.IndexByte("*/%", self.text[0]) < 0 {
			break
		}
		operator := self.text[0]
		self.text = self.text[1:]
		var right decimal
		if right, err = self.power(); err != nil {
			break
		}
		switch operator {
		case '*':
			scale := min(left.scale+right.scale, max(self.scale, left.scale, right.scale))
			left = decimal{value: new(big.Int).Mul(left.value, right.value), scale: left.scale + right.scale}.to(scale)
		default:
			if right.value.Sign() == 0 {
				return left, errors.New("Runtime error (func=(main), adr=3): Divide by zero")
			}
			quotient := decimal{value: new(big.Int).Quo(left.to(self.scale+right.scale+left.scale).value, new(big.Int).Mul(right.value, power10(left.scale))), scale: self.scale}
			if operator == '/' {
				left = quotient
				break
			}
			scale := max(self.scale+right.scale, left.scale)
			whole := decimal{value: new(big.Int).Mul(quotient.value, right.value), scale: quotient.scale + right.scale}.to(scale)
			left = decimal{value: new(big.Int).Sub(left.to(scale).value, whole.value), scale: scale}
		}
	}
	return left, err
}

func (self *calculator) power() (decimal, error) {
	base, err := self.unary()
	if err != nil || !self.takes("^") {
		return base, err
	}
	exponent, err := self.power()
	if err != nil {
		return base, err
	}
	count := exponent.to(0).value
	const most = 100000
	if !count.IsInt64() || most < count.Int64() || count.Int64() < -most {
		return base, errors.New("Runtime error: exponent too large")
	}
	steps := count.Int64()
	if steps < 0 {
		value := decimal{value: new(big.Int).Exp(base.value, big.NewInt(-steps), nil), scale: base.scale * int(-steps)}
		if value.value.Sign() == 0 {
			return base, errors.New("Runtime error (func=(main), adr=3): Divide by zero")
		}
		return decimal{value: new(big.Int).Quo(power10(self.scale+value.scale), value.value), scale: self.scale}, nil
	}
	value := decimal{value: new(big.Int).Exp(base.value, count, nil), scale: base.scale * int(steps)}
	return value.to(min(value.scale, max(self.scale, base.scale))), nil
}

func (self *calculator) unary() (decimal, error) {
	if self.skip(); strings.HasPrefix(self.text, "!") {
		self.text = self.text[1:]
		value, err := self.unary()
		if err != nil {
			return value, err
		}
		if value.value.Sign() == 0 {
			return decimal{value: big.NewInt(1)}, nil
		}
		return decimal{value: new(big.Int)}, nil
	}
	if !strings.HasPrefix(self.text, "-") {
		return self.atom()
	}
	self.text = self.text[1:]
	value, err := self.unary()
	if err != nil {
		return value, err
	}
	return decimal{value: new(big.Int).Neg(value.value), scale: value.scale}, nil
}

func (self *calculator) atom() (decimal, error) {
	self.skip()
	if self.takes("(") {
		value, err := self.compare()
		if err == nil && !self.takes(")") {
			err = errCalculator
		}
		return value, err
	}
	end := 0
	for end < len(self.text) && ('0' <= self.text[end] && self.text[end] <= '9' || self.text[end] == '.') {
		end += 1
	}
	if 0 < end {
		text := self.text[:end]
		self.text = self.text[end:]
		whole, fraction, _ := strings.Cut(text, ".")
		value, ok := new(big.Int).SetString("0"+whole+fraction, 10)
		if !ok {
			return decimal{}, errCalculator
		}
		return decimal{value: value, scale: len(fraction)}, nil
	}
	for end < len(self.text) && ('a' <= self.text[end] && self.text[end] <= 'z' || self.text[end] == '_' || 0 < end && '0' <= self.text[end] && self.text[end] <= '9') {
		end += 1
	}
	name := self.text[:end]
	self.text = self.text[end:]
	if name == "" {
		return decimal{}, errCalculator
	}
	if self.takes("(") {
		value, err := self.compare()
		if err != nil || !self.takes(")") {
			return value, cmp.Or(err, errCalculator)
		}
		return self.function(name, value)
	}
	switch name {
	case "scale":
		return decimal{value: big.NewInt(int64(self.scale))}, nil
	case "ibase", "obase":
		return decimal{value: big.NewInt(10)}, nil
	}
	if value, ok := self.nameValues[name]; ok {
		return value, nil
	}
	return decimal{value: new(big.Int)}, nil
}

func (self *calculator) function(name string, value decimal) (decimal, error) {
	switch name {
	case "sqrt":
		if value.value.Sign() < 0 {
			return value, errors.New("Runtime error (func=(main), adr=3): Square root of a negative number")
		}
		scale := max(self.scale, value.scale)
		return decimal{value: new(big.Int).Sqrt(value.to(2 * scale).value), scale: scale}, nil
	case "length":
		return decimal{value: big.NewInt(int64(len(new(big.Int).Abs(value.value).String())))}, nil
	case "scale":
		return decimal{value: big.NewInt(int64(value.scale))}, nil
	}
	reckon := map[string]func(float64) float64{"s": math.Sin, "c": math.Cos, "a": math.Atan, "l": math.Log, "e": math.Exp}[name]
	if reckon == nil || !self.math {
		return value, fmt.Errorf("Function %s not defined.", name)
	}
	result := reckon(value.float())
	if math.IsNaN(result) || math.IsInf(result, 0) {
		return value, errors.New("Runtime error: out of range")
	}
	return decimalOf(result, self.scale), nil
}

func calculate(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "lqsiwe:", long: map[string]string{"mathlib": "l", "quiet": "q", "standard": "s", "expression=": "e"}})
	if parsed == nil {
		return status
	}
	text := strings.Builder{}
	for _, given := range parsed.given {
		if given.name == "e" {
			text.WriteString(given.value + "\n")
		}
	}
	names := parsed.operands
	if text.Len() == 0 || 0 < len(names) {
		lines, readStatus := call.allLines(ctx, names, '\n')
		if readStatus != 0 {
			return readStatus
		}
		text.WriteString(strings.Join(lines, "\n"))
	}
	reckoner := &calculator{nameValues: map[string]decimal{}, math: parsed.has("l")}
	if reckoner.math {
		reckoner.scale = 20
	}
	for number, line := range strings.Split(strings.ReplaceAll(text.String(), "\\\n", ""), "\n") {
		if ctx.Err() != nil {
			return 1
		}
		if at := strings.IndexByte(line, '#'); 0 <= at {
			line = line[:at]
		}
		for _, statement := range strings.Split(line, ";") {
			statement = strings.TrimSpace(statement)
			if statement == "" {
				continue
			}
			if statement == "quit" {
				return 0
			}
			if strings.HasPrefix(statement, "\"") {
				call.print("%s", strings.Trim(statement, "\""))
				continue
			}
			first, _, _ := strings.Cut(strings.NewReplacer("(", " ", "{", " ").Replace(statement), " ")
			if strings.Contains(" if while for define print auto return halt ibase obase ", " "+first+" ") && !strings.HasPrefix(statement, "print ") || strings.HasPrefix(statement, "ibase") || strings.HasPrefix(statement, "obase") {
				return call.Fail("only expressions, assignments and scale are supported here; use awk for %s", quoteOperand(first))
			}
			name, value, assigns := strings.Cut(statement, "=")
			name = strings.TrimSpace(name)
			if assigns && !strings.HasPrefix(value, "=") && strings.IndexFunc(name, func(c rune) bool { return !('a' <= c && c <= 'z' || c == '_' || '0' <= c && c <= '9') }) < 0 {
				reckoner.text = value
			} else {
				reckoner.text, assigns = statement, false
			}
			result, err := reckoner.compare()
			if reckoner.skip(); err == nil && reckoner.text != "" {
				err = errCalculator
			}
			if err != nil {
				if err == errCalculator {
					fmt.Fprintf(call.Stderr, "(standard_in) %d: syntax error\n", number+1)
				} else {
					fmt.Fprintf(call.Stderr, "%s\n", err)
				}
				continue
			}
			switch {
			case assigns && name == "scale":
				reckoner.scale = int(min(result.to(0).value.Int64(), 1000))
			case assigns:
				reckoner.nameValues[name] = result
			default:
				call.print("%s\n", result)
			}
		}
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
