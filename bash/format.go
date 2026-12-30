package bash

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// One conversion of C's printf: %[flags][width][.precision]letter.
type conversion struct {
	left, plus, space, other, zero bool
	width                          int
	// -1 for none.
	precision int
	letter    byte
	// A width counts bytes and not characters, as in the C locale.
	bytes bool
}

func (self *conversion) flag(c byte) bool {
	switch c {
	case '-':
		self.left = true
	case '+':
		self.plus = true
	case ' ':
		self.space = true
	case '#':
		self.other = true
	case '0':
		self.zero = true
	case '\'':
	default:
		return false
	}
	return true
}

// Whether it asks for more room than there is.
func (self *conversion) isWiderThan(byteCount int64) bool {
	return byteCount < int64(max(self.width, self.precision))
}

func (self *conversion) pad(text string) string {
	missing := self.width - utf8.RuneCountInString(text)
	if self.bytes {
		missing = self.width - len(text)
	}
	if missing <= 0 {
		return text
	}
	if self.left {
		return text + strings.Repeat(" ", missing)
	}
	return strings.Repeat(" ", missing) + text
}

// Puts a sign or base before digits, with zeros between where they are asked for.
func (self *conversion) number(sign string, digits string, zeros bool) string {
	if missing := self.width - len(sign) - len(digits); 0 < missing && zeros && self.zero && !self.left {
		digits = strings.Repeat("0", missing) + digits
	}
	return self.pad(sign + digits)
}

func (self *conversion) sign(minus bool) string {
	switch {
	case minus:
		return "-"
	case self.plus:
		return "+"
	case self.space:
		return " "
	}
	return ""
}

func (self *conversion) text(value string) string {
	if self.bytes && 0 <= self.precision {
		value = value[:min(self.precision, len(value))]
	} else if 0 <= self.precision {
		runes := []rune(value)
		value = string(runes[:min(self.precision, len(runes))])
	}
	return self.pad(value)
}

func (self *conversion) integer(value int64) string {
	sign, digits := "", ""
	switch self.letter {
	case 'd', 'i':
		sign = self.sign(value < 0)
		if digits = strconv.FormatInt(value, 10); value < 0 {
			digits = digits[1:]
		}
	case 'u':
		digits = strconv.FormatUint(uint64(value), 10)
	case 'o':
		if digits = strconv.FormatUint(uint64(value), 8); self.other && digits[0] != '0' {
			digits = "0" + digits
		}
	case 'x', 'X':
		if digits = strconv.FormatUint(uint64(value), 16); self.other && value != 0 {
			sign = "0x"
		}
		if self.letter == 'X' {
			sign, digits = strings.ToUpper(sign), strings.ToUpper(digits)
		}
	}
	if missing := self.precision - len(digits); 0 < missing {
		digits = strings.Repeat("0", missing) + digits
	}
	if self.precision == 0 && value == 0 {
		digits = ""
	}
	return self.number(sign, digits, self.precision < 0)
}

func (self *conversion) float(value float64) string {
	letter, precision := self.letter|0x20, self.precision
	if precision < 0 {
		precision = 6
	}
	minus := math.Signbit(value)
	value = math.Abs(value)
	digits, zeros := "", true
	switch {
	case math.IsNaN(value):
		digits, zeros = "nan", false
	case math.IsInf(value, 0):
		digits, zeros = "inf", false
	case letter == 'f':
		digits = strconv.FormatFloat(value, 'f', precision, 64)
	case letter == 'e':
		digits = strconv.FormatFloat(value, 'e', precision, 64)
	case letter == 'a':
		digits = strconv.FormatFloat(value, 'x', self.precision, 64)
	default:
		// C's rule: the shorter of e and f by the exponent, without zeros at the end
		precision = max(1, precision)
		shown := strconv.FormatFloat(value, 'e', precision-1, 64)
		exponent, _ := strconv.Atoi(shown[strings.IndexByte(shown, 'e')+1:])
		if exponent < -4 || precision <= exponent {
			mantissa, power, _ := strings.Cut(shown, "e")
			if strings.Contains(mantissa, ".") && !self.other {
				mantissa = strings.TrimRight(strings.TrimRight(mantissa, "0"), ".")
			}
			digits = mantissa + "e" + power
		} else if digits = strconv.FormatFloat(value, 'f', precision-1-exponent, 64); strings.Contains(digits, ".") && !self.other {
			digits = strings.TrimRight(strings.TrimRight(digits, "0"), ".")
		}
	}
	if self.letter < 'a' {
		digits = strings.ToUpper(digits)
	}
	return self.number(self.sign(minus), digits, zeros)
}

var errFormat = errors.New("invalid format character")

// Reads the conversion after a %, and answers what is left. star gives the number a * stands for. Letters are those
// it may end with.
func parseConversion(text string, letters string, star func() int) (one *conversion, rest string, err error) {
	one = &conversion{precision: -1}
	at := 0
	for at < len(text) && one.flag(text[at]) {
		at += 1
	}
	number := func() int {
		if at < len(text) && text[at] == '*' && star != nil {
			at += 1
			return star()
		}
		begin := at
		for at < len(text) && '0' <= text[at] && text[at] <= '9' {
			at += 1
		}
		value, _ := strconv.Atoi(text[begin:at])
		return value
	}
	if one.width = number(); one.width < 0 {
		one.left, one.width = true, -one.width
	}
	if at < len(text) && text[at] == '.' {
		at += 1
		one.precision = number()
	}
	for at < len(text) && strings.IndexByte("hlLjzt", text[at]) >= 0 {
		at += 1
	}
	if at == len(text) || strings.IndexByte(letters, text[at]) < 0 {
		return nil, text[at:], errFormat
	}
	one.letter = text[at]
	return one, text[at+1:], nil
}

// An escape of printf's format or of %b, after its backslash. ends is \c, which ends all output.
func parseEscape(text string, argument bool) (out string, rest string, ends bool) {
	if text == "" {
		return `\`, "", false
	}
	if at := strings.IndexByte(`abefnrtv\"'?E`, text[0]); 0 <= at {
		return "\a\b\x1b\f\n\r\t\v\\\"'?\x1b"[at : at+1], text[1:], false
	}
	if text[0] == 'c' && argument {
		return "", "", true
	}
	digits := func(from int, most int, base int) (value uint64, end int) {
		end = from
		for end < len(text) && end < from+most {
			if _, err := strconv.ParseUint(text[end:end+1], base, 8); err != nil {
				break
			}
			end += 1
		}
		value, _ = strconv.ParseUint(text[from:end], base, 64)
		return value, end
	}
	switch text[0] {
	case 'x':
		if value, end := digits(1, 2, 16); 1 < end {
			return string([]byte{byte(value)}), text[end:], false
		}
	case 'u', 'U':
		if value, end := digits(1, map[byte]int{'u': 4, 'U': 8}[text[0]], 16); 1 < end {
			return string(rune(value)), text[end:], false
		}
	case '0', '1', '2', '3', '4', '5', '6', '7':
		most := 3
		if argument && text[0] == '0' {
			most = 4
		}
		value, end := digits(0, most, 8)
		return string([]byte{byte(value)}), text[end:], false
	}
	return `\` + text[:1], text[1:], false
}

// printf: bash's own, and the program, whose words of failure are others.
func formatWords(ctx context.Context, call *Call) int {
	words, program := call.Args, call.builtin == ""
	bytes := isByteEnvironment(call.environ)
	usage := func() int {
		if program {
			return call.Fail("missing operand")
		}
		fmt.Fprintf(call.Stderr, "printf: usage: %s\n", builtinUsages["printf"])
		return StatusUsage
	}
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	} else if !program && 0 < len(words) && 1 < len(words[0]) && words[0][0] == '-' {
		fmt.Fprintf(call.Stderr, "%s%s: invalid option\n", call.builtin, words[0][:2])
		return usage()
	}
	if len(words) == 0 {
		return usage()
	}
	format, words := words[0], words[1:]
	status := 0
	say := func(format string, values ...any) {
		fmt.Fprintf(call.Stderr, "%s%s\n", cmpOr(call.builtin, call.Name+": "), fmt.Sprintf(format, values...))
		status = 1
	}
	// a word that is no number, or not all of it
	misread := func(word string, part bool) {
		switch {
		case program && part:
			say("%s: value not completely converted", quoteOperand(word))
		case program:
			say("%s: expected a numeric value", quoteOperand(word))
		case 1 < len(word) && word[0] == '0' && isDigits(word[1:2]):
			say("%s: invalid octal number", word)
		case strings.HasPrefix(word, "0x"):
			say("%s: invalid hex number", word)
		default:
			say("%s: invalid number", word)
		}
	}
	missingDigits := func(letter byte) {
		switch {
		case program:
			say("missing hexadecimal number in escape")
		case letter == 'x':
			fmt.Fprintf(call.Stderr, "%smissing hex digit for \\x\n", call.builtin)
		default:
			fmt.Fprintf(call.Stderr, "%smissing unicode digit for \\%c\n", call.builtin, letter)
		}
	}
	next := func() string {
		if len(words) == 0 {
			return ""
		}
		word := words[0]
		words = words[1:]
		return word
	}
	character := func(word string) int64 {
		if len(word) == 1 {
			return 0
		}
		c, size := utf8.DecodeRuneInString(word[1:])
		if bytes || c == utf8.RuneError {
			c, size = rune(word[1]), 1
		}
		if program && 1+size < len(word) {
			call.Fail("warning: %s: character(s) following character constant have been ignored", word[1+size:])
		}
		return int64(c)
	}
	integer := func(word string) int64 {
		given := word
		word = strings.TrimLeft(word, " \t\n")
		if word == "" {
			return 0
		}
		if word[0] == '"' || word[0] == '\'' {
			return character(word)
		}
		for end := len(word); 0 < end; end-- {
			value, err := strconv.ParseInt(word[:end], 0, 64)
			if strings.ContainsAny(word[:end], "_oO") || len(word[:end]) == 1 && !isDigits(word[:end]) {
				continue
			}
			if number, unsignedErr := strconv.ParseUint(word[:end], 0, 64); errors.Is(err, strconv.ErrRange) && unsignedErr == nil {
				value, err = int64(number), nil
			}
			switch {
			case errors.Is(err, strconv.ErrRange) && program:
				say("%s: Numerical result out of range", quoteOperand(given))
				return value
			case errors.Is(err, strconv.ErrRange):
				// bash goes on with the nearest number
				fmt.Fprintf(call.Stderr, "%swarning: %s: Numerical result out of range\n", call.builtin, given)
				return value
			case err == nil:
				if end < len(word) {
					misread(given, true)
				}
				return value
			}
		}
		misread(given, false)
		return 0
	}
	float := func(word string) float64 {
		given := word
		word = strings.TrimLeft(word, " \t\n")
		if word == "" {
			return 0
		}
		if word[0] == '"' || word[0] == '\'' {
			return float64(character(word))
		}
		for end := len(word); 0 < end; end-- {
			if value, err := strconv.ParseFloat(word[:end], 64); (err == nil || errors.Is(err, strconv.ErrRange)) && !strings.Contains(word[:end], "_") {
				if end < len(word) {
					misread(given, true)
				}
				return value
			}
		}
		misread(given, false)
		return 0
	}
	quote := func(word string) string {
		if program {
			return quoteShellEscape(word)
		}
		return quoteWord(word, bytes)
	}
	out := strings.Builder{}
	// once, and again for as long as it takes words
	for {
		before, text := len(words), format
		for text != "" {
			at := strings.IndexAny(text, `%\`)
			if at < 0 {
				out.WriteString(text)
				break
			}
			out.WriteString(text[:at])
			special := text[at]
			text = text[at+1:]
			if special == '\\' {
				if text != "" && (text[0] == 'x' || text[0] == 'u' || text[0] == 'U') && (len(text) == 1 || !isHexadecimal(text[1])) {
					missingDigits(text[0])
				}
				var part string
				part, text, _ = parseEscape(text, false)
				out.WriteString(part)
				continue
			}
			if strings.HasPrefix(text, "%") {
				out.WriteByte('%')
				text = text[1:]
				continue
			}
			if layout, rest, ok := timeLayout(text); ok {
				when := call.now()
				if 0 < len(words) {
					if seconds := integer(next()); 0 <= seconds {
						when = time.Unix(seconds, 0)
					}
				}
				out.WriteString(formatDate(layout, when.In(call.zone())))
				text = rest
				continue
			}
			one, rest, err := parseConversion(text, "diouxXfFeEgGaAcsbqQ", func() int { return boundedCount(integer(next())) })
			if err != nil {
				call.Stdout.Write([]byte(out.String()))
				switch {
				case program:
					say("%%%s: invalid conversion specification", text[:min(len(text), len(text)-len(rest)+1)])
				case rest == "":
					say("`%%%s': missing format character", text)
				default:
					say("`%s': invalid format character", rest[:1])
				}
				return 1
			}
			if one.isWiderThan(call.Settings.HoldByteCount) {
				return call.Fail("%s", errHoldLimit)
			}
			text = rest
			// in every locale
			one.bytes = true
			switch one.letter {
			case 's':
				out.WriteString(one.text(next()))
			case 'c':
				word := next()
				if word == "" {
					word = "\x00"
				}
				out.WriteString(one.pad(word[:1]))
			case 'b':
				word := next()
				for i := 0; i+1 < len(word); i++ {
					if word[i] != '\\' {
						continue
					}
					if i += 1; (word[i] == 'x' || word[i] == 'u' || word[i] == 'U') && (i+1 == len(word) || !isHexadecimal(word[i+1])) {
						missingDigits(word[i])
					}
				}
				part, ends := unescapeWord(word)
				out.WriteString(one.text(part))
				if ends {
					call.print("%s", out.String())
					return status
				}
			case 'q', 'Q':
				out.WriteString(one.text(quote(next())))
			case 'd', 'i', 'o', 'u', 'x', 'X':
				out.WriteString(one.integer(integer(next())))
			default:
				out.WriteString(one.float(float(next())))
			}
			if call.Settings.HoldByteCount < int64(out.Len()) {
				return call.Fail("%s", errHoldLimit)
			}
		}
		if len(words) == 0 || len(words) == before {
			break
		}
	}
	return max(status, call.print("%s", out.String()))
}

// %(layout)T.
func timeLayout(text string) (layout string, rest string, ok bool) {
	if !strings.HasPrefix(text, "(") {
		return "", "", false
	}
	return strings.Cut(text[1:], ")T")
}

// %b's and echo -e's escapes.
func unescapeWord(word string) (text string, ends bool) {
	out := strings.Builder{}
	for {
		before, after, found := strings.Cut(word, `\`)
		out.WriteString(before)
		if !found {
			return out.String(), false
		}
		var part string
		if part, word, ends = parseEscape(after, true); ends {
			return out.String(), true
		}
		out.WriteString(part)
	}
}

// A word as bash's %q writes it: with backslashes, or as $'...' where a character has no other form.
func quoteForShell(word string) string { return quoteWord(word, false) }

// bytes says that a byte above 0x7f is no character, as in the C locale.
func quoteWord(word string, bytes bool) string {
	if word == "" {
		return "''"
	}
	for _, c := range word {
		if c < 0x20 || c == 0x7f || 0x7f < c && (bytes || c == utf8.RuneError) {
			return quoteAnsi(word, bytes || !utf8.ValidString(word))
		}
	}
	out := strings.Builder{}
	for at, c := range word {
		if strings.ContainsRune(" !\"$&'()*,;<>?[\\]^`{|}", c) || at == 0 && (c == '#' || c == '~') {
			out.WriteByte('\\')
		}
		out.WriteRune(c)
	}
	return out.String()
}

// A word as the program printf writes it for %q, and ls for names: plain, between quotes, and $'...' where a character
// can't be shown.
func quoteShellEscape(word string) string {
	if word == "" {
		return "''"
	}
	plain, controls := true, false
	for at, c := range word {
		switch {
		case c < 0x20 || c == 0x7f || c == utf8.RuneError:
			plain, controls = false, true
		case strings.ContainsRune(" !\"$&'()*;<=>?[\\]^`{|}", c) || at == 0 && (c == '#' || c == '~'):
			plain = false
		}
	}
	switch {
	case plain:
		return word
	case !controls && strings.Contains(word, "'") && !strings.ContainsAny(word, "\"$`\\!"):
		return `"` + word + `"`
	case !controls:
		return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
	}
	out, quoted := strings.Builder{}, false
	out.WriteString("'")
	for i := 0; i < len(word); {
		c, size := utf8.DecodeRuneInString(word[i:])
		special := c < 0x20 || c == 0x7f || c == utf8.RuneError && size == 1
		if special != quoted {
			out.WriteString(map[bool]string{true: "'$'", false: "''"}[special])
			quoted = special
		}
		switch {
		case special:
			text := quoteAnsi(word[i:i+1], true)
			out.WriteString(text[2 : len(text)-1])
		case c == '\'':
			out.WriteString(`'\''`)
		default:
			out.WriteString(word[i : i+size])
		}
		i += size
	}
	out.WriteString("'")
	return out.String()
}
