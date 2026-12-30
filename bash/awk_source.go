package bash

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/benhoyt/goawk/parser"
)

// What a part of an awk program is.
type awkKind int

const (
	awkSign awkKind = iota
	awkName
	// A name with its bracket right after it, as only a call has.
	awkCall
	awkNumber
	awkString
	awkRegex
	awkNewline
	awkEnd
)

// One part of an awk program, and what GoAWK is to read for it.
type awkToken struct {
	kind awkKind
	text string
	// Where it stands in the program.
	from, to int
	// What stands for it, and before and after it, in the program that runs.
	becomes, before, after string
	changed                bool
}

// One text of a program: a file of -f, or what the command line has.
type awkPiece struct {
	name string
	// The line of the whole that it begins at.
	line int
}

// An awk program on its way to GoAWK. That reads POSIX's awk, and GNU's has more. What can be said in POSIX's words is
// written so here, with functions of ours beside it. What can't is refused by its name, and never passed over.
type awkSource struct {
	call   *Call
	text   string
	pieces []awkPiece
	tokens []awkToken
	// Functions of the program by their names, with how many values each takes.
	functions map[string]int
	// Letters of patterns match in either case, as IGNORECASE asks for.
	ignoreCase bool
	// The program is told where files begin and end.
	marks bool
	// Fields are what FPAT or FIELDWIDTHS say.
	cuts bool
	// Fields are cut by ours, for GoAWK takes a carriage return for a blank.
	keepsReturns bool
	// Names that are set on the command line.
	given map[string]string
	// Where the text that GoAWK gets differs: places in it with those of the program.
	places [][2]int
	loops  int
	// Warnings that a person gets of the program.
	warnings []string
}

// A mistake in a program: the status to end with, and what is said.
type awkMistake struct {
	status int
	text   string
}

func (self *awkMistake) Error() string { return self.text }

var awkKeywords = []string{"BEGIN", "END", "break", "continue", "delete", "do", "else", "exit", "for", "function", "func", "getline", "if", "in", "next", "nextfile", "print", "printf", "return", "while"}

// How many values each function of awk's own takes, most below 0 for no end.
var awkValueCounts = map[string][2]int{"atan2": {2, 2}, "close": {1, 2}, "cos": {1, 1}, "exp": {1, 1}, "gsub": {2, 3}, "index": {2, 2}, "int": {1, 1}, "length": {0, 1}, "log": {1, 1},
	"match": {2, 3}, "sin": {1, 1}, "split": {2, 4}, "sprintf": {1, -1}, "sqrt": {1, 1}, "srand": {0, 1}, "sub": {2, 3}, "substr": {2, 3}, "system": {1, 1}, "tolower": {1, 1}, "toupper": {1, 1},
	"rand": {0, 0}, "gensub": {3, 4}, "strtonum": {1, 1}, "mktime": {1, 2}, "strftime": {0, 3}, "systime": {0, 0}, "asort": {1, 3}, "asorti": {1, 3}, "compl": {1, 1}, "lshift": {2, 2}, "rshift": {2, 2}}

// Where a place of the program is: the text it is in, its line there, the line's own text, and how far in it.
func (self *awkSource) place(at int) (where string, line string, column int) {
	at = min(at, len(self.text))
	start := strings.LastIndexByte(self.text[:at], '\n') + 1
	number := strings.Count(self.text[:start], "\n") + 1
	line, _, _ = strings.Cut(self.text[start:], "\n")
	piece := self.pieces[0]
	for _, one := range self.pieces {
		if one.line <= number {
			piece = one
		}
	}
	return fmt.Sprintf("%s:%d", piece.name, number-piece.line+1), line, at - start
}

// A mistake that is shown under the line it is in.
func (self *awkSource) mistakeAt(at int, text string) error {
	where, line, column := self.place(at)
	blanks := strings.Map(func(c rune) rune {
		if c == '\t' {
			return c
		}
		return ' '
	}, line[:min(column, len(line))])
	return &awkMistake{status: 1, text: fmt.Sprintf("%s: %s\n%s: %s: %s^ %s", where, line, self.call.Name, where, blanks, text)}
}

func (self *awkSource) mistake(at int, status int, format string, values ...any) error {
	where, _, _ := self.place(at)
	return &awkMistake{status: status, text: where + ": " + fmt.Sprintf(format, values...)}
}

func isAwkName(c byte, first bool) bool {
	return c == '_' || 'a' <= c|0x20 && c|0x20 <= 'z' || !first && '0' <= c && c <= '9'
}

// Cuts the program into its parts.
func (self *awkSource) read() error {
	text := self.text
	signs := []string{"**=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "==", "<=", ">=", "!=", "!~", ">>", "**", "|&"}
	for at := 0; ; {
		for at < len(text) {
			if c := text[at]; c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
				at += 1
			} else if rest := text[at:]; strings.HasPrefix(rest, "\\\n") || strings.HasPrefix(rest, "\\\r\n") {
				at += strings.IndexByte(rest, '\n') + 1
			} else if c == '#' {
				if end := strings.IndexByte(rest, '\n'); 0 <= end {
					at += end
				} else {
					at = len(text)
				}
			} else {
				break
			}
		}
		if at == len(text) {
			self.tokens = append(self.tokens, awkToken{kind: awkEnd, from: at, to: at})
			return nil
		}
		token, start, c := awkToken{from: at}, at, text[at]
		switch {
		case c == '\n':
			token.kind = awkNewline
			at += 1
		case isAwkName(c, true):
			for at < len(text) && isAwkName(text[at], false) {
				at += 1
			}
			if token.kind = awkName; at < len(text) && text[at] == '(' && !slices.Contains(awkKeywords, text[start:at]) {
				token.kind = awkCall
			}
		case '0' <= c && c <= '9' || c == '.' && at+1 < len(text) && '0' <= text[at+1] && text[at+1] <= '9':
			token.kind = awkNumber
			at += awkNumberSize(text[at:])
		case c == '"':
			token.kind = awkString
			for at += 1; at < len(text) && text[at] != '"' && text[at] != '\n'; at++ {
				if text[at] == '\\' {
					at += 1
				}
			}
			if len(text) <= at || text[at] != '"' {
				return self.mistakeAt(start, "unterminated string")
			}
			at += 1
		case c == '/' && self.beginsRegex():
			token.kind = awkRegex
			inside := false
			for at += 1; at < len(text) && text[at] != '\n' && (inside || text[at] != '/'); at++ {
				switch text[at] {
				case '\\':
					at += 1
				case '[':
					if !inside {
						// a bracket that comes first is one of the set
						if inside = true; at+1 < len(text) && text[at+1] == '^' {
							at += 1
						}
						if at+1 < len(text) && text[at+1] == ']' {
							at += 1
						}
					} else if end := strings.Index(text[at:], ":]"); at+1 < len(text) && text[at+1] == ':' && 0 < end {
						at += end + 1
					}
				case ']':
					inside = false
				}
			}
			if len(text) <= at || text[at] != '/' {
				return self.mistakeAt(start+1, "unterminated regexp")
			}
			at += 1
		default:
			size := 1
			for _, sign := range signs {
				if strings.HasPrefix(text[at:], sign) {
					size = len(sign)
					break
				}
			}
			at += size
		}
		token.to, token.text = at, text[start:at]
		self.tokens = append(self.tokens, token)
	}
}

func awkNumberSize(text string) int {
	at := 0
	digits := func(set string) {
		for at < len(text) && strings.IndexByte(set, text[at]) >= 0 {
			at += 1
		}
	}
	const decimal, hexadecimal = "0123456789", "0123456789abcdefABCDEF"
	if len(text) > 2 && text[0] == '0' && text[1]|0x20 == 'x' && strings.IndexByte(hexadecimal, text[2]) >= 0 {
		at = 2
		digits(hexadecimal)
		return at
	}
	if digits(decimal); at < len(text) && text[at] == '.' {
		at += 1
		digits(decimal)
	}
	if rest := strings.TrimLeft(strings.TrimPrefix(text[at:], "E"), "e"); at < len(text) && text[at]|0x20 == 'e' {
		if sign := strings.TrimLeft(rest, "+-"); len(rest)-len(sign) <= 1 && sign != "" && '0' <= sign[0] && sign[0] <= '9' {
			at += 1 + len(rest) - len(sign)
			digits(decimal)
		}
	}
	return at
}

// Whether a slash begins a pattern where the parts so far end, and doesn't divide.
func (self *awkSource) beginsRegex() bool {
	if len(self.tokens) == 0 {
		return true
	}
	last := self.tokens[len(self.tokens)-1]
	switch last.kind {
	case awkNumber, awkString, awkRegex:
		return false
	case awkName:
		return slices.Contains(awkKeywords, last.text)
	case awkSign:
		return last.text != ")" && last.text != "]" && last.text != "$" && last.text != "++" && last.text != "--"
	}
	return true
}

func (self *awkSource) change(at int, text string) {
	self.tokens[at].becomes, self.tokens[at].changed = text, true
}

func (self *awkSource) is(at int, text string) bool {
	return 0 <= at && at < len(self.tokens) && self.tokens[at].text == text && self.tokens[at].kind != awkString && self.tokens[at].kind != awkRegex
}

// The part that closes the bracket at a place, or the last part of all.
func (self *awkSource) closing(at int) int {
	depth := 0
	for ; at < len(self.tokens); at++ {
		if self.tokens[at].kind != awkSign {
			continue
		}
		switch self.tokens[at].text {
		case "(", "[", "{":
			depth += 1
		case ")", "]", "}":
			if depth -= 1; depth == 0 {
				return at
			}
		}
	}
	return len(self.tokens) - 1
}

// The values of the call at a place: where each begins and ends, and where the call's bracket closes.
func (self *awkSource) values(at int) (values [][2]int, end int) {
	end = self.closing(at + 1)
	from, depth := at+2, 0
	for i := from; i < end; i++ {
		if self.tokens[i].kind != awkSign {
			continue
		}
		switch self.tokens[i].text {
		case "(", "[", "{":
			depth += 1
		case ")", "]", "}":
			depth -= 1
		case ",":
			if depth == 0 {
				values, from = append(values, [2]int{from, i}), i+1
			}
		}
	}
	if from < end {
		values = append(values, [2]int{from, end})
	}
	return values, end
}

// Where the operand that begins at a place ends, as $ takes one: a name with its index, a bracket, a call, or a number.
func (self *awkSource) operandEnd(at int) int {
	for at < len(self.tokens) && slices.Contains([]string{"-", "+", "!", "++", "--", "$"}, self.tokens[at].text) && self.tokens[at].kind == awkSign {
		at += 1
	}
	switch {
	case self.is(at, "("):
		return self.closing(at) + 1
	case self.tokens[at].kind == awkCall:
		return self.closing(at+1) + 1
	case self.is(at+1, "["):
		return self.closing(at+1) + 1
	}
	return min(at+1, len(self.tokens))
}

// The parts of the program that are a pattern's: the values that functions take for one, and what stands after ~.
func (self *awkSource) patternRanges() [][2]int {
	ranges := [][2]int{}
	for i, token := range self.tokens {
		if token.kind == awkSign && (token.text == "~" || token.text == "!~") {
			end, depth := i+1, 0
			for ; end < len(self.tokens)-1; end++ {
				one := self.tokens[end]
				if one.kind == awkNewline || depth == 0 && one.kind == awkName && slices.Contains(awkKeywords, one.text) {
					break
				}
				if one.kind != awkSign {
					continue
				}
				if depth == 0 && slices.Contains([]string{"&&", "||", "?", ":", ",", ";", ")", "}", "]", "{", "~", "!~", "|", ">", "<", "==", "!=", "<=", ">=", ">>"}, one.text) {
					break
				}
				switch one.text {
				case "(", "[":
					depth += 1
				case ")", "]":
					depth -= 1
				}
			}
			ranges = append(ranges, [2]int{i + 1, end})
		}
		if token.kind != awkCall || self.functions[token.text] != 0 {
			continue
		}
		if which, ok := map[string]int{"sub": 0, "gsub": 0, "gensub": 0, "match": 1, "split": 2}[token.text]; ok {
			if values, _ := self.values(i); which < len(values) {
				ranges = append(ranges, values[which])
			}
		}
	}
	return ranges
}

// A text of the program as awk means it, and the letters after a backslash that mean nothing there.
func awkUnescape(text string) (value string, unknown []byte) {
	out := []byte{}
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' || at+1 == len(text) {
			out = append(out, text[at])
			continue
		}
		at += 1
		c := text[at]
		switch found := strings.IndexByte(`abfnrtv\"`, c); {
		case 0 <= found:
			out = append(out, "\a\b\f\n\r\t\v\\\""[found])
		case '0' <= c && c <= '7':
			end := at
			for end < len(text) && end < at+3 && '0' <= text[end] && text[end] <= '7' {
				end += 1
			}
			code, _ := strconv.ParseUint(text[at:end], 8, 16)
			out = append(out, byte(code))
			at = end - 1
		case c == 'x' && at+1 < len(text) && strings.IndexByte("0123456789abcdefABCDEF", text[at+1]) >= 0:
			end := at + 1
			for end < len(text) && end < at+3 && strings.IndexByte("0123456789abcdefABCDEF", text[end]) >= 0 {
				end += 1
			}
			code, _ := strconv.ParseUint(text[at+1:end], 16, 16)
			out = append(out, byte(code))
			at = end - 1
		case c == '\n':
		default:
			out, unknown = append(out, c), append(unknown, c)
		}
	}
	return string(out), unknown
}

// A text between quotes that awk reads as it is.
func awkQuoted(text string) string {
	out := strings.Builder{}
	out.WriteByte('"')
	for _, c := range []byte(text) {
		switch {
		case c == '"' || c == '\\':
			out.WriteString(`\` + string(c))
		case c == '\n':
			out.WriteString(`\n`)
		case c < ' ' || 0x7f <= c:
			fmt.Fprintf(&out, `\%03o`, c)
		default:
			out.WriteByte(c)
		}
	}
	out.WriteByte('"')
	return out.String()
}

// A pattern in the words of Go's engine, which GoAWK matches with. GNU's \y, \< and \> are written otherwise there.
func (self *awkSource) pattern(text string) (string, error) {
	compiled, err := regexArgs{kind: regexExtended, ignoreCase: self.ignoreCase, bytes: !self.call.unicode(), settings: self.call.Settings}.compile(awkPattern(text))
	if err != nil {
		return "", err
	}
	if compiled.fast == nil {
		return text, nil
	}
	return compiled.fast.String(), nil
}

// A pattern with the characters that a backslash writes in awk, whose \b is a backspace and whose \y is what others
// write \b for.
func awkPattern(text string) string {
	if strings.IndexByte(text, '\\') < 0 {
		return text
	}
	out := strings.Builder{}
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' || at+1 == len(text) {
			out.WriteByte(text[at])
			continue
		}
		end := at + 2
		switch c := text[at+1]; {
		case c == 'y':
			out.WriteString(`\b`)
			at += 1
			continue
		case strings.IndexByte(`abfnrtv/"&`, c) >= 0:
		case '0' <= c && c <= '7':
			for end < len(text) && end < at+4 && '0' <= text[end] && text[end] <= '7' {
				end += 1
			}
		case c == 'x':
			for end < len(text) && end < at+4 && strings.IndexByte("0123456789abcdefABCDEF", text[end]) >= 0 {
				end += 1
			}
		default:
			out.WriteString(text[at:end])
			at += 1
			continue
		}
		value, _ := awkUnescape(text[at:end])
		if len(value) == 1 && strings.IndexByte(`\.[]()*+?{}|^$`, value[0]) >= 0 {
			out.WriteByte('\\')
		}
		out.WriteString(value)
		at = end - 1
	}
	return out.String()
}

// The same for a part of a pattern, which can't be read by itself.
func (self *awkSource) patternPart(text string) string {
	return strings.NewReplacer(`\\`, `\\`, `\<`, `\b`, `\>`, `\b`, `\y`, `\b`, "\\`", `\A`, `\'`, `\z`).Replace(text)
}

// Writes the program in words that GoAWK knows.
func (self *awkSource) rewrite() error {
	self.functions = map[string]int{}
	for i, token := range self.tokens {
		if token.text != "function" && token.text != "func" || token.kind != awkName {
			continue
		}
		if self.change(i, "function"); i+2 < len(self.tokens) && self.is(i+2, "(") {
			name := self.tokens[i+1].text
			if _, ok := self.functions[name]; ok {
				return self.mistake(self.tokens[i+1].from, 1, "error: function name `%s' previously defined", name)
			}
			values, _ := self.values(i + 1)
			// one more, so that a function without values is told from none
			self.functions[name] = len(values) + 1
		}
	}
	for i, token := range self.tokens {
		if err := self.refuse(i, token); err != nil {
			return err
		}
	}
	if err := self.settings(); err != nil {
		return err
	}
	for _, part := range self.patternRanges() {
		alone := part[1] == part[0]+1
		for i := part[0]; i < part[1]; i++ {
			if self.tokens[i].kind != awkString {
				continue
			}
			value, _ := awkUnescape(self.tokens[i].text[1 : len(self.tokens[i].text)-1])
			switch pattern, err := self.pattern(value); {
			case !alone:
				self.change(i, awkQuoted(self.patternPart(value)))
			case err == nil && (1 < len(value) || self.ignoreCase && value != " "):
				self.change(i, awkQuoted(pattern))
			}
		}
		if self.ignoreCase && !(alone && (self.tokens[part[0]].kind == awkRegex || self.tokens[part[0]].kind == awkString)) {
			self.tokens[part[0]].before += "__folded("
			self.tokens[part[1]-1].after += ")"
		}
	}
	if self.keepsReturns && !self.cuts {
		// a field that is set stays GoAWK's
		self.cuts = !slices.ContainsFunc(self.tokens, func(token awkToken) bool { return token.kind == awkName && token.text == "FS" })
		for i, token := range self.tokens {
			if token.kind == awkSign && token.text == "$" && !self.is(i+1, "0") && self.isSet(i, self.operandEnd(i+1)) || token.kind == awkName && token.text == "NF" && self.isSet(i, i+1) {
				self.cuts = false
			}
		}
	}
	for i := range self.tokens {
		if err := self.rewriteToken(i); err != nil {
			return err
		}
	}
	if self.ignoreCase {
		for i, token := range self.tokens {
			if (token.text == "==" || token.text == "!=") && token.kind == awkSign && 0 < i && (self.tokens[i-1].kind == awkString || self.tokens[i+1].kind == awkString) {
				where, _, _ := self.place(token.from)
				self.warnings = append(self.warnings, fmt.Sprintf("%s: warning: IGNORECASE holds for patterns here, and not for `%s'", where, token.text))
				break
			}
		}
	}
	return nil
}

// Refuses what GoAWK has no like of. Passed by, it would give a wrong answer without a word.
func (self *awkSource) refuse(at int, token awkToken) error {
	unsupported := func(what string) error {
		return self.mistake(token.from, 2, "fatal: %s isn't supported here", what)
	}
	switch token.kind {
	case awkName, awkCall:
		switch token.text {
		case "switch":
			if self.functions["switch"] == 0 {
				return unsupported("switch")
			}
		case "typeof", "isarray", "bindtextdomain", "dcgettext", "dcngettext", "patsplit":
			if token.kind == awkCall && self.functions[token.text] == 0 {
				return unsupported(token.text + "()")
			}
		}
	case awkSign:
		switch token.text {
		case "|&":
			return unsupported("|&, a command that is both written to and read from,")
		case "@":
			if next := self.tokens[at+1].text; next == "load" || next == "namespace" {
				return unsupported("@" + next)
			}
			return unsupported("a call of a function by a name in a variable")
		case "[":
			if self.is(at-1, "]") {
				return unsupported("an array of arrays")
			}
		}
	}
	return nil
}

// Reads what the program and the command line set of GNU's own variables.
func (self *awkSource) settings() error {
	if value, ok := self.given["IGNORECASE"]; ok {
		self.ignoreCase = value != "" && value != "0"
	}
	_, setsPatterns := self.given["FPAT"]
	_, setsWidths := self.given["FIELDWIDTHS"]
	self.cuts = setsPatterns || setsWidths
	inBegin, depth := false, 0
	for i, token := range self.tokens {
		if token.kind == awkSign {
			switch token.text {
			case "{":
				if depth += 1; depth == 1 {
					inBegin = self.is(i-1, "BEGIN")
				}
			case "}":
				depth -= 1
			}
		}
		if token.kind != awkName {
			continue
		}
		switch token.text {
		case "FPAT", "FIELDWIDTHS":
			self.cuts = true
		case "BEGINFILE", "ENDFILE":
			self.marks = true
		case "IGNORECASE":
			if !self.is(i+1, "=") {
				continue
			}
			value := self.tokens[i+2]
			isOn := value.kind == awkNumber && strings.Trim(value.text, "0.") != "" || value.kind == awkString && value.text != `""`
			if !isOn || !inBegin || depth != 1 {
				return self.mistake(token.from, 2, "fatal: IGNORECASE can only be set to 1 for the whole program here, in BEGIN or with -v")
			}
			self.ignoreCase = true
		}
	}
	if self.marks {
		for _, token := range self.tokens {
			if _, given := self.given["RS"]; given || token.kind == awkName && token.text == "RS" {
				return self.mistake(token.from, 2, "fatal: BEGINFILE and ENDFILE with an RS of one's own aren't supported here")
			}
		}
	}
	return nil
}

func (self *awkSource) rewriteToken(at int) error {
	token := &self.tokens[at]
	switch token.kind {
	case awkNumber:
		// 010 is eight in a program, and 0x11 seventeen
		if digits := token.text; 1 < len(digits) && digits[0] == '0' && (strings.Trim(digits, "01234567") == "" || digits[1]|0x20 == 'x') {
			if value, err := strconv.ParseUint(digits, 0, 64); err == nil {
				self.change(at, strconv.FormatUint(value, 10))
			}
		}
	case awkString:
		if token.changed {
			break
		}
		value, unknown := awkUnescape(token.text[1 : len(token.text)-1])
		if 0 < len(unknown) {
			where, _, _ := self.place(token.from)
			for _, c := range unknown {
				self.warnings = append(self.warnings, fmt.Sprintf("%s: warning: escape sequence `\\%c' treated as plain `%c'", where, c, c))
			}
			self.change(at, awkQuoted(value))
		}
	case awkRegex:
		pattern, err := self.pattern(strings.ReplaceAll(token.text[1:len(token.text)-1], `\/`, `/`))
		if err != nil {
			return self.mistake(token.from, 1, "error: %s: %s", err, token.text)
		}
		if token.becomes == "" {
			self.change(at, "/"+strings.NewReplacer(`\\`, `\\`, `\/`, `\/`, `/`, `\/`, "\n", `\n`).Replace(pattern)+"/")
		} else {
			// what a function of ours takes comes to it as a text, for a pattern would be matched against $0
			self.change(at, awkQuoted(token.text[1:len(token.text)-1]))
		}
	case awkName:
		return self.rewriteName(at)
	case awkCall:
		return self.rewriteCall(at)
	case awkSign:
		if token.text == "$" {
			return self.rewriteField(at)
		}
		if (token.text == "/" || token.text == "%") && 0 < at && self.tokens[at-1].kind == awkNumber && self.tokens[at+1].kind == awkNumber && strings.Trim(self.tokens[at+1].text, "0.") == "" {
			how := map[string]string{"/": "", "%": " in `%'"}[token.text]
			return self.mistake(token.from, 1, "error: division by zero attempted%s", how)
		}
	}
	return nil
}

// Whether what stands between two places is set there, and not only read.
func (self *awkSource) isSet(from int, to int) bool {
	assigns := []string{"=", "+=", "-=", "*=", "/=", "%=", "^=", "**=", "++", "--"}
	return slices.ContainsFunc(assigns, func(sign string) bool { return self.is(to, sign) }) || self.is(from-1, "++") || self.is(from-1, "--") || self.is(from-1, "getline")
}

// $, which GoAWK counts from the end for a number below 0, and which goes by FPAT where there is one.
func (self *awkSource) rewriteField(at int) error {
	end := self.operandEnd(at + 1)
	if self.is(at+1, "0") {
		return nil
	}
	if self.cuts {
		if self.isSet(at, end) {
			return self.mistake(self.tokens[at].from, 2, "fatal: a field can't be set here while FPAT or FIELDWIDTHS cut them")
		}
		self.change(at, "")
		self.tokens[at+1].before = "__field(" + self.tokens[at+1].before
		self.tokens[end-1].after += ")"
		return nil
	}
	below := false
	for i := at + 1; i < end; i++ {
		below = below || self.is(i, "-") || self.is(i, "--")
	}
	if below {
		self.tokens[at+1].before = "__index(" + self.tokens[at+1].before
		self.tokens[end-1].after += ")"
	}
	return nil
}

func (self *awkSource) rewriteName(at int) error {
	token := &self.tokens[at]
	switch token.text {
	case "printf":
		self.rewriteFormat(at)
	case "NF":
		if self.cuts {
			if self.isSet(at, at+1) {
				return self.mistake(token.from, 2, "fatal: NF can't be set here while FPAT or FIELDWIDTHS cut the fields")
			}
			self.change(at, "__count()")
		}
	case "for":
		// for (key in array), whose order GoAWK leaves to chance
		if !self.is(at+1, "(") || self.tokens[at+2].kind != awkName || !self.is(at+3, "in") || self.tokens[at+4].kind != awkName || !self.is(at+5, ")") {
			return nil
		}
		handle := fmt.Sprintf("__loop%d", self.loops)
		self.loops += 1
		key, array := self.tokens[at+2].text, self.tokens[at+4].text
		self.change(at+2, fmt.Sprintf("%s = __keys(%s, PROCINFO[\"sorted_in\"], %s); __more(%s) && ((%s = __next(%s)) || 1);", handle, array, handle, handle, key, handle))
		self.change(at+3, "")
		self.change(at+4, "")
		// one of a function is its own, so that it may call itself
		for i := at; 0 <= i; i-- {
			if self.tokens[i].kind != awkName || self.tokens[i].text != "function" && self.tokens[i].text != "func" || !self.is(i+2, "(") {
				continue
			}
			if values, end := self.values(i + 1); at < self.closing(self.openBrace(end)) {
				if 0 < len(values) || self.tokens[end].before != "" {
					self.tokens[end].before += ", "
				}
				self.tokens[end].before += handle
			}
			break
		}
	}
	return nil
}

// Whether the program has a rule for its input, and not only what is done before that.
func (self *awkSource) readsInput() bool {
	for i := 0; i < len(self.tokens); i++ {
		token := self.tokens[i]
		if token.kind == awkNewline || token.kind == awkEnd || self.is(i, ";") {
			continue
		}
		if token.kind != awkName || !slices.Contains([]string{"BEGIN", "function", "func"}, token.text) {
			return true
		}
		i = self.closing(self.openBrace(i))
	}
	return false
}

// The brace that opens after a place.
func (self *awkSource) openBrace(at int) int {
	for at < len(self.tokens)-1 && !self.is(at, "{") {
		at += 1
	}
	return at
}

func (self *awkSource) rewriteCall(at int) error {
	token := &self.tokens[at]
	name := token.text
	if self.functions[name] != 0 {
		return nil
	}
	values, end := self.values(at)
	counts, known := awkValueCounts[name]
	if known && (len(values) < counts[0] || 0 <= counts[1] && counts[1] < len(values)) {
		return self.mistakeAt(self.tokens[end].from, fmt.Sprintf("%d is invalid as number of arguments for %s", len(values), name))
	}
	// a pattern as a text, where one of ours takes it
	asText := func(which int) {
		if one := values[which]; one[1] == one[0]+1 && self.tokens[one[0]].kind == awkRegex {
			self.change(one[0], "text")
		}
	}
	text := func(which int) string {
		out := []string{}
		for i := values[which][0]; i < values[which][1]; i++ {
			out = append(out, self.tokens[i].text)
		}
		return strings.Join(out, " ")
	}
	more := func(added string) { self.tokens[end].before += added }
	switch name {
	case "printf", "sprintf":
		self.rewriteFormat(at)
	case "log", "sqrt", "strtonum":
		self.change(at, "__"+name)
	case "toupper", "tolower":
		if !self.call.unicode() {
			self.change(at, "__"+name)
		}
	case "fflush":
		if len(values) == 1 && slices.Contains([]string{`"/dev/stdout"`, `"/dev/stderr"`, `""`}, text(0)) {
			self.change(values[0][0], "")
		}
	case "gensub":
		self.change(at, "__gensub")
		if asText(0); len(values) == 3 {
			more(", $0")
		}
	case "match":
		if len(values) == 3 {
			self.change(at, "__match")
			asText(1)
		}
	case "split":
		if len(values) == 4 {
			self.change(at, "__split")
			asText(2)
		}
	case "asort", "asorti":
		self.change(at, "__"+name)
		switch len(values) {
		case 1:
			more(", " + text(0) + `, ""`)
		case 2:
			more(`, ""`)
		}
	}
	return nil
}

// The parts of the program that BEGINFILE and ENDFILE name, taken out of it.
func (self *awkSource) takeBlocks(name string) string {
	out := strings.Builder{}
	for i := 0; i < len(self.tokens); i++ {
		if !self.is(i, name) || !self.is(i+1, "{") {
			continue
		}
		end := self.closing(i + 1)
		for j := i; j <= end; j++ {
			if i+1 < j && j < end {
				out.WriteString(self.tokens[j].output() + " ")
			}
			self.tokens[j] = awkToken{kind: awkSign, from: self.tokens[j].from, to: self.tokens[j].to, changed: true}
		}
		out.WriteString("\n")
	}
	return out.String()
}

func (self *awkToken) output() string {
	text := self.text
	if self.changed {
		text = self.becomes
	}
	return self.before + text + self.after
}

// Lines that stand where a file begins and ends, where the program is to be told. No file has them.
const (
	awkFileBegins = "\x01\x02ur: a file begins\x02\x01"
	awkFileEnds   = "\x01\x02ur: a file ends\x02\x01"
)

// The program as GoAWK gets it, with the functions that it asks for after it.
func (self *awkSource) output(inPlace bool, notesRecords bool) string {
	out := strings.Builder{}
	if self.marks {
		begins, ends := self.takeBlocks("BEGINFILE"), self.takeBlocks("ENDFILE")
		if inPlace {
			begins, ends = "__place(FILENAME)\n"+begins, ends+"fflush(); __placed()\n"
		}
		fmt.Fprintf(&out, "$0 == %s { NR--; FNR--; $0 = \"\"; ERRNO = __error(); %s; __check(); next }\n", awkQuoted(awkFileBegins), begins)
		fmt.Fprintf(&out, "$0 == %s { NR--; FNR--; $0 = __line; %s; next }\n{ __line = $0 }\n", awkQuoted(awkFileEnds), ends)
	}
	if notesRecords && self.readsInput() {
		// where the program was, for the word on a mistake
		out.WriteString("{ __record[1] = FNR }\n")
	}
	last := 0
	for i := range self.tokens {
		token := &self.tokens[i]
		// what stands between the parts stays, so that a mistake is found where it is
		if between := self.text[last:token.from]; strings.Contains(between, "\n") {
			out.WriteString(strings.Repeat("\\\n", strings.Count(between, "\n")))
		} else if last < token.from {
			out.WriteByte(' ')
		}
		self.places = append(self.places, [2]int{out.Len() + len(token.before), i})
		out.WriteString(token.output())
		last = token.to
	}
	return out.String() + "\n" + awkFunctions + self.sorter()
}

// The program's own functions as an order of keys, by their names.
func (self *awkSource) sorter() string {
	out := strings.Builder{}
	out.WriteString("function __order(name, x, xv, y, yv) {\n")
	for name, count := range self.functions {
		if count == 5 {
			fmt.Fprintf(&out, "\tif (name == \"%s\") return %s(x, xv, y, yv)\n", name, name)
		}
	}
	out.WriteString("\t__noorder(name)\n}\n")
	return out.String()
}

// Functions that GNU's awk has and GoAWK hasn't, in awk's own words where they fill arrays.
const awkFunctions = `
function __keys(a, how, h, k, low, high, mid, isOwn) {
	h = __open(how, h)
	isOwn = how != "" && substr(how, 1, 1) != "@"
	for (k in a) {
		if (!isOwn) {
			if (substr(how, 1, 4) == "@val") __add(h, k, a[k], a[k] == a[k] + 0)
			else __add(h, k, "", 0)
			continue
		}
		low = 1
		high = __size(h) + 1
		while (low < high) {
			mid = int((low + high) / 2)
			if (__order(how, k, a[k], __at(h, mid), a[__at(h, mid)]) < 0) high = mid
			else low = mid + 1
		}
		__put(h, low, k)
	}
	__sort(h)
	return h
}
function __asort(a, b, how, h, n, i, t) {
	h = __keys(a, how == "" ? "@val_type_asc" : how)
	n = __size(h)
	for (i = 1; i <= n; i++) t[i] = a[__at(h, i)]
	delete b
	for (i = 1; i <= n; i++) b[i] = t[i]
	return n
}
function __asorti(a, b, how, h, n, i) {
	h = __keys(a, how == "" ? "@ind_str_asc" : how)
	n = __size(h)
	delete b
	for (i = 1; i <= n; i++) b[i] = __at(h, i)
	return n
}
function __match(s, p, m, n, i) {
	n = __find(s, p)
	delete m
	RSTART = __groupstart(0)
	RLENGTH = __grouplength(0)
	for (i = 0; i < n; i++) if (0 < __groupstart(i)) {
		m[i] = __group(i)
		m[i, "start"] = __groupstart(i)
		m[i, "length"] = __grouplength(i)
	}
	return RSTART
}
function __split(s, a, p, between, n, i) {
	n = __cut(s, p)
	delete between
	split(__pieces(), a, "\037")
	for (i = 0; i <= n; i++) if (__isbetween(i)) between[i] = __between(i)
	return n
}
function __load() {
	if (__loaded && __cutline == $0) return
	__loaded = 1
	__cutline = $0
	__cutcount = __fields($0, FPAT, FIELDWIDTHS, FS)
	split(__pieces(), __cutfields, "\037")
}
function __field(i) {
	i = __index(i)
	if (i == 0) return $0
	__load()
	return i <= __cutcount ? __cutfields[i] : ""
}
function __count() {
	__load()
	return __cutcount
}
`

// Reads what GoAWK says of a program, in GNU's words and at its place in the program as it was given.
func (self *awkSource) explain(text string, err error) error {
	mistake := (*parser.ParseError)(nil)
	if !errors.As(err, &mistake) {
		return err
	}
	at := 0
	for range mistake.Position.Line - 1 {
		at += strings.IndexByte(text[at:], '\n') + 1
	}
	at += mistake.Position.Column - 1
	index := 0
	for _, place := range self.places {
		if place[0] <= at {
			index = place[1]
		}
	}
	token, said := self.tokens[index], mistake.Message
	quoted := func() string {
		_, rest, _ := strings.Cut(said, `"`)
		name, _, _ := strings.Cut(rest, `"`)
		return name
	}
	switch {
	case strings.HasPrefix(said, "undefined function"):
		return self.mistake(token.from, 2, "fatal: function `%s' not defined", quoted())
	case strings.HasPrefix(said, "can't use scalar"):
		return self.mistake(token.from, 2, "fatal: attempt to use scalar `%s' as an array", quoted())
	case strings.HasPrefix(said, "can't use array"):
		return self.mistake(token.from, 2, "fatal: attempt to use array `%s' in a scalar context", quoted())
	case strings.HasPrefix(said, "next can't be"), strings.HasPrefix(said, "nextfile can't be"):
		block := "BEGIN"
		for i := index; 0 <= i; i-- {
			if self.is(i, "BEGIN") || self.is(i, "END") {
				block = self.tokens[i].text
				break
			}
		}
		word, _, _ := strings.Cut(said, " ")
		return self.mistake(token.from, 1, "error: `%s' used in %s action", word, block)
	case strings.HasPrefix(said, "return must be"):
		return self.mistakeAt(token.from, "`return' used outside function context")
	case strings.HasPrefix(said, "break must be"):
		return self.mistake(token.from, 1, "error: `break' is not allowed outside a loop or switch")
	case strings.HasPrefix(said, "continue must be"):
		return self.mistake(token.from, 1, "error: `continue' is not allowed outside a loop")
	case strings.HasPrefix(said, "expected"), strings.HasPrefix(said, "unexpected"):
		if token.kind == awkEnd || token.kind == awkNewline {
			end := len(strings.TrimRight(self.text[:token.from], "\n"))
			return self.mistakeAt(end, "unexpected newline or end of string")
		}
		return self.mistakeAt(token.from, "syntax error")
	}
	return self.mistake(token.from, 1, "error: %s", said)
}

// C's sizes of numbers, which say nothing in awk.
const awkFormatSizes = "hlLjztP"

// Where the conversion that a % begins ends in a format, how many values it takes, and whether gawk knows it.
func awkConversion(format string, at int) (end int, values int, known bool) {
	for at += 1; at < len(format) && strings.IndexByte("-+ #0123456789.*'"+awkFormatSizes, format[at]) >= 0; at++ {
		if format[at] == '*' {
			values += 1
		}
	}
	switch {
	case at == len(format):
		return at, values, false
	case format[at] == '%':
		return at + 1, values, true
	}
	return at + 1, values + 1, strings.IndexByte("diouxXeEfFgGaAcs$", format[at]) >= 0
}

// A format in which each % that begins no conversion stands for itself, as in "100%\n". GoAWK ends the program there.
func awkFormat(format string) string {
	if !strings.Contains(format, "%") {
		return format
	}
	out := strings.Builder{}
	for at := 0; at < len(format); {
		if format[at] != '%' {
			out.WriteByte(format[at])
			at += 1
			continue
		}
		end, _, known := awkConversion(format, at)
		if known {
			for _, c := range []byte(format[at : end-1]) {
				if strings.IndexByte(awkFormatSizes, c) < 0 {
					out.WriteByte(c)
				}
			}
			out.WriteByte(format[end-1])
		} else {
			out.WriteString("%" + format[at:end])
		}
		at = end
	}
	return out.String()
}

// The format of a printf or sprintf, as GoAWK takes one.
func (self *awkSource) rewriteFormat(at int) {
	ends := func(i int) bool {
		return self.tokens[i].kind == awkNewline || self.tokens[i].kind == awkEnd ||
			slices.ContainsFunc([]string{";", "}", ">", ">>", "|", "|&"}, func(sign string) bool { return self.is(i, sign) })
	}
	from, to := at+1, at+1
	if self.is(at+1, "(") && (self.tokens[at].text == "sprintf" || ends(self.closing(at+1)+1)) {
		values, _ := self.values(at)
		if len(values) == 0 {
			return
		}
		from, to = values[0][0], values[0][1]
	} else {
		for depth := 0; to < len(self.tokens) && (0 < depth || !ends(to) && !self.is(to, ",")); to++ {
			switch {
			case self.is(to, "("), self.is(to, "["):
				depth += 1
			case self.is(to, ")"), self.is(to, "]"):
				depth -= 1
			}
		}
	}
	if to <= from || len(self.tokens) < to {
		return
	}
	if first := self.tokens[from]; to == from+1 && first.kind == awkString {
		format, _ := awkUnescape(first.text[1 : len(first.text)-1])
		if whole := awkFormat(format); whole != format {
			self.change(from, awkQuoted(whole))
		}
		return
	}
	self.tokens[from].before = "__format(" + self.tokens[from].before
	self.tokens[to-1].after += ")"
}

// The first printf or sprintf of the program with fewer values than its format asks for, as a text that stands in it, and
// how far in it the first is that lacks one.
func (self *awkSource) shortFormat() (format string, at int, ok bool) {
	for i, token := range self.tokens {
		if token.text != "printf" && token.text != "sprintf" || token.kind != awkName && token.kind != awkCall {
			continue
		}
		first, count := i+1, 0
		if self.is(first, "(") {
			first += 1
		}
		if self.tokens[first].kind != awkString {
			continue
		}
		depth := 0
		for j := first + 1; j < len(self.tokens) && self.tokens[j].kind != awkNewline && 0 <= depth && !(depth == 0 && (self.is(j, ";") || self.is(j, "}") || self.is(j, ">") || self.is(j, "|"))); j++ {
			switch {
			case self.is(j, "("), self.is(j, "["):
				depth += 1
			case self.is(j, ")"), self.is(j, "]"):
				depth -= 1
			case self.is(j, ",") && depth == 0:
				count += 1
			}
		}
		format, _ := awkUnescape(self.tokens[first].text[1 : len(self.tokens[first].text)-1])
		for at := 0; at < len(format); at++ {
			if format[at] != '%' {
				continue
			}
			end, values, known := awkConversion(format, at)
			if at = end - 1; known {
				if count -= values; count < 0 {
					return format, at, true
				}
			}
		}
	}
	return "", 0, false
}

// Puts in the files that @include names.
func (self *awkSource) include(ctx context.Context, text string, depth int) (string, error) {
	out := strings.Builder{}
	for line := range strings.Lines(text) {
		name, ok := strings.CutPrefix(strings.TrimSpace(line), "@include")
		if name = strings.TrimSpace(name); !ok || len(name) < 2 || name[0] != '"' {
			out.WriteString(line)
			continue
		}
		name, _, _ = strings.Cut(name[1:], `"`)
		content, err := self.library(ctx, name)
		if err != nil || self.call.Settings.ScriptDepth < depth {
			return "", self.mistake(0, 1, "error: cannot open source file `%s' for reading: %s", name, errorText(err))
		}
		if content, err = self.include(ctx, content, depth+1); err != nil {
			return "", err
		}
		out.WriteString(strings.TrimSuffix(content, "\n") + "\n")
	}
	return out.String(), nil
}

// A file of awk functions by its name, with or without its ending.
func (self *awkSource) library(ctx context.Context, name string) (string, error) {
	content, err := self.call.scriptFile(ctx, name)
	if err != nil {
		if more, moreErr := self.call.scriptFile(ctx, name+".awk"); moreErr == nil {
			return more, nil
		}
	}
	return content, err
}
