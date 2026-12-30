package bash

import (
	"fmt"
	"slices"
	"strings"
)

// Reads a script by bash's own grammar, only where the parser wouldn't take it. It finds either the first thing that
// bash doesn't take, to say it in bash's words, or what bash takes and the parser doesn't, which repair then writes in
// another way.
type syntaxReader struct {
	text string
	at   int
	// Extended patterns such as @(a|b) are words.
	extended bool

	token syntaxToken
	// Where the line of commands began that is being read. What is before it has run in bash.
	begin int
	// How many commands are open around the one that is read: 0 is the script itself.
	depth int
	// Here-documents whose text begins on the next line.
	documents []syntaxDocument
	// The text ended before a here-document did.
	openDocument bool
	spans        []syntaxSpan
}

type syntaxKind int

const (
	syntaxWord syntaxKind = iota
	syntaxOperator
	syntaxNewline
	syntaxEnd
)

type syntaxToken struct {
	kind syntaxKind
	text string
	// Where it begins and ends.
	at, end int
}

type syntaxDocument struct {
	word string
	tabs bool
}

// A part of a script that bash judges only as it runs: an expression, a parameter or a subscript.
type syntaxSpan struct {
	kind spanKind
	// The whole and what is within its brackets.
	at, end           int
	innerAt, innerEnd int
}

type spanKind int

const (
	// $((...))
	spanExpansion spanKind = iota
	// ((...))
	spanCommand
	// ${...}
	spanParameter
	// name[...]=
	spanSubscript
	// let without a word
	spanLet
	// A word after export and its like that is no name.
	spanDeclared
	// A return before the end of a line, in a word and within quotes.
	spanReturn
	spanQuotedReturn
)

// What bash doesn't take of a script.
type syntaxMistake struct {
	lines []string
	// Where the line of commands began that has it.
	begin int
	// 2, or 1 for a mistake within an array.
	status int
	// The quote that is never closed, 0 for another mistake, and where it stands.
	mark   byte
	markAt int
}

// The reserved words of the shell, which are so only where a command begins.
var reservedWords = []string{"!", "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "in", "select", "then", "until", "while", "{", "}", "time", "[[", "]]"}

// Reads the whole script and answers its first mistake, nil for none.
func (self *syntaxReader) mistake() *syntaxMistake { return self.guarded(self.script) }

// Answers the mistake that ends a reading, nil for none.
func (self *syntaxReader) guarded(read func()) (mistake *syntaxMistake) {
	defer func() {
		if caught := recover(); caught != nil {
			found, ok := caught.(*syntaxMistake)
			if !ok {
				panic(caught)
			}
			mistake = found
		}
	}()
	read()
	return nil
}

func (self *syntaxReader) script() {
	self.advance()
	for self.token.kind != syntaxEnd {
		self.begin = self.token.at
		if self.token.kind == syntaxNewline {
			self.advance()
			continue
		}
		for self.token.kind != syntaxNewline && self.token.kind != syntaxEnd {
			self.andOr()
			if self.token.kind == syntaxOperator && (self.token.text == ";" || self.token.text == "&") {
				self.advance()
				continue
			}
			if self.token.kind != syntaxNewline && self.token.kind != syntaxEnd {
				self.unexpected()
			}
		}
	}
}

func (self *syntaxReader) line(at int) int {
	return 1 + strings.Count(self.text[:min(at, len(self.text))], "\n")
}

// The line after the last, where the end of a script is.
func (self *syntaxReader) endLine() int {
	return 2 + strings.Count(strings.TrimSuffix(self.text, "\n"), "\n")
}

func (self *syntaxReader) fail(lines ...string) {
	panic(&syntaxMistake{lines: lines, begin: self.begin, status: StatusUsage})
}

// The line of the script that a place is on, as bash shows it.
func (self *syntaxReader) shown(at int) string {
	at = min(at, len(self.text))
	begin := strings.LastIndexByte(self.text[:at], '\n') + 1
	line, _, _ := strings.Cut(self.text[begin:], "\n")
	return fmt.Sprintf("line %d: `%s'", self.line(at), line)
}

func (self *syntaxReader) unexpected() {
	if self.token.kind == syntaxEnd {
		self.fail(fmt.Sprintf("line %d: syntax error: unexpected end of file", self.endLine()))
	}
	text := self.token.text
	if self.token.kind == syntaxNewline {
		text = "newline"
	}
	self.fail(fmt.Sprintf("line %d: syntax error near unexpected token `%s'", self.line(self.token.at), text), self.shown(self.token.at))
}

func (self *syntaxReader) unclosed(end byte, line int) {
	self.fail(fmt.Sprintf("line %d: unexpected EOF while looking for matching `%c'", line, end))
}

// unclosed, for a quote that stands at a place.
func (self *syntaxReader) unclosedQuote(quote byte, line int, at int) {
	panic(&syntaxMistake{lines: []string{fmt.Sprintf("line %d: unexpected EOF while looking for matching `%c'", line, quote)}, begin: self.begin, status: StatusUsage,
		mark: quote, markAt: at})
}

func (self *syntaxReader) peek(ahead int) byte {
	if self.at+ahead < len(self.text) {
		return self.text[self.at+ahead]
	}
	return 0
}

func (self *syntaxReader) has(text string) bool { return strings.HasPrefix(self.text[self.at:], text) }

// The operators of the shell, the longest first.
var syntaxOperators = []string{";;&", "<<<", "<<-", "&>>", ";;", ";&", "&&", "||", "|&", ">>", "<<", "<&", ">&", "<>", ">|", "&>", ";", "&", "|", "(", ")", "<", ">"}

func (self *syntaxReader) advance() {
	for self.at < len(self.text) {
		switch {
		case self.peek(0) == ' ' || self.peek(0) == '\t' || self.peek(0) == 0:
			self.at += 1
			continue
		case self.has("\\\n"):
			self.at += 2
			continue
		case self.peek(0) == '#':
			for self.at < len(self.text) && self.peek(0) != '\n' {
				self.at += 1
			}
			continue
		}
		break
	}
	self.token = syntaxToken{kind: syntaxEnd, at: self.at, end: self.at}
	if self.at == len(self.text) {
		return
	}
	if self.peek(0) == '\n' {
		self.token.kind = syntaxNewline
		self.at += 1
		self.token.end = self.at
		self.skipDocuments()
		return
	}
	if !self.has("<(") && !self.has(">(") {
		for _, operator := range syntaxOperators {
			if self.has(operator) {
				self.at += len(operator)
				self.token = syntaxToken{kind: syntaxOperator, text: operator, at: self.token.at, end: self.at}
				return
			}
		}
	}
	begin := self.at
	self.word()
	self.token = syntaxToken{kind: syntaxWord, text: self.text[begin:self.at], at: begin, end: self.at}
}

func (self *syntaxReader) skipDocuments() {
	documents := self.documents
	self.documents = nil
	for _, document := range documents {
		closed := false
		for self.at < len(self.text) {
			line, _, ended := strings.Cut(self.text[self.at:], "\n")
			if strings.HasSuffix(line, "\r") {
				self.spans = append(self.spans, syntaxSpan{kind: spanQuotedReturn, at: self.at + len(line) - 1, end: self.at + len(line)})
			}
			self.at += len(line)
			if ended {
				self.at += 1
			}
			if document.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			if line == document.word {
				closed = true
				break
			}
		}
		self.openDocument = self.openDocument || !closed
	}
}

// A word up to a space or an operator, with all that is quoted or substituted in it.
func (self *syntaxReader) word() {
	begin := self.at
	for self.at < len(self.text) {
		c := self.peek(0)
		switch {
		case c == '\\':
			self.at = min(self.at+2, len(self.text))
		case c == '\'':
			self.single()
		case c == '"':
			self.double()
		case c == '`':
			self.back()
		case c == '$':
			self.dollar(false)
		case self.has("<(") || self.has(">("):
			self.at += 2
			self.commands()
		case c == '[' && self.at != begin && isVariableName(self.text[begin:self.at]):
			self.subscript(begin)
		case c == '(' && self.at != begin && self.isArrayName(begin):
			self.array()
		case self.extended && c == '(' && self.at != begin && strings.IndexByte("?*+@!", self.text[self.at-1]) >= 0:
			self.matched('(', ')')
		case c == '\r' && self.peek(1) == '\n':
			self.spans = append(self.spans, syntaxSpan{kind: spanReturn, at: self.at, end: self.at + 1})
			self.at += 1
		case strings.IndexByte(" \t\n;&|()<>", c) >= 0:
			return
		default:
			self.at += 1
		}
	}
}

func isVariableName(text string) bool {
	if text == "" || !isNameStart(text[0]) {
		return false
	}
	for i := range len(text) {
		if !isNameByte(text[i]) {
			return false
		}
	}
	return true
}

// Whether what is read so far is a name with = or +=, so that a list of values may follow.
func (self *syntaxReader) isArrayName(begin int) bool {
	name, ok := strings.CutSuffix(self.text[begin:self.at], "=")
	name = strings.TrimSuffix(name, "+")
	if at := strings.IndexByte(name, '['); 0 < at && strings.HasSuffix(name, "]") {
		name = name[:at]
	}
	return ok && isVariableName(name)
}

func (self *syntaxReader) subscript(begin int) {
	at := self.at
	depth := 0
	for end := self.at; end < len(self.text) && self.text[end] != '\n'; end++ {
		switch self.text[end] {
		case '[':
			depth += 1
		case ']':
			depth -= 1
		case '\'', '"', '\\', '$', '`':
			// quoted, so that the parser takes it as it is
			self.at += 1
			return
		}
		if depth == 0 {
			rest := self.text[end+1:]
			if strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "+=") {
				self.spans = append(self.spans, syntaxSpan{kind: spanSubscript, at: begin, end: end + 1, innerAt: at + 1, innerEnd: end})
				self.at = end + 1
				return
			}
			break
		}
	}
	self.at += 1
}

// The values of name=(...).
func (self *syntaxReader) array() {
	outer := self.token
	line := self.line(self.at)
	self.at += 1
	for {
		self.advance()
		switch {
		case self.token.kind == syntaxEnd:
			self.unclosed(')', line)
		case self.token.kind == syntaxOperator && self.token.text == ")":
			self.token = outer
			return
		case self.token.kind == syntaxOperator:
			self.unexpectedValue()
		}
	}
}

// An operator among an array's values, which is a mistake of the assignment and not of the script.
func (self *syntaxReader) unexpectedValue() {
	defer func() {
		mistake := recover().(*syntaxMistake)
		mistake.status = 1
		panic(mistake)
	}()
	self.unexpected()
}

func (self *syntaxReader) single() {
	line, end := self.line(self.at), strings.IndexByte(self.text[self.at+1:], '\'')
	if end < 0 {
		self.unclosedQuote('\'', line, self.at)
	}
	self.returns(self.at, self.at+1+end)
	self.at += end + 2
}

// Notes the returns before a line's end within quotes.
func (self *syntaxReader) returns(begin int, end int) {
	for at := begin; at < end; at++ {
		if self.text[at] == '\r' && at+1 < len(self.text) && self.text[at+1] == '\n' {
			self.spans = append(self.spans, syntaxSpan{kind: spanQuotedReturn, at: at, end: at + 1})
		}
	}
}

// $'...', where a backslash keeps a quote.
func (self *syntaxReader) dollarSingle() {
	line := self.line(self.at)
	for self.at += 2; self.at < len(self.text); self.at++ {
		switch self.text[self.at] {
		case '\\':
			self.at += 1
		case '\'':
			self.at += 1
			return
		}
	}
	self.unclosed('\'', line)
}

func (self *syntaxReader) double() {
	line, begin := self.line(self.at), self.at
	self.at += 1
	for self.at < len(self.text) {
		switch c := self.peek(0); {
		case c == '\\':
			self.at = min(self.at+2, len(self.text))
		case c == '"':
			self.at += 1
			return
		case c == '`':
			self.back()
		case c == '$':
			self.dollar(true)
		case c == '\r' && self.peek(1) == '\n':
			self.spans = append(self.spans, syntaxSpan{kind: spanQuotedReturn, at: self.at, end: self.at + 1})
			self.at += 1
		default:
			self.at += 1
		}
	}
	self.unclosedQuote('"', line, begin)
}

func (self *syntaxReader) back() {
	line := self.line(self.at)
	for self.at += 1; self.at < len(self.text); self.at++ {
		switch self.text[self.at] {
		case '\\':
			self.at += 1
		case '`':
			self.at += 1
			return
		}
	}
	self.unclosed('`', line)
}

func (self *syntaxReader) dollar(quoted bool) {
	begin := self.at
	switch {
	case self.has("$(("):
		if end := self.arithmeticEnd(self.at + 3); 0 <= end {
			self.spans = append(self.spans, syntaxSpan{kind: spanExpansion, at: begin, end: end + 2, innerAt: begin + 3, innerEnd: end})
			self.at = end + 2
			return
		}
		if self.parenthesesEnd(self.at+2) < 0 {
			self.unclosed(')', self.line(begin))
		}
		self.at += 2
		self.commands()
	case self.has("$("):
		self.at += 2
		self.commands()
	case self.has("${"):
		self.parameter()
		self.spans = append(self.spans, syntaxSpan{kind: spanParameter, at: begin, end: self.at, innerAt: begin + 2, innerEnd: self.at - 1})
	case self.has("$'") && !quoted:
		self.dollarSingle()
	case self.has("$\"") && !quoted:
		self.at += 1
		self.double()
	default:
		self.at += 1
	}
}

// Where the )) is that ends an expression which begins at begin, or -1.
func (self *syntaxReader) arithmeticEnd(begin int) int {
	depth := 0
	for at := begin; at < len(self.text); at++ {
		switch self.text[at] {
		case '\\':
			at += 1
		case '(':
			depth += 1
		case ')':
			if 0 < depth {
				depth -= 1
				continue
			}
			if at+1 < len(self.text) && self.text[at+1] == ')' {
				return at
			}
			return -1
		}
	}
	return -1
}

// Where the ) is that closes the ( at begin-1, or -1.
func (self *syntaxReader) parenthesesEnd(begin int) int {
	depth := 1
	for at := begin; at < len(self.text); at++ {
		switch self.text[at] {
		case '\\':
			at += 1
		case '(':
			depth += 1
		case ')':
			if depth -= 1; depth == 0 {
				return at
			}
		}
	}
	return -1
}

func (self *syntaxReader) parameter() {
	line := self.line(self.at)
	self.at += 2
	for self.at < len(self.text) {
		switch c := self.peek(0); {
		case c == '\\':
			self.at = min(self.at+2, len(self.text))
		case c == '}':
			self.at += 1
			return
		case c == '\'':
			self.single()
		case c == '"':
			self.double()
		case c == '`':
			self.back()
		case c == '$':
			self.dollar(false)
		default:
			self.at += 1
		}
	}
	self.unclosed('}', line)
}

func (self *syntaxReader) matched(open byte, end byte) {
	line, depth := self.line(self.at), 0
	for ; self.at < len(self.text); self.at++ {
		switch self.text[self.at] {
		case '\\':
			self.at += 1
		case open:
			depth += 1
		case end:
			if depth -= 1; depth == 0 {
				self.at += 1
				return
			}
		}
	}
	self.unclosed(end, line)
}

// The commands of $(...) up to its end, after its opening.
func (self *syntaxReader) commands() {
	token, documents := self.token, self.documents
	self.documents = nil
	self.depth += 1
	self.advance()
	self.list(func() bool { return self.isOperator(")") }, true)
	if self.token.kind == syntaxEnd {
		self.unclosed(')', self.endLine())
	}
	self.depth -= 1
	self.token, self.documents = token, documents
}

func (self *syntaxReader) isOperator(texts ...string) bool {
	return self.token.kind == syntaxOperator && slices.Contains(texts, self.token.text)
}

func (self *syntaxReader) isReserved(texts ...string) bool {
	return self.token.kind == syntaxWord && slices.Contains(texts, self.token.text)
}

func (self *syntaxReader) skipNewlines() {
	for self.token.kind == syntaxNewline {
		self.advance()
	}
}

// Commands up to a token that ends them. empty says whether there may be none.
func (self *syntaxReader) list(ends func() bool, empty bool) {
	self.skipNewlines()
	for count := 0; ; count++ {
		if ends() && (empty || 0 < count) || self.token.kind == syntaxEnd && empty {
			return
		}
		self.andOr()
		switch {
		case self.isOperator(";", "&"):
			self.advance()
		case self.token.kind == syntaxNewline:
		case ends() && self.token.kind == syntaxOperator:
			return
		case self.token.kind == syntaxEnd && empty:
			return
		default:
			self.unexpected()
		}
		self.skipNewlines()
	}
}

func (self *syntaxReader) andOr() {
	self.pipeline()
	for self.isOperator("&&", "||") {
		self.advance()
		self.skipNewlines()
		self.pipeline()
	}
}

func (self *syntaxReader) pipeline() {
	for self.isReserved("!", "time") {
		timed := self.token.text == "time"
		self.advance()
		if timed && (self.token.kind == syntaxNewline || self.isOperator(";")) {
			return
		}
	}
	self.command()
	for self.isOperator("|", "|&") {
		self.advance()
		self.skipNewlines()
		self.command()
	}
}

func (self *syntaxReader) expect(word string) {
	if !self.isReserved(word) {
		self.unexpected()
	}
	self.advance()
}

func (self *syntaxReader) command() {
	if self.token.kind == syntaxOperator {
		switch self.token.text {
		case "(":
			if self.has("(") {
				if end := self.arithmeticEnd(self.at + 1); 0 <= end {
					self.spans = append(self.spans, syntaxSpan{kind: spanCommand, at: self.token.at, end: end + 2, innerAt: self.at + 1, innerEnd: end})
					self.at = end + 2
					self.advance()
					self.redirections()
					return
				}
			}
			self.advance()
			self.list(func() bool { return self.isOperator(")") }, false)
			self.advance()
			self.redirections()
			return
		case "<", ">", ">>", "<<", "<<-", "<<<", "<&", ">&", "<>", ">|", "&>", "&>>":
			self.simple()
			return
		}
	}
	if self.token.kind != syntaxWord {
		self.unexpected()
	}
	switch self.token.text {
	case "{":
		self.advance()
		self.list(func() bool { return self.isReserved("}") }, false)
		self.advance()
	case "if":
		self.advance()
		self.list(func() bool { return self.isReserved("then") }, false)
		self.advance()
		for {
			self.list(func() bool { return self.isReserved("elif", "else", "fi") }, false)
			next := self.token.text
			self.advance()
			if next == "fi" {
				break
			}
			if next == "else" {
				self.list(func() bool { return self.isReserved("fi") }, false)
				self.advance()
				break
			}
			self.list(func() bool { return self.isReserved("then") }, false)
			self.advance()
		}
	case "while", "until":
		self.advance()
		self.list(func() bool { return self.isReserved("do") }, false)
		self.body()
	case "for", "select":
		self.loop()
	case "case":
		self.choice()
	case "function":
		self.advance()
		if self.token.kind != syntaxWord {
			self.unexpected()
		}
		self.advance()
		if self.isOperator("(") {
			self.advance()
			if !self.isOperator(")") {
				self.unexpected()
			}
			self.advance()
		}
		self.skipNewlines()
		self.command()
		return
	case "[[":
		self.condition()
	case "coproc":
		self.advance()
		self.command()
		return
	case "then", "fi", "elif", "else", "do", "done", "esac", "}":
		self.unexpected()
	default:
		self.simple()
		return
	}
	self.redirections()
}

func (self *syntaxReader) body() {
	self.expect("do")
	self.list(func() bool { return self.isReserved("done") }, false)
	self.advance()
}

func (self *syntaxReader) loop() {
	self.advance()
	if self.isOperator("(") && self.has("(") {
		end := self.arithmeticEnd(self.at + 1)
		if end < 0 {
			at := self.parenthesesEnd(self.at + 1)
			if at < 0 {
				self.unclosed(')', self.line(self.at))
			}
			after := strings.TrimLeft(self.text[at+1:], " \t")
			near := "newline"
			if after != "" && after[0] != '\n' {
				near = after[:1]
			}
			self.fail(fmt.Sprintf("line %d: syntax error near `%s'", self.line(at), near), self.shown(at))
		}
		self.at = end + 2
		self.advance()
		if self.isOperator(";") {
			self.advance()
		}
		self.skipNewlines()
		if self.isReserved("{") {
			self.command()
			return
		}
		self.body()
		return
	}
	if self.token.kind != syntaxWord {
		self.unexpected()
	}
	self.advance()
	self.skipNewlines()
	if self.isReserved("in") {
		self.advance()
		for self.token.kind == syntaxWord {
			self.advance()
		}
		if !self.isOperator(";") && self.token.kind != syntaxNewline {
			self.unexpected()
		}
		self.advance()
	} else if self.isOperator(";") {
		self.advance()
	}
	self.skipNewlines()
	if self.isReserved("{") {
		self.command()
		return
	}
	self.body()
}

func (self *syntaxReader) choice() {
	self.advance()
	if self.token.kind != syntaxWord {
		self.unexpected()
	}
	self.advance()
	self.skipNewlines()
	self.expect("in")
	for {
		self.skipNewlines()
		if self.isReserved("esac") {
			self.advance()
			return
		}
		if self.isOperator("(") {
			self.advance()
		}
		for {
			if self.token.kind != syntaxWord {
				self.unexpected()
			}
			self.advance()
			if !self.isOperator("|") {
				break
			}
			self.advance()
		}
		if !self.isOperator(")") {
			self.unexpected()
		}
		self.advance()
		self.list(func() bool { return self.isOperator(";;", ";&", ";;&") || self.isReserved("esac") }, true)
		if self.token.kind == syntaxEnd {
			self.unexpected()
		}
		if self.token.kind == syntaxOperator {
			self.advance()
		}
	}
}

// Whether a word before a redirection is the number or the name of its stream.
func (self *syntaxReader) redirections() {
	for self.redirection() {
	}
	if self.token.kind == syntaxWord {
		// nothing may follow a compound command but what ends it
		if self.depth == 0 || !slices.Contains(reservedWords, self.token.text) {
			self.unexpected()
		}
	}
}

func (self *syntaxReader) redirection() bool {
	if self.token.kind == syntaxWord && isDigits(self.token.text) && (self.has("<") || self.has(">")) {
		self.advance()
	}
	if !self.isOperator("<", ">", ">>", "<<", "<<-", "<<<", "<&", ">&", "<>", ">|", "&>", "&>>") {
		return false
	}
	operator := self.token.text
	self.advance()
	if self.token.kind == syntaxEnd {
		// bash ends the last line itself
		self.token = syntaxToken{kind: syntaxNewline, at: max(0, self.token.at-1), end: self.token.end}
	}
	if self.token.kind != syntaxWord {
		self.unexpected()
	}
	if operator == "<<" || operator == "<<-" {
		word := strings.NewReplacer(`\`, "", `"`, "", "'", "").Replace(self.token.text)
		self.documents = append(self.documents, syntaxDocument{word: word, tabs: operator == "<<-"})
	}
	self.advance()
	return true
}

func (self *syntaxReader) simple() {
	words, declares := 0, false
	for {
		switch {
		case self.redirection():
		case self.token.kind == syntaxWord:
			text := self.token.text
			assigns := self.isAssignment(text)
			if words == 0 && text == "let" {
				rest := strings.TrimLeft(self.text[self.at:], " \t")
				if rest == "" || strings.IndexByte("\n;&|)", rest[0]) >= 0 {
					self.spans = append(self.spans, syntaxSpan{kind: spanLet, at: self.token.at, end: self.token.end})
				}
			}
			if name, _, _ := strings.Cut(text, "="); declares && 0 < words && name != text && !isVariableName(strings.TrimSuffix(name, "+")) && !strings.Contains(name, "[") {
				self.spans = append(self.spans, syntaxSpan{kind: spanDeclared, at: self.token.at, end: self.token.end})
			}
			if words == 0 {
				declares = slices.Contains([]string{"export", "readonly", "declare", "typeset", "local"}, text)
			}
			if !assigns || 0 < words {
				words += 1
			}
			self.advance()
			if words == 1 && !assigns && self.isOperator("(") {
				// a function
				self.advance()
				if !self.isOperator(")") {
					self.unexpected()
				}
				self.advance()
				self.skipNewlines()
				self.command()
				return
			}
		case self.isOperator("("):
			self.unexpected()
		default:
			return
		}
	}
}

func (self *syntaxReader) isAssignment(text string) bool {
	name, _, ok := strings.Cut(text, "=")
	name = strings.TrimSuffix(name, "+")
	if at := strings.IndexByte(name, '['); 0 < at {
		name = name[:at]
	}
	return ok && isVariableName(name)
}

// The operators of [[ that take one word and those that take two.
const conditionUnary = "-a -b -c -d -e -f -g -h -k -n -o -p -r -s -t -u -v -w -x -z -G -L -N -O -R -S"

var conditionBinary = []string{"=", "==", "!=", "=~", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}

func (self *syntaxReader) condition() {
	line := self.line(self.token.at)
	self.advance()
	if self.isReserved("]]") {
		after := strings.TrimLeft(self.text[self.at:], " \t")
		near := "newline"
		if after != "" && after[0] != '\n' {
			near = after[:1]
		}
		self.fail(fmt.Sprintf("line %d: syntax error near `%s'", line, near), self.shown(self.token.at))
	}
	self.conditionOr()
	if !self.isReserved("]]") {
		if self.token.kind == syntaxEnd {
			self.fail(fmt.Sprintf("line %d: unexpected EOF while looking for `]]'", self.endLine()), fmt.Sprintf("line %d: syntax error: unexpected end of file", self.endLine()))
		}
		self.fail(fmt.Sprintf("line %d: syntax error in conditional expression: unexpected token `%s'", line, self.token.text),
			fmt.Sprintf("line %d: syntax error near `%s'", line, self.token.text), self.shown(self.token.at))
	}
	self.advance()
}

func (self *syntaxReader) conditionOr() {
	self.conditionTerm()
	for self.isOperator("&&", "||") || self.token.kind == syntaxNewline {
		if self.token.kind == syntaxNewline {
			self.skipNewlines()
			continue
		}
		self.advance()
		self.skipNewlines()
		self.conditionTerm()
	}
}

func (self *syntaxReader) conditionTerm() {
	self.skipNewlines()
	switch {
	case self.isOperator("("):
		self.advance()
		self.conditionOr()
		if !self.isOperator(")") {
			self.unexpected()
		}
		self.advance()
		return
	case self.isReserved("!"):
		self.advance()
		self.conditionTerm()
		return
	case self.token.kind != syntaxWord || self.token.text == "]]":
		self.fail(fmt.Sprintf("line %d: unexpected token `%s' in conditional command", self.line(self.token.at), self.token.text),
			fmt.Sprintf("line %d: syntax error near `%s'", self.line(self.token.at), self.token.text), self.shown(self.token.at))
	}
	first := self.token.text
	self.advance()
	if len(first) == 2 && strings.Contains(conditionUnary, first) && first[0] == '-' && self.token.kind == syntaxWord && self.token.text != "]]" && !slices.Contains(conditionBinary, self.token.text) {
		self.advance()
		return
	}
	switch {
	case self.isReserved("]]"), self.isOperator("&&", "||", ")"), self.token.kind == syntaxNewline, self.token.kind == syntaxEnd:
		return
	case self.isOperator("<", ">"), self.token.kind == syntaxWord && slices.Contains(conditionBinary, self.token.text):
	default:
		line, near := self.line(self.token.at), self.token.text
		said := "conditional binary operator expected"
		if self.token.kind != syntaxWord {
			said = fmt.Sprintf("unexpected token `%s', conditional binary operator expected", near)
		}
		self.fail(fmt.Sprintf("line %d: %s", line, said), fmt.Sprintf("line %d: syntax error near `%s'", line, near), self.shown(self.token.at))
	}
	if self.token.text == "=~" {
		self.pattern()
		return
	}
	self.advance()
	if self.token.kind != syntaxWord || self.token.text == "]]" {
		self.fail(fmt.Sprintf("line %d: unexpected argument `%s' to conditional binary operator", self.line(self.token.at), self.token.text),
			fmt.Sprintf("line %d: syntax error near `%s'", self.line(self.token.at), self.token.text), self.shown(self.token.at))
	}
	self.advance()
}

// The expression after =~, which may hold parentheses and bars.
func (self *syntaxReader) pattern() {
	for self.peek(0) == ' ' || self.peek(0) == '\t' {
		self.at += 1
	}
	line := self.line(self.at)
	for depth := 0; self.at < len(self.text); {
		switch c := self.peek(0); {
		case c == '\\':
			self.at = min(self.at+2, len(self.text))
		case c == '\'':
			self.single()
		case c == '"':
			self.double()
		case c == '$':
			self.dollar(false)
		case c == '(':
			depth += 1
			self.at += 1
		case c == ')' && 0 < depth:
			depth -= 1
			self.at += 1
		case strings.IndexByte(" \t\n&|)", c) >= 0 && depth == 0:
			self.advance()
			return
		default:
			self.at += 1
		}
		if self.at == len(self.text) && 0 < depth {
			self.fail(fmt.Sprintf("line %d: unexpected EOF while looking for matching `)'", line), fmt.Sprintf("line %d: unexpected argument to conditional binary operator", self.endLine()))
		}
	}
	self.advance()
}
