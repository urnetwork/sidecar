// The calculator reads one statement at a time, keeping only the tokens it needs.
package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// bc as GNU's 1.07 has it: numbers of any length, its language with functions and arrays, and the library of -l. A line is
// read, put into the steps of a small stack machine and run once it is whole, so that a mistake in it leaves nothing done.
// The steps are as long as GNU's, since a message of a failed one says where it is ("adr=3").
func calculate(ctx context.Context, call *Call) int {
	parsed, err := parseOptions(call.Args, optionSpec{short: "chilqsvw", long: map[string]string{"compile": "c", "help": "h", "interactive": "i", "mathlib": "l", "quiet": "q", "standard": "s", "version": "v", "warn": "w"}})
	if err != nil {
		call.Fail("%s", err)
		call.print("%s", bcUsage)
		return 1
	}
	switch parsed.last("h", "v") {
	case "h":
		return call.print("%s", bcUsage)
	case "v":
		return call.print("bc, the calculator of ur bash, after GNU's bc 1.07.1\n")
	}
	machine := &bcMachine{ctx: ctx, call: call, out: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), inputBase: 10, outputBase: 10, width: 70, standard: parsed.has("s"),
		values: map[string]decimal{}, arrays: map[string]*bcArray{}, functions: map[string]*bcFunction{}}
	if text := call.Env("BC_LINE_LENGTH"); text != "" {
		if width, err := strconv.Atoi(text); err == nil && (width == 0 || 3 <= width) {
			machine.width = width
		}
	}
	if parsed.has("l") {
		machine.scale = 20
		for _, name := range []string{"e", "l", "s", "c", "a", "j"} {
			count := 1
			if name == "j" {
				count = 2
			}
			machine.define(&bcFunction{name: name, native: true, parameters: make([]bcParameter, count)})
		}
	}
	parser := &bcParser{machine: machine, names: append(slices.Clone(parsed.operands), ""), warns: parsed.has("w"), standard: parsed.has("s"), variables: bcNumbers{"ibase": 0, "obase": 1, "scale": 2, "history": 3, "last": 4}, arrays: bcNumbers{"": 0}}
	machine.read = parser.number
	status := parser.program(ctx)
	if err := machine.out.Flush(); err != nil && status == 0 {
		return 1
	}
	return status
}

const bcUsage = `usage: bc [options] [file ...]
  -h  --help         print this usage and exit
  -i  --interactive  force interactive mode
  -l  --mathlib      use the predefined math routines
  -q  --quiet        don't print initial banner
  -s  --standard     non-standard bc constructs are errors
  -w  --warn         warn about non-standard bc constructs
  -v  --version      print version information and exit
`

// The kinds of a word of bc's language. A name, a number and a text carry what they are, a sign and a keyword are their own.
type bcKind int

const (
	bcEnd bcKind = iota
	bcLine
	bcName
	bcNumber
	bcString
	bcKeyword
	bcSign
	// = and its like, whose text is the sign before it, "" for none.
	bcAssign
	bcCompare
	bcCount
)

type bcWord struct {
	kind bcKind
	text string
}

func (self bcWord) is(sign string) bool {
	return self.text == sign && (self.kind == bcSign || self.kind == bcKeyword)
}

var bcKeywords = []string{"auto", "break", "continue", "define", "else", "for", "halt", "ibase", "if", "last", "length", "limits", "obase", "print", "quit", "read", "return", "scale", "sqrt", "void", "while"}

// The numbers GNU's gives to names in the order it meets them. One of more than 127 makes a longer step.
type bcNumbers map[string]int

func (self bcNumbers) size(name string) int {
	number, ok := self[name]
	if !ok {
		number = len(self)
		self[name] = number
	}
	if number < 128 {
		return 1
	}
	return 2
}

// One step: an operation with what it works on.
type bcStep struct {
	operation byte
	text      string
	// Where a jump leads, a label until the code is whole.
	target int
	// The kinds of a call's arguments, a letter each: 0 a number, 1 an array.
	kinds string
	// Where it begins and ends, in GNU's bytes.
	from, to int
	// A number's value, in the base it was read in last.
	value decimal
	base  int
}

type bcParameter struct {
	name string
	// Whether it is an array, and whether the caller's own.
	array, shared bool
}

type bcFunction struct {
	name       string
	parameters []bcParameter
	autos      []bcParameter
	steps      []bcStep
	void       bool
	// One of -l's, which this package reckons itself.
	native bool
}

var (
	errBcSyntax = errors.New("syntax error")
	errBcEnd    = errors.New("the input ended")
)

// How an expression came about, for what a statement does with it.
const (
	bcPlain = 1 << iota
	bcAssigned
	bcCompared
	bcVoid
	bcBracketed
	bcMissing
)

type bcParser struct {
	machine *bcMachine
	// The files still to read. "" is the standard input, after the others.
	names []string
	// What is being read, as messages call it, and its text as far as it was read.
	name, text string
	lines      *lineReader
	closer     io.Closer
	// The standard input while a file is read, for read().
	input           *lineReader
	line            int
	warns, standard bool

	ahead *bcWord
	// A name that was taken to see what follows it, and is an operand's first word.
	held     *bcWord
	mistaken bool
	// How many words have to go well before a mistake is said again.
	quiet int
	// The status it ends with, once it has.
	ended  bool
	status int

	steps             []bcStep
	labels            map[int]int
	label             int
	breaks, continues int
	variables, arrays bcNumbers
	functions         bcNumbers
	// The function that is being defined, nil outside of one.
	function *bcFunction
	// The last mistake came right after a ; which leaves the line's end no place to go on from.
	follows bool
}

// Says that a name has more than POSIX's one letter.
func (self *bcParser) checkName(name string) {
	if 1 < len(name) {
		self.warn("multiple letter name - " + name)
	}
}

func (self *bcParser) say(format string, values ...any) {
	self.machine.out.Flush()
	fmt.Fprintf(self.machine.call.Stderr, "%s %d: %s\n", self.name, self.line, fmt.Sprintf(format, values...))
	self.mistaken = true
}

// Says that something isn't in POSIX's language: with -s a mistake, with -w a warning.
func (self *bcParser) warn(text string) {
	switch {
	case self.standard:
		self.say("Error: %s", text)
	case self.warns:
		self.machine.out.Flush()
		fmt.Fprintf(self.machine.call.Stderr, "%s %d: (Warning) %s\n", self.name, self.line, text)
	}
}

// Goes on to the next file. ok is false at the end of all, and where one can't be read.
func (self *bcParser) open(ctx context.Context) (ok bool) {
	if len(self.names) == 0 {
		self.line = 1
		return false
	}
	name := self.names[0]
	self.names, self.line = self.names[1:], 1
	call := self.machine.call
	var reader io.ReadCloser = io.NopCloser(call.Stdin)
	if self.name = name; name == "" {
		self.name = "(standard_in)"
	} else {
		var err error
		if name == "-" {
			err = errNoCommand
		} else {
			reader, err = call.openInput(ctx, name)
		}
		if err != nil {
			self.machine.out.Flush()
			fmt.Fprintf(call.Stderr, "File %s is unavailable.\n", name)
			self.ended, self.status = true, 1
			return false
		}
	}
	self.lines, self.closer = call.lines(reader, '\n'), reader
	return true
}

func (self *bcParser) close() {
	if self.closer != nil {
		self.closer.Close()
	}
	self.lines, self.closer = nil, nil
}

// Read to a token boundary. A clean end keeps any unfinished token, while
// an error invalidates it and every offset the caller held into it.
func (self *bcParser) fill(enough func() bool) bool {
	var text strings.Builder
	for self.lines != nil && !enough() {
		if self.machine.ctx.Err() != nil {
			self.close()
			self.ended = true
			return false
		}
		line, ended, err := self.lines.next()
		if ended {
			line = append(line, '\n')
		}
		if err == nil && self.machine.call.Settings.HoldByteCount < int64(len(self.text))+int64(len(line)) {
			err = errHoldLimit
		}
		if err != nil {
			if err != io.EOF {
				self.machine.out.Flush()
				if errors.Is(err, ErrIsDirectory) {
					err = errors.New("read() in flex scanner failed")
				}
				fmt.Fprintf(self.machine.call.Stderr, "%s %d: %s\n", self.name, self.line, errorText(err))
				self.names, self.text, self.ended, self.status = nil, "", true, 1
			}
			self.close()
			return err == io.EOF
		}
		if text.Len() == 0 {
			text.WriteString(self.text)
		}
		text.Write(line)
		self.text = text.String()
	}
	return true
}

func isBcDigit(c byte) bool { return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' }

// The digits that self.text begins with, a backslash before a line's end taken out.
func (self *bcParser) digits() string {
	out := strings.Builder{}
	for {
		if !self.fill(func() bool { return self.text != "" }) {
			return ""
		}
		switch {
		case self.text != "" && isBcDigit(self.text[0]):
			out.WriteByte(self.text[0])
			self.text = self.text[1:]
		case strings.HasPrefix(self.text, "\\\n"):
			self.line += 1
			self.text = self.text[2:]
		default:
			return out.String()
		}
	}
}

// The number that read() takes, from the standard input alone.
func (self *bcParser) number() string {
	if self.name != "(standard_in)" {
		own := &bcParser{machine: self.machine, name: "(standard_in)", lines: self.input}
		if own.lines == nil {
			self.input = self.machine.call.lines(self.machine.call.Stdin, '\n')
			own.lines = self.input
		}
		return own.number()
	}
	for {
		if !self.fill(func() bool { return self.text != "" }) {
			return ""
		}
		if trimmed := strings.TrimLeft(self.text, " \t\n"); trimmed == self.text || self.lines == nil {
			self.text = trimmed
			break
		} else {
			self.text = trimmed
		}
	}
	sign := ""
	if strings.HasPrefix(self.text, "-") || strings.HasPrefix(self.text, "+") {
		sign, self.text = strings.TrimPrefix(self.text[:1], "+"), self.text[1:]
	}
	whole := self.digits()
	if strings.HasPrefix(self.text, ".") {
		self.text = self.text[1:]
		whole += "." + self.digits()
	}
	return sign + whole
}

func (self *bcParser) read(ctx context.Context) bcWord {
	for ctx.Err() == nil {
		if !self.fill(func() bool { return self.text != "" }) {
			return bcWord{kind: bcEnd}
		}
		if self.text == "" {
			if self.ended || !self.open(ctx) {
				return bcWord{kind: bcEnd}
			}
			continue
		}
		c := self.text[0]
		if c == '"' {
			start := 1
			if !self.fill(func() bool {
				found := strings.IndexByte(self.text[start:], '"') >= 0
				start = len(self.text)
				return found
			}) {
				return bcWord{kind: bcEnd}
			}
		}
		for _, sign := range []string{"&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "==", "<=", ">=", "!=", "/*", "\\\n"} {
			if !strings.HasPrefix(self.text, sign) {
				continue
			}
			self.text = self.text[len(sign):]
			switch sign {
			case "\\\n":
				self.line += 1
			case "/*":
				// A newline cannot be part of the closing delimiter. Discard each
				// complete line before asking for another.
				for {
					note, rest, closed := strings.Cut(self.text, "*/")
					self.line += strings.Count(note, "\n")
					self.text = rest
					if closed {
						break
					}
					if !self.fill(func() bool { return self.text != "" }) {
						return bcWord{kind: bcEnd}
					}
					if self.text == "" {
						self.machine.out.Flush()
						fmt.Fprintln(self.machine.call.Stderr, "EOF encountered in a comment.")
						break
					}
				}
			case "++", "--":
				return bcWord{kind: bcCount, text: sign[:1]}
			case "==", "<=", ">=", "!=":
				return bcWord{kind: bcCompare, text: sign}
			case "&&", "||":
				return bcWord{kind: bcSign, text: sign}
			default:
				return bcWord{kind: bcAssign, text: sign[:1]}
			}
			c = 0
			break
		}
		if c == 0 {
			continue
		}
		switch {
		case c == '\n':
			self.line += 1
			self.text = self.text[1:]
			return bcWord{kind: bcLine}
		case c == ' ' || c == '\t':
			self.text = self.text[1:]
		case c == '#':
			end := strings.IndexByte(self.text, '\n')
			if end < 0 {
				end = len(self.text)
			}
			self.text = self.text[end:]
		case c == '=':
			self.text = self.text[1:]
			return bcWord{kind: bcAssign}
		case c == '<' || c == '>':
			self.text = self.text[1:]
			return bcWord{kind: bcCompare, text: string(c)}
		case strings.IndexByte("+-;(){}[],^!*/%&", c) >= 0:
			self.text = self.text[1:]
			return bcWord{kind: bcSign, text: string(c)}
		case 'a' <= c && c <= 'z':
			end := 1
			for end < len(self.text) && (self.text[end] == '_' || '0' <= self.text[end] && self.text[end] <= '9' || 'a' <= self.text[end] && self.text[end] <= 'z') {
				end += 1
			}
			name := self.text[:end]
			self.text = self.text[end:]
			if slices.Contains(bcKeywords, name) {
				return bcWord{kind: bcKeyword, text: name}
			}
			return bcWord{kind: bcName, text: name}
		case isBcDigit(c):
			whole, fraction := self.digits(), ""
			if strings.HasPrefix(self.text, ".") {
				self.text = self.text[1:]
				fraction = self.digits()
			}
			if whole = strings.TrimLeft(whole, "0"); fraction != "" {
				return bcWord{kind: bcNumber, text: whole + "." + fraction}
			}
			if whole == "" {
				whole = "0"
			}
			return bcWord{kind: bcNumber, text: whole}
		case c == '.':
			start := 1
			if !self.fill(func() bool {
				found := strings.TrimLeft(self.text[start:], "\\\n") != ""
				start = len(self.text)
				return found
			}) {
				return bcWord{kind: bcEnd}
			}
			after := strings.TrimLeft(self.text[1:], "\\\n")
			if after == "" || !isBcDigit(after[0]) {
				self.text = self.text[1:]
				return bcWord{kind: bcKeyword, text: "last"}
			}
			self.text = self.text[1:]
			return bcWord{kind: bcNumber, text: "." + self.digits()}
		case c == '"' && strings.IndexByte(self.text[1:], '"') >= 0:
			text, rest, _ := strings.Cut(self.text[1:], `"`)
			self.line += strings.Count(text, "\n")
			self.text = rest
			return bcWord{kind: bcString, text: text}
		default:
			self.text = self.text[1:]
			switch {
			case c < ' ':
				self.say("illegal character: ^%c", c+'@')
			case '~' < c:
				self.say("illegal character: \\%03o", c)
			default:
				self.say("illegal character: %c", c)
			}
		}
	}
	return bcWord{kind: bcEnd}
}

// The next word, which is read only when a decision needs it, as messages say the line the reading has come to.
func (self *bcParser) peek() bcWord {
	if self.ahead == nil {
		word := self.read(self.machine.ctx)
		self.ahead = &word
	}
	return *self.ahead
}

func (self *bcParser) take() bcWord {
	word := self.peek()
	self.ahead = nil
	self.quiet = max(0, self.quiet-1)
	return word
}

func (self *bcParser) takes(sign string) bool {
	if self.peek().is(sign) {
		self.take()
		return true
	}
	return false
}

func (self *bcParser) wants(sign string) error {
	if self.takes(sign) {
		return nil
	}
	return self.mistake()
}

// Says that the next word can't be here, unless it is too near to the last such mistake.
func (self *bcParser) mistake() error {
	if self.peek(); self.ended {
		return errBcEnd
	}
	if self.quiet == 0 {
		self.say("syntax error")
	}
	self.quiet = 3
	return errBcSyntax
}

// Passes words by until one that a statement may begin with, or the line's end where that will do.
func (self *bcParser) recover(lines bool) error {
	for {
		word := self.peek()
		switch {
		case word.kind == bcEnd:
			return errBcEnd
		case word.kind == bcLine && lines, self.begins(word):
			return nil
		}
		self.ahead = nil
	}
}

func (self *bcParser) begins(word bcWord) bool {
	switch word.kind {
	case bcName, bcNumber, bcString, bcCount:
		return true
	case bcKeyword:
		return !slices.Contains([]string{"auto", "define", "else", "void"}, word.text)
	}
	return word.is("(") || word.is("{") || word.is("-") || word.is("!")
}

func (self *bcParser) emit(operation byte, text string) {
	size := 1
	switch operation {
	case 'A', 'M', 'L', 'S':
		size += self.arrays.size(text)
	case 'd', 'i', 'l', 's':
		size += self.variables.size(text)
	case 'K', 'O', 'w':
		size += len(text) + 1
	case 'k':
		// GNU's pushes the array's number
		self.arrays.size(text)
		size += len(strconv.Itoa(self.arrays[text])) + 1
	case 'c':
		size = 2
	}
	self.add(bcStep{operation: operation, text: text}, size)
}

func (self *bcParser) add(step bcStep, size int) {
	if 0 < len(self.steps) {
		step.from = self.steps[len(self.steps)-1].to
	}
	step.to = step.from + size
	self.steps = append(self.steps, step)
}

func (self *bcParser) jump(operation byte, label int) {
	self.add(bcStep{operation: operation, target: label}, 3)
}

func (self *bcParser) newLabel() int {
	self.label += 1
	return self.label
}

func (self *bcParser) place(label int) { self.labels[label] = len(self.steps) }

// Begins the next piece of code.
func (self *bcParser) begin() {
	self.steps, self.labels, self.label, self.breaks, self.continues = nil, map[int]int{}, 0, 0, 0
}

// The code with its jumps led to their places.
func (self *bcParser) whole() []bcStep {
	for i, step := range self.steps {
		if step.operation == 'B' || step.operation == 'J' || step.operation == 'Z' {
			self.steps[i].target = self.labels[step.target]
		}
	}
	return self.steps
}

func (self *bcParser) run() {
	if !self.mistaken {
		if ends := self.machine.run(self.whole()); ends {
			self.ended = true
		}
	}
	self.begin()
	self.mistaken = false
}

func (self *bcParser) program(ctx context.Context) int {
	self.functions = bcNumbers{"(main)": 0}
	for name := range self.machine.functions {
		self.functions.size(name)
	}
	self.begin()
	defer self.close()
	for ctx.Err() == nil && !self.ended {
		word := self.peek()
		if word.kind == bcEnd {
			break
		}
		var err error
		if word.is("define") {
			err = self.definition()
		} else {
			err = self.statements()
		}
		for err == errBcSyntax {
			if err = self.recover(!self.follows); err != nil {
				break
			}
			if self.peek().kind == bcLine {
				self.take()
				self.begin()
				self.mistaken, self.quiet = false, 0
				err = errBcEnd
				break
			}
			err = self.statements()
		}
		if err == nil && !self.ended {
			self.run()
		} else if self.peek().kind == bcEnd {
			break
		}
	}
	return self.status
}

// The statements of one line.
func (self *bcParser) statements() error {
	for {
		word := self.peek()
		if word.kind == bcLine {
			self.take()
			self.follows = false
			return nil
		}
		if self.takes(";") {
			self.follows = true
			continue
		}
		if !self.begins(word) {
			return self.mistake()
		}
		if err := self.statement(); err != nil {
			return err
		}
		self.follows = false
		if word := self.peek(); word.kind != bcLine && !word.is(";") {
			return self.mistake()
		}
	}
}

// The statements up to a }.
func (self *bcParser) block() error {
	for {
		word := self.peek()
		if word.kind == bcLine || word.is(";") {
			self.take()
			continue
		}
		if self.takes("}") {
			return nil
		}
		err := self.statement()
		if word = self.peek(); err == nil && word.kind != bcLine && !word.is(";") && !word.is("}") {
			err = self.mistake()
		}
		if err == errBcSyntax {
			err = self.recover(false)
		}
		if err != nil {
			return err
		}
	}
}

func (self *bcParser) statement() error {
	word := self.peek()
	if word.kind == bcString {
		self.take()
		self.emit('w', word.text)
		return nil
	}
	if word.kind != bcKeyword {
		if self.takes("{") {
			return self.block()
		}
		return self.result()
	}
	switch word.text {
	case "limits":
		self.take()
		self.emit('w', "BC_BASE_MAX     = 2147483647\nBC_DIM_MAX      = 16777215\nBC_SCALE_MAX    = 2147483647\nBC_STRING_MAX   = 2147483647\nMAX Exponent    = 9223372036854775807\nNumber of vars  = 32767\n")
		return nil
	case "break", "continue":
		self.take()
		label := self.breaks
		if word.text == "continue" {
			self.warn("Continue statement")
			label = self.continues
		}
		switch {
		case label != 0:
			self.jump('J', label)
		case word.text == "break":
			self.say("Break outside a for/while")
		default:
			self.say("Continue outside a for")
		}
		return nil
	case "quit":
		// at once, whatever is around it
		self.ended = true
		return errBcEnd
	case "halt":
		self.take()
		self.warn("halt statement")
		self.emit('h', "")
		return nil
	case "return":
		self.take()
		if !self.begins(self.peek()) || self.peek().kind == bcString {
			self.emit('0', "")
		} else {
			flags, err := self.expression(0)
			if err != nil {
				return err
			}
			if flags&bcCompared != 0 {
				self.warn("comparison in return expresion")
			}
			if flags&bcBracketed == 0 {
				self.warn("return expression requires parenthesis")
			}
			switch {
			case self.function != nil && self.function.void:
				self.say("Return expression in a void function.")
			case flags&bcVoid != 0:
				self.say("return requires non-void expression")
			}
		}
		if self.function == nil {
			self.say("Return outside of a function.")
		}
		self.emit('R', "")
		return nil
	case "for":
		self.take()
		return self.loop()
	case "while":
		return self.during()
	case "if":
		self.take()
		return self.choice()
	case "print":
		self.take()
		self.warn("print statement")
		for {
			if word := self.peek(); word.kind == bcString {
				self.take()
				self.emit('O', word.text)
			} else {
				flags, err := self.expression(0)
				if err != nil {
					return err
				}
				if flags&bcVoid != 0 {
					self.say("void expression in print")
				}
				self.emit('P', "")
			}
			if !self.takes(",") {
				return nil
			}
		}
	case "else", "auto", "define", "void":
		return self.mistake()
	}
	return self.result()
}

// An expression by itself, which is printed unless it only assigns.
func (self *bcParser) result() error {
	flags, err := self.expression(0)
	if err != nil {
		return err
	}
	if flags&bcCompared != 0 {
		self.warn("comparison in expression")
	}
	if flags&bcPlain != 0 {
		self.emit('W', "")
	} else {
		self.emit('p', "")
	}
	return nil
}

// An expression that may be left out before the word that ends it.
func (self *bcParser) maybe(end string) (int, error) {
	if self.peek().is(end) {
		return bcMissing, nil
	}
	return self.expression(0)
}

func (self *bcParser) loop() error {
	outerBreaks, outerContinues := self.breaks, self.continues
	self.breaks = self.newLabel()
	if err := self.wants("("); err != nil {
		return err
	}
	parts := [3]string{"first", "second", "third"}
	check := func(part int, end string) (int, error) {
		flags, err := self.maybe(end)
		if err == nil {
			err = self.wants(end)
		}
		if err == nil && flags&bcCompared != 0 && part != 1 {
			self.warn("Comparison in " + parts[part] + " for expression")
		}
		if err == nil && flags&bcVoid != 0 {
			self.say("%s expression is void", parts[part])
		}
		return flags, err
	}
	flags, err := check(0, ";")
	if err != nil {
		return err
	}
	if flags&bcMissing == 0 {
		self.emit('p', "")
	}
	condition := self.newLabel()
	self.place(condition)
	if flags, err = check(1, ";"); err != nil {
		return err
	}
	if flags&bcMissing != 0 {
		self.emit('1', "")
	}
	body := self.newLabel()
	self.jump('B', body)
	self.jump('J', self.breaks)
	self.continues = self.newLabel()
	self.place(self.continues)
	if flags, err = check(2, ")"); err != nil {
		return err
	}
	if flags&bcMissing == 0 {
		self.emit('p', "")
	}
	self.jump('J', condition)
	self.place(body)
	if err := self.after(); err != nil {
		return err
	}
	self.jump('J', self.continues)
	self.place(self.breaks)
	self.breaks, self.continues = outerBreaks, outerContinues
	return nil
}

// The statement of a for, an if or a while, which may begin on the next line.
func (self *bcParser) after() error {
	if self.peek().kind == bcLine {
		self.take()
		self.warn("newline not allowed")
	}
	if !self.begins(self.peek()) {
		return self.mistake()
	}
	return self.statement()
}

func (self *bcParser) condition() error {
	flags, err := self.expression(0)
	if err != nil {
		return err
	}
	if flags&bcVoid != 0 {
		self.say("void expression")
	}
	return nil
}

func (self *bcParser) during() error {
	begin := self.newLabel()
	self.place(begin)
	self.take()
	if err := self.wants("("); err != nil {
		return err
	}
	if err := self.condition(); err != nil {
		return err
	}
	outer := self.breaks
	self.breaks = self.newLabel()
	self.jump('Z', self.breaks)
	if err := self.wants(")"); err != nil {
		return err
	}
	if err := self.after(); err != nil {
		return err
	}
	self.jump('J', begin)
	self.place(self.breaks)
	self.breaks = outer
	return nil
}

func (self *bcParser) choice() error {
	if err := self.wants("("); err != nil {
		return err
	}
	if err := self.condition(); err != nil {
		return err
	}
	if err := self.wants(")"); err != nil {
		return err
	}
	end := self.newLabel()
	self.jump('Z', end)
	if err := self.after(); err != nil {
		return err
	}
	if self.takes("else") {
		self.warn("else clause in if statement")
		otherwise := end
		end = self.newLabel()
		self.jump('J', end)
		self.place(otherwise)
		if err := self.after(); err != nil {
			return err
		}
	}
	self.place(end)
	return nil
}

// The names between a function's brackets, or after auto.
func (self *bcParser) list() (parameters []bcParameter, err error) {
	for {
		one := bcParameter{shared: self.takes("*") || self.takes("&")}
		word := self.peek()
		if word.kind != bcName {
			return nil, self.mistake()
		}
		self.take()
		if one.name = word.text; self.takes("[") {
			one.array = true
			if err := self.wants("]"); err != nil {
				return nil, err
			}
			self.arrays.size(one.name)
		} else {
			self.variables.size(one.name)
		}
		if one.shared && !one.array {
			return nil, self.mistake()
		}
		self.checkName(one.name)
		if parameters = append(parameters, one); !self.takes(",") {
			return parameters, nil
		}
	}
}

func (self *bcParser) definition() error {
	self.take()
	function := &bcFunction{void: self.takes("void")}
	word := self.peek()
	if word.kind != bcName {
		return self.mistake()
	}
	self.take()
	function.name = word.text
	if err := self.wants("("); err != nil {
		return err
	}
	var err error
	if !self.peek().is(")") {
		if function.parameters, err = self.list(); err != nil {
			return err
		}
	}
	if err := self.wants(")"); err != nil {
		return err
	}
	if self.peek().kind == bcLine {
		self.take()
		self.warn("newline not allowed")
	}
	if err := self.wants("{"); err != nil {
		return err
	}
	if self.peek().kind != bcLine {
		self.warn("End of line required")
	}
	for self.peek().kind == bcLine {
		self.take()
	}
	if self.takes("auto") {
		if function.autos, err = self.list(); err != nil {
			return err
		}
		if word := self.peek(); word.kind != bcLine && !word.is(";") {
			return self.mistake()
		}
		self.take()
	}
	same := func(x []bcParameter, y []bcParameter) bool {
		for i, one := range x {
			for j, two := range y {
				if one.name == two.name && one.array == two.array && (len(x) == 0 || &x[0] != &y[0] || i != j) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case same(function.parameters, function.parameters):
		self.say("duplicate parameter names")
	case same(function.autos, function.autos):
		self.say("duplicate auto names")
	case same(function.parameters, function.autos):
		self.say("variable in both parameter and auto lists")
	}
	self.checkName(function.name)
	self.functions.size(function.name)
	// known from here on, so that its own calls of itself mean what it returns
	before := self.machine.functions[function.name]
	self.machine.define(&bcFunction{name: function.name, void: function.void, parameters: function.parameters})
	steps, labels, label := self.steps, self.labels, self.label
	self.begin()
	self.function = function
	err = self.block()
	self.function = nil
	if err != nil || self.mistaken {
		// the one before it stays
		if delete(self.machine.functions, function.name); before != nil {
			self.machine.define(before)
		}
		return err
	}
	self.emit('0', "")
	self.emit('R', "")
	function.steps = self.whole()
	self.steps, self.labels, self.label = steps, labels, label
	self.machine.define(function)
	return nil
}

// How tight each sign of two sides binds. An assignment stands between a comparison and a sum.
const (
	bcOrLevel = iota + 1
	bcAndLevel
	bcNotLevel
	bcCompareLevel
	bcAssignLevel
	bcSumLevel
	bcProductLevel
	bcPowerLevel
	bcMinusLevel
)

func bcLevel(word bcWord) int {
	switch word.kind {
	case bcCompare:
		return bcCompareLevel
	case bcSign:
		switch word.text {
		case "||":
			return bcOrLevel
		case "&&":
			return bcAndLevel
		case "+", "-":
			return bcSumLevel
		case "*", "/", "%":
			return bcProductLevel
		case "^":
			return bcPowerLevel
		}
	}
	return 0
}

// Reads an expression whose signs bind at least as tight as level.
func (self *bcParser) expression(level int) (flags int, err error) {
	if flags, err = self.operand(); err != nil {
		return 0, err
	}
	for {
		word := self.peek()
		found := bcLevel(word)
		if found == 0 || found < level {
			return flags, nil
		}
		self.take()
		void := func(flags int) {
			if flags&bcVoid != 0 {
				self.say("void expression with %s", word.text)
			}
		}
		void(flags)
		label, inner := 0, found+1
		switch word.text {
		case "&&":
			self.warn("&& operator")
			label = self.newLabel()
			self.emit('D', "")
			self.jump('Z', label)
			self.emit('p', "")
		case "||":
			self.warn("|| operator")
			label = self.newLabel()
			self.jump('B', label)
		case "^":
			inner = found
		}
		right, err := self.expression(inner)
		if err != nil {
			return 0, err
		}
		void(right)
		switch word.text {
		case "&&":
			self.emit('D', "")
			self.jump('Z', label)
			self.emit('p', "")
			self.emit('1', "")
			self.place(label)
			flags = (flags | right) &^ bcBracketed
		case "||":
			end := self.newLabel()
			self.jump('B', label)
			self.emit('0', "")
			self.jump('J', end)
			self.place(label)
			self.emit('1', "")
			self.place(end)
			flags = (flags | right) &^ bcBracketed
		case "==", "!=", "<=", ">=", "<", ">":
			self.emit(map[string]byte{"==": '=', "!=": '#', "<=": '{', ">=": '}', "<": '<', ">": '>'}[word.text], "")
			flags = bcPlain | bcCompared
		default:
			self.emit(word.text[0], "")
			flags = bcPlain
		}
	}
}

// A variable or an array's element, whose place is on the stack then.
func (self *bcParser) variable(word bcWord) (name string, array bool, err error) {
	if word.kind == bcKeyword {
		if word.text == "last" {
			self.warn("Last variable")
		}
		return word.text, false, nil
	}
	if !self.takes("[") {
		self.checkName(word.text)
		return word.text, false, nil
	}
	flags, err := self.expression(0)
	if err != nil {
		return "", false, err
	}
	if flags&bcVoid != 0 {
		self.say("void expression as subscript")
	}
	if flags&bcCompared != 0 {
		self.warn("comparison in subscript")
	}
	if err := self.wants("]"); err != nil {
		return "", false, err
	}
	self.checkName(word.text)
	return word.text, true, nil
}

func (self *bcParser) operand() (flags int, err error) {
	if self.held != nil {
		word := *self.held
		if self.held = nil; self.peek().is("(") {
			return self.calls(word.text)
		}
		return self.named(word)
	}
	word := self.peek()
	switch {
	case word.kind == bcNumber:
		self.take()
		if word.text == "0" || word.text == "1" {
			self.emit(word.text[0], "")
		} else {
			self.emit('K', word.text)
		}
		return bcPlain, nil
	case word.is("!"):
		self.take()
		flags, err := self.expression(bcNotLevel + 1)
		if err != nil {
			return 0, err
		}
		if flags&bcVoid != 0 {
			self.say("void expression with !")
		}
		self.warn("! operator")
		self.emit('!', "")
		return flags &^ bcBracketed, nil
	case word.is("-"):
		self.take()
		flags, err := self.expression(bcMinusLevel)
		if err != nil {
			return 0, err
		}
		if flags&bcVoid != 0 {
			self.say("void expression with -")
		}
		self.emit('n', "")
		return bcPlain, nil
	case word.is("("):
		self.take()
		flags, err := self.expression(0)
		if err != nil {
			return 0, err
		}
		if flags&bcVoid != 0 {
			self.say("void expression in parenthesis")
		}
		return flags | bcPlain | bcBracketed, self.wants(")")
	case word.kind == bcCount:
		self.take()
		if next := self.peek(); next.kind != bcName && !slices.Contains([]string{"ibase", "obase", "scale", "last"}, next.text) {
			return 0, self.mistake()
		}
		name, array, err := self.variable(self.take())
		if err != nil {
			return 0, err
		}
		steps := map[bool]string{false: "il", true: "AL"}[array]
		if word.text == "-" {
			steps = map[bool]string{false: "dl", true: "ML"}[array]
		}
		if array {
			self.emit('D', "")
		}
		self.emit(steps[0], name)
		self.emit(steps[1], name)
		return bcPlain, nil
	case word.is("length") || word.is("sqrt") || word.is("read"):
		self.take()
		return self.special(word.text)
	case word.is("scale"):
		self.take()
		if self.peek().is("(") {
			return self.special(word.text)
		}
		return self.named(word)
	case word.kind == bcName:
		self.take()
		if self.peek().is("(") {
			return self.calls(word.text)
		}
		return self.named(word)
	case word.is("ibase"), word.is("obase"), word.is("last"):
		return self.named(self.take())
	}
	return 0, self.mistake()
}

// A variable by itself, assigned to, or counted up or down after its use.
func (self *bcParser) named(word bcWord) (flags int, err error) {
	name, array, err := self.variable(word)
	if err != nil {
		return 0, err
	}
	load, store := byte('l'), byte('s')
	if array {
		load, store = 'L', 'S'
	}
	next := self.peek()
	switch next.kind {
	case bcAssign:
		self.take()
		if next.text != "" {
			if array {
				self.emit('D', "")
			}
			self.emit(load, name)
		}
		flags, err := self.expression(bcAssignLevel)
		if err != nil {
			return 0, err
		}
		if flags&bcVoid != 0 {
			self.say("Assignment of a void expression")
		}
		if flags&bcCompared != 0 {
			self.warn("comparison in assignment")
		}
		if next.text != "" {
			self.emit(next.text[0], "")
		}
		self.emit(store, name)
		return bcAssigned, nil
	case bcCount:
		self.take()
		up := next.text == "+"
		if array {
			self.emit('D', "")
			self.emit('L', name)
			self.emit('x', "")
			self.emit(map[bool]byte{true: 'A', false: 'M'}[up], name)
		} else {
			self.emit('l', name)
			self.emit(map[bool]byte{true: 'i', false: 'd'}[up], name)
		}
		return bcPlain, nil
	}
	self.emit(load, name)
	return bcPlain, nil
}

// length(x), scale(x), sqrt(x) and read().
func (self *bcParser) special(name string) (flags int, err error) {
	if err := self.wants("("); err != nil {
		return 0, err
	}
	if name == "read" {
		self.warn("read function")
	} else {
		flags, err := self.expression(0)
		if err != nil {
			return 0, err
		}
		if flags&bcVoid != 0 {
			self.say("void expression in %s()", name)
		}
	}
	self.emit('c', name)
	return bcPlain, self.wants(")")
}

func (self *bcParser) calls(name string) (flags int, err error) {
	self.take()
	kinds := ""
	for !self.peek().is(")") {
		array := false
		if word := self.peek(); word.kind == bcName {
			// a[] is the whole array, which two words tell from an element
			self.take()
			if self.peek().is("[") && self.arrayFollows() {
				self.checkName(word.text)
				self.emit('k', word.text)
				array = true
			} else {
				self.held = &word
			}
		}
		if !array {
			flags, err := self.expression(0)
			if err != nil {
				return 0, err
			}
			if flags&bcVoid != 0 {
				self.say("void argument")
			}
			if flags&bcCompared != 0 {
				self.warn("comparison in argument")
			}
		}
		kinds += map[bool]string{false: "0", true: "1"}[array]
		if !self.takes(",") {
			break
		}
		if self.peek().is(")") {
			return 0, self.mistake()
		}
	}
	if err := self.wants(")"); err != nil {
		return 0, err
	}
	self.checkName(name)
	self.add(bcStep{operation: 'C', text: name, kinds: kinds}, 1+self.functions.size(name)+len(kinds)+1)
	if function := self.machine.functions[name]; function != nil && function.void {
		return bcVoid, nil
	}
	return bcPlain, nil
}

// Takes [] where that is what follows.
func (self *bcParser) arrayFollows() bool {
	if !self.fill(func() bool { return strings.TrimLeft(self.text, " \t") != "" }) {
		return false
	}
	rest := strings.TrimLeft(self.text, " \t")
	if !strings.HasPrefix(rest, "]") {
		return false
	}
	self.take()
	self.text = rest[1:]
	return true
}
