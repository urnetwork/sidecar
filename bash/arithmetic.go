package bash

import (
	"math"
	"strconv"
	"strings"
)

// Bash's own arithmetic, for the expressions whose mistakes or whose $words the interpreter reads otherwise than bash
// does. It reads an expression's text after its $words are expanded, as bash does, and says a mistake in bash's words.
type arithmetic struct {
	// A variable's value, and whether it has one.
	get func(name string) (value string, set bool)
	// Nil where nothing can be set.
	set func(name string, value string)
	// set -u.
	strict bool
	depth  int
}

// A mistake in an expression, in bash's words.
type arithmeticError struct {
	text string
	// An unset name under set -u, which ends the script and not only the command.
	unbound bool
}

func (self *arithmeticError) Error() string { return self.text }

// How deep the values of variables may be expressions themselves, as in bash.
const arithmeticDepth = 1024

func (self *arithmetic) evaluate(text string) (value int64, err error) {
	defer func() {
		if caught := recover(); caught != nil {
			mistake, ok := caught.(*arithmeticError)
			if !ok {
				panic(caught)
			}
			err = mistake
		}
	}()
	return self.expression(text), nil
}

func isArithmeticSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func (self *arithmetic) expression(text string) int64 {
	if strings.TrimLeft(text, " \t\n\r") == "" {
		return 0
	}
	reader := &arithmeticReader{arithmetic: self, text: text, end: len(text)}
	if arithmeticDepth <= self.depth {
		reader.last = 0
		reader.fail("expression recursion level exceeded")
	}
	self.depth += 1
	defer func() { self.depth -= 1 }()
	reader.next()
	value := reader.comma()
	if reader.token != tokenEnd {
		reader.fail("syntax error in expression")
	}
	return value
}

// The tokens that are more than one character. One of a single character is itself.
const (
	tokenEnd = iota + 256
	tokenNumber
	tokenName
	tokenEqual
	tokenNotEqual
	tokenLessEqual
	tokenGreaterEqual
	tokenAnd
	tokenOr
	tokenLeft
	tokenRight
	tokenPower
	tokenAssign
	tokenBeforeUp
	tokenBeforeDown
	tokenAfterUp
	tokenAfterDown
)

// Reads one expression, in the order of expr.c, so that a mistake is found at the same place.
type arithmeticReader struct {
	*arithmetic
	text string
	// Where the text is taken to end, before what follows a number that is wrong.
	end  int
	at   int
	last int
	// What stands where at is, and what was before it.
	token, before int
	value         int64
	name          string
	// The operator of an assignment such as +=.
	assign int
	// Above 0, nothing is looked up or set: the side of && or ?: that isn't taken.
	quiet int
}

func (self *arithmeticReader) fail(text string) {
	shown := strings.TrimLeft(self.text[:self.end], " \t\n\r")
	panic(&arithmeticError{text: shown + ": " + text + " (error token is \"" + self.text[min(self.last, self.end):self.end] + "\")"})
}

func isNameStart(c byte) bool { return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

func isNameByte(c byte) bool { return isNameStart(c) || '0' <= c && c <= '9' }

func (self *arithmeticReader) peek(ahead int) byte {
	if self.at+ahead < len(self.text) {
		return self.text[self.at+ahead]
	}
	return 0
}

func (self *arithmeticReader) next() {
	for isArithmeticSpace(self.peek(0)) {
		self.at += 1
	}
	if self.at == len(self.text) {
		self.before, self.token = self.token, tokenEnd
		return
	}
	self.last = self.at
	c := self.peek(0)
	switch {
	case isNameStart(c):
		self.nextName()
	case '0' <= c && c <= '9':
		begin := self.at
		for isNameByte(self.peek(0)) || self.peek(0) == '#' || self.peek(0) == '@' {
			self.at += 1
		}
		self.end = self.at
		self.value = self.number(self.text[begin:self.at])
		self.end = len(self.text)
		self.before, self.token = self.token, tokenNumber
	default:
		self.nextOperator(c)
	}
}

func (self *arithmeticReader) nextName() {
	begin := self.at
	for isNameByte(self.peek(0)) {
		self.at += 1
	}
	if self.peek(0) == '[' {
		depth, end := 0, self.at
		for ; end < len(self.text); end++ {
			if self.text[end] == '[' {
				depth += 1
			} else if self.text[end] == ']' {
				if depth -= 1; depth == 0 {
					break
				}
			}
		}
		if end == len(self.text) {
			self.fail("bad array subscript")
		}
		self.at = end + 1
	}
	name := self.text[begin:self.at]
	after := self.at
	for after < len(self.text) && isArithmeticSpace(self.text[after]) {
		after += 1
	}
	// a name that is set right here isn't looked up
	set := after < len(self.text) && self.text[after] == '=' && !strings.HasPrefix(self.text[after:], "==")
	self.before, self.token = self.token, tokenName
	self.name, self.value = name, 0
	if (!set || self.before == tokenBeforeUp || self.before == tokenBeforeDown) && self.quiet == 0 {
		self.value = self.lookUp(name)
	}
}

func (self *arithmetic) lookUp(name string) int64 {
	value, set := self.get(name)
	if !set && self.strict {
		panic(&arithmeticError{text: name + ": unbound variable", unbound: true})
	}
	return self.expression(value)
}

// The operators of two or three characters, the longest first.
var arithmeticOperators = []struct {
	text  string
	token int
	// What an assignment does first, 0 for none.
	assign int
}{
	{text: "<<=", token: tokenAssign, assign: tokenLeft}, {text: ">>=", token: tokenAssign, assign: tokenRight},
	{text: "==", token: tokenEqual}, {text: "!=", token: tokenNotEqual}, {text: "<=", token: tokenLessEqual}, {text: ">=", token: tokenGreaterEqual},
	{text: "<<", token: tokenLeft}, {text: ">>", token: tokenRight}, {text: "&&", token: tokenAnd}, {text: "||", token: tokenOr}, {text: "**", token: tokenPower},
	{text: "*=", token: tokenAssign, assign: '*'}, {text: "/=", token: tokenAssign, assign: '/'}, {text: "%=", token: tokenAssign, assign: '%'},
	{text: "+=", token: tokenAssign, assign: '+'}, {text: "-=", token: tokenAssign, assign: '-'}, {text: "&=", token: tokenAssign, assign: '&'},
	{text: "^=", token: tokenAssign, assign: '^'}, {text: "|=", token: tokenAssign, assign: '|'},
}

const (
	arithmeticSingles = "=><+-*/%!()&|^~?:,"
)

func (self *arithmeticReader) nextOperator(c byte) {
	take := func(token int, length int) {
		self.at += length
		self.before, self.token = self.token, token
	}
	if (c == '+' || c == '-') && self.peek(1) == c {
		up := c == '+'
		switch self.token {
		case tokenName:
			take(map[bool]int{true: tokenAfterUp, false: tokenAfterDown}[up], 2)
			return
		case tokenNumber:
			if self.before != tokenBeforeUp && self.before != tokenBeforeDown {
				break
			}
			self.at += 2
			self.fail(string([]byte{c, c}) + ": assignment requires lvalue")
		}
		after := self.at + 2
		for after < len(self.text) && isArithmeticSpace(self.text[after]) {
			after += 1
		}
		if after < len(self.text) && isNameStart(self.text[after]) {
			take(map[bool]int{true: tokenBeforeUp, false: tokenBeforeDown}[up], 2)
			return
		}
		take(int(c), 1)
		return
	}
	for _, one := range arithmeticOperators {
		if strings.HasPrefix(self.text[self.at:], one.text) {
			self.assign = one.assign
			take(one.token, len(one.text))
			return
		}
	}
	if strings.IndexByte(arithmeticSingles, c) < 0 {
		if self.token == tokenNumber || self.token == tokenName || self.token == ')' {
			self.fail("syntax error: invalid arithmetic operator")
		}
		self.fail("syntax error: operand expected")
	}
	take(int(c), 1)
}

// A number as bash reads it: 0x for 16, a 0 in front for 8, and base#digits.
func (self *arithmeticReader) number(text string) int64 {
	base, value, based := int64(10), int64(0), false
	if text[0] == '0' {
		if len(text) == 1 {
			return 0
		}
		base, based, text = 8, true, text[1:]
		if text[0] == 'x' || text[0] == 'X' {
			base, text = 16, text[1:]
		}
	}
	for i := 0; i < len(text); i++ {
		c, digit := text[i], int64(0)
		switch {
		case c == '#':
			switch {
			case based:
				self.fail("invalid number")
			case value < 2 || 64 < value:
				self.fail("invalid arithmetic base")
			case i+1 == len(text):
				self.fail("invalid integer constant")
			}
			base, value, based = value, 0, true
			continue
		case '0' <= c && c <= '9':
			digit = int64(c - '0')
		case 'a' <= c && c <= 'z':
			digit = int64(c-'a') + 10
		case 'A' <= c && c <= 'Z':
			digit = int64(c-'A') + 10
			if 36 < base {
				digit += 26
			}
		case c == '@':
			digit = 62
		default:
			digit = 63
		}
		if base <= digit {
			self.fail("value too great for base")
		}
		value = value*base + digit
	}
	return value
}

func (self *arithmeticReader) comma() int64 {
	value := self.assignment()
	for self.token == ',' {
		self.next()
		value = self.assignment()
	}
	return value
}

func (self *arithmeticReader) store(name string, value int64) {
	if self.quiet == 0 && self.set != nil {
		self.set(name, strconv.FormatInt(value, 10))
	}
}

func (self *arithmeticReader) assignment() int64 {
	value := self.condition()
	if self.token != '=' && self.token != tokenAssign {
		return value
	}
	operator := 0
	if self.token == tokenAssign {
		operator = self.assign
	}
	if self.before != tokenName {
		self.fail("attempted assignment to non-variable")
	}
	name, begin := self.name, self.at
	self.next()
	right := self.assignment()
	if operator != 0 {
		right = self.apply(operator, value, right, begin)
	}
	self.store(name, right)
	self.before = tokenNumber
	return right
}

// Two numbers put together. begin is where the second one begins.
func (self *arithmeticReader) apply(operator int, left int64, right int64, begin int) int64 {
	switch operator {
	case '*':
		return left * right
	case '/', '%':
		if right == 0 {
			if self.quiet == 0 {
				self.last = begin
				for self.last < len(self.text) && isArithmeticSpace(self.text[self.last]) {
					self.last += 1
				}
				self.fail("division by 0")
			}
			right = 1
		}
		if left == math.MinInt64 && right == -1 {
			if operator == '%' {
				return 0
			}
			return left
		}
		if operator == '%' {
			return left % right
		}
		return left / right
	case '+':
		return left + right
	case '-':
		return left - right
	case tokenLeft:
		// a machine shifts by the lowest six bits
		return left << (uint64(right) & 63)
	case tokenRight:
		return left >> (uint64(right) & 63)
	case '&':
		return left & right
	case '^':
		return left ^ right
	}
	return left | right
}

func (self *arithmeticReader) condition() int64 {
	chosen := self.binary(0)
	if self.token != '?' {
		return chosen
	}
	side := func(taken bool, read func() int64) int64 {
		if !taken {
			self.quiet += 1
			defer func() { self.quiet -= 1 }()
		}
		return read()
	}
	first := side(chosen != 0, func() int64 {
		self.next()
		if self.token == tokenEnd || self.token == ':' {
			self.fail("expression expected")
		}
		return self.comma()
	})
	if self.token != ':' {
		self.fail("`:' expected for conditional expression")
	}
	second := side(chosen == 0, func() int64 {
		self.next()
		if self.token == tokenEnd {
			self.fail("expression expected")
		}
		return self.condition()
	})
	self.before = tokenNumber
	if chosen != 0 {
		return first
	}
	return second
}

// The operators of two sides, those that bind least first.
var arithmeticLevels = [][]int{{tokenOr}, {tokenAnd}, {'|'}, {'^'}, {'&'}, {tokenEqual, tokenNotEqual}, {tokenLessEqual, tokenGreaterEqual, '<', '>'},
	{tokenLeft, tokenRight}, {'+', '-'}, {'*', '/', '%'}}

func arithmeticTruth(holds bool) int64 {
	if holds {
		return 1
	}
	return 0
}

func (self *arithmeticReader) binary(level int) int64 {
	if level == len(arithmeticLevels) {
		return self.power()
	}
	left := self.binary(level + 1)
	for {
		operator, found := self.token, false
		for _, one := range arithmeticLevels[level] {
			found = found || one == operator
		}
		if !found {
			return left
		}
		begin := self.at
		if operator == tokenAnd || operator == tokenOr {
			skipped := (left == 0) == (operator == tokenAnd)
			if skipped {
				self.quiet += 1
			}
			self.next()
			right := self.binary(level + 1)
			if skipped {
				self.quiet -= 1
			}
			if operator == tokenAnd {
				left = arithmeticTruth(left != 0 && right != 0)
			} else {
				left = arithmeticTruth(left != 0 || right != 0)
			}
			self.before = tokenNumber
			continue
		}
		self.next()
		right := self.binary(level + 1)
		switch operator {
		case tokenEqual:
			left = arithmeticTruth(left == right)
		case tokenNotEqual:
			left = arithmeticTruth(left != right)
		case tokenLessEqual:
			left = arithmeticTruth(left <= right)
		case tokenGreaterEqual:
			left = arithmeticTruth(left >= right)
		case '<':
			left = arithmeticTruth(left < right)
		case '>':
			left = arithmeticTruth(left > right)
		default:
			left = self.apply(operator, left, right, begin)
		}
		self.before = tokenNumber
	}
}

func (self *arithmeticReader) power() int64 {
	base := self.unary()
	for self.token == tokenPower {
		self.next()
		exponent := self.power()
		self.before = tokenNumber
		if exponent < 0 {
			self.fail("exponent less than 0")
		}
		result := int64(1)
		for factor := base; 0 < exponent; exponent >>= 1 {
			if exponent&1 != 0 {
				result *= factor
			}
			factor *= factor
		}
		base = result
	}
	return base
}

func (self *arithmeticReader) unary() int64 {
	operator := self.token
	switch operator {
	case '!', '~', '-', '+':
	default:
		return self.operand()
	}
	self.next()
	value := self.unary()
	self.before = tokenNumber
	switch operator {
	case '!':
		return arithmeticTruth(value == 0)
	case '~':
		return ^value
	case '-':
		return -value
	}
	return value
}

func (self *arithmeticReader) operand() int64 {
	switch self.token {
	case tokenBeforeUp, tokenBeforeDown:
		step := int64(1)
		if self.token == tokenBeforeDown {
			step = -1
		}
		self.next()
		if self.token != tokenName {
			self.fail("identifier expected after pre-increment or pre-decrement")
		}
		value := self.value + step
		self.store(self.name, value)
		self.token = tokenNumber
		self.next()
		return value
	case '(':
		self.next()
		value := self.comma()
		if self.token != ')' {
			self.fail("missing `)'")
		}
		self.next()
		return value
	case tokenNumber:
		value := self.value
		self.next()
		return value
	case tokenName:
		value, name := self.value, self.name
		self.next()
		if self.token == tokenAfterUp || self.token == tokenAfterDown {
			step := int64(1)
			if self.token == tokenAfterDown {
				step = -1
			}
			self.store(name, value+step)
			self.token = tokenNumber
			self.next()
			return value
		}
		return value
	}
	self.fail("syntax error: operand expected")
	return 0
}
