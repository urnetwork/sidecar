package bash

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/urnetwork/sidecar/decimal"
)

// A number as bc writes it: without a 0 before its point.
func bcText(number decimal.Number) string {
	if number.Value.Sign() == 0 {
		return "0"
	}
	digits, sign := number.Digits(), ""
	if number.Value.Sign() < 0 {
		sign = "-"
	}
	whole, fraction := digits[:len(digits)-number.Scale], digits[len(digits)-number.Scale:]
	if fraction == "" {
		return sign + whole
	}
	return sign + strings.TrimPrefix(whole, "0") + "." + fraction
}

const bcDigits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// The number in another base, as bc writes it: from 17 on each digit is a number of its own after a space.
func bcTextIn(number decimal.Number, base int) string {
	if base == 10 || number.Value.Sign() == 0 {
		return bcText(number)
	}
	out := strings.Builder{}
	if number.Value.Sign() < 0 {
		out.WriteByte('-')
	}
	unit := decimal.Power10(number.Scale)
	whole, fraction := new(big.Int).QuoRem(new(big.Int).Abs(number.Value), unit, new(big.Int))
	width := len(fmt.Sprint(base - 1))
	radix := big.NewInt(int64(base))
	if base <= 16 {
		if whole.Sign() != 0 {
			out.WriteString(strings.ToUpper(whole.Text(base)))
		}
	} else {
		digits := []int64{}
		for whole.Sign() != 0 {
			digit := new(big.Int)
			whole.QuoRem(whole, radix, digit)
			digits = append(digits, digit.Int64())
		}
		for i := len(digits) - 1; 0 <= i; i-- {
			fmt.Fprintf(&out, " %0*d", width, digits[i])
		}
	}
	if number.Scale == 0 {
		return out.String()
	}
	out.WriteByte('.')
	// as many digits as tell so many places apart
	reach, first := big.NewInt(1), true
	for reach.Cmp(unit) < 0 {
		digit := new(big.Int)
		digit.QuoRem(fraction.Mul(fraction, radix), unit, fraction)
		switch {
		case base <= 16:
			out.WriteByte(bcDigits[digit.Int64()])
		case first:
			fmt.Fprintf(&out, "%0*d", width, digit.Int64())
		default:
			fmt.Fprintf(&out, " %0*d", width, digit.Int64())
		}
		first = false
		reach.Mul(reach, radix)
	}
	return out.String()
}

// A number as it was typed, read in a base. A digit too large for the base counts as its largest, but where it stands alone.
func parseBcNumber(text string, base int) decimal.Number {
	text, negative := strings.CutPrefix(text, "-")
	whole, fraction, _ := strings.Cut(text, ".")
	read := func(digits string, alone bool) *big.Int {
		if digits == "" {
			return new(big.Int)
		}
		if base == 10 && !strings.ContainsFunc(digits, func(c rune) bool { return '9' < c }) {
			value, _ := new(big.Int).SetString(digits, 10)
			return value
		}
		value, radix := new(big.Int), big.NewInt(int64(base))
		for i := range len(digits) {
			digit := strings.IndexByte(bcDigits, digits[i])
			if base <= digit && !(alone && len(digits) == 1) {
				digit = base - 1
			}
			value.Add(value.Mul(value, radix), big.NewInt(int64(digit)))
		}
		return value
	}
	number := decimal.Number{Value: read(whole, true)}
	if fraction != "" {
		over := new(big.Int).Exp(big.NewInt(int64(base)), big.NewInt(int64(len(fraction))), nil)
		number = number.Add(decimal.Number{Value: read(fraction, false)}.Divide(decimal.Number{Value: over}, len(fraction)))
	}
	if negative {
		return number.Negate()
	}
	return number
}

type bcArray struct {
	values map[int]decimal.Number
}

// What a function's call put away, to be put back when it returns.
type bcSaved struct {
	parameter bcParameter
	value     decimal.Number
	has       bool
	elements  *bcArray
}

type bcFrame struct {
	function *bcFunction
	at       int
	base     int
	saved    []bcSaved
}

// Runs steps, over what the lines before have left.
type bcMachine struct {
	ctx  context.Context
	call *Call
	out  *bufio.Writer
	// How many characters are on the line, and how many it may have, 0 for any number.
	column, width int
	standard      bool
	// What read() takes.
	read func() string

	inputBase, outputBase, scale int
	last                         decimal.Number
	values                       map[string]decimal.Number
	arrays                       map[string]*bcArray
	functions                    map[string]*bcFunction

	stack []decimal.Number
	// The arrays that are given to a call as they are, by their names.
	arguments []string
	frames    []bcFrame
	current   bcFrame
	failed    bool
	// How many elements the arrays hold together.
	elementCount int64
}

func (self *bcMachine) define(function *bcFunction) { self.functions[function.name] = function }

func (self *bcMachine) report(kind string, address int, format string, values ...any) {
	self.out.Flush()
	fmt.Fprintf(self.call.Stderr, "Runtime %s (func=%s, adr=%d): %s\n", kind, self.current.function.name, address, fmt.Sprintf(format, values...))
}

func (self *bcMachine) fail(address int, format string, values ...any) {
	self.report("error", address, format, values...)
	self.failed = true
}

func (self *bcMachine) push(value decimal.Number) { self.stack = append(self.stack, value) }

func (self *bcMachine) pop() decimal.Number {
	if len(self.stack) == 0 {
		return decimal.Whole(0)
	}
	value := self.stack[len(self.stack)-1]
	self.stack = self.stack[:len(self.stack)-1]
	return value
}

func (self *bcMachine) top() decimal.Number {
	if len(self.stack) == 0 {
		return decimal.Whole(0)
	}
	return self.stack[len(self.stack)-1]
}

// Writes text, breaking a line that gets too long.
func (self *bcMachine) print(text string, broken bool) {
	for i := range len(text) {
		switch c := text[i]; {
		case c == '\n':
			self.column = 0
			self.out.WriteByte('\n')
		default:
			if broken && self.width != 0 {
				if self.column += 1; self.column == self.width-1 {
					self.out.WriteString("\\\n")
					self.column = 1
				}
			}
			self.out.WriteByte(c)
		}
	}
}

func (self *bcMachine) variable(name string) decimal.Number {
	switch name {
	case "ibase":
		return decimal.Whole(int64(self.inputBase))
	case "obase":
		return decimal.Whole(int64(self.outputBase))
	case "scale":
		return decimal.Whole(int64(self.scale))
	case "last":
		if self.last.Value == nil {
			return decimal.Whole(0)
		}
		return self.last
	}
	if value, ok := self.values[name]; ok {
		return value
	}
	return decimal.Whole(0)
}

func (self *bcMachine) assign(address int, name string, value decimal.Number) {
	most := map[string]int64{"ibase": int64(len(bcDigits)), "obase": math.MaxInt32, "scale": math.MaxInt32}[name]
	least := map[string]int64{"ibase": 2, "obase": 2}[name]
	if name == "last" {
		self.last = value
		return
	}
	if most == 0 {
		self.values[name] = value
		return
	}
	number := value.To(0).Value
	set := least
	switch {
	case value.Value.Sign() < 0:
		self.report("warning", address, "negative %s, set to %d", name, least)
	case number.Cmp(big.NewInt(least)) < 0:
		self.report("warning", address, "%s too small, set to %d", name, least)
	case 0 < number.Cmp(big.NewInt(most)):
		self.report("warning", address, "%s too large, set to %d", name, most)
		set = most
	default:
		set = number.Int64()
	}
	switch name {
	case "ibase":
		self.inputBase = int(set)
	case "obase":
		self.outputBase = int(set)
	case "scale":
		self.scale = int(set)
	}
}

func (self *bcMachine) array(name string) *bcArray {
	array := self.arrays[name]
	if array == nil {
		array = &bcArray{values: map[int]decimal.Number{}}
		self.arrays[name] = array
	}
	return array
}

// The most elements GNU's array has.
const bcElementCount = 16777215

func (self *bcMachine) index(address int, name string, value decimal.Number) (int, bool) {
	number := value.To(0).Value
	if number.Sign() < 0 || !number.IsInt64() || bcElementCount < number.Int64() {
		self.fail(address, "Array %s subscript out of bounds.", name)
		return 0, false
	}
	return int(number.Int64()), true
}

func (self *bcMachine) element(name string, at int) decimal.Number {
	if value, ok := self.array(name).values[at]; ok {
		return value
	}
	return decimal.Whole(0)
}

func (self *bcMachine) setElement(address int, name string, at int, value decimal.Number) {
	array := self.array(name)
	if _, ok := array.values[at]; !ok {
		if !self.grow(address, 1) {
			return
		}
	}
	array.values[at] = value
}

// Counts values that are kept, up to what a command may hold.
func (self *bcMachine) grow(address int, count int) bool {
	const byteCount = 64
	self.elementCount += int64(count)
	if self.call.Settings.HoldByteCount/byteCount < self.elementCount {
		self.fail(address, "%s", errHoldLimit)
		return false
	}
	return true
}

func bcTruth(yes bool) decimal.Number {
	if yes {
		return decimal.Whole(1)
	}
	return decimal.Whole(0)
}

// Runs the steps of one line. It answers whether bc ends with them.
func (self *bcMachine) run(steps []bcStep) (ends bool) {
	self.current, self.failed = bcFrame{function: &bcFunction{name: "(main)", steps: steps}, base: 0}, false
	defer func() {
		for 0 < len(self.frames) {
			self.leave()
		}
		self.stack, self.arguments = self.stack[:0], self.arguments[:0]
	}()
	for count := 0; !self.failed && self.current.at < len(self.current.function.steps); count++ {
		if count%1024 == 0 && self.ctx.Err() != nil {
			return true
		}
		step := &self.current.function.steps[self.current.at]
		self.current.at += 1
		switch step.operation {
		case 'B', 'J', 'Z':
			if step.operation == 'J' || (self.pop().Value.Sign() != 0) == (step.operation == 'B') {
				self.current.at = step.target
			}
		case '0', '1':
			self.push(decimal.Whole(int64(step.operation - '0')))
		case 'K':
			base := self.inputBase
			if 0 < len(self.frames) {
				base = self.current.base
			}
			if step.value.Value == nil || step.base != base {
				step.value, step.base = parseBcNumber(step.text, base), base
			}
			self.push(step.value)
		case 'k':
			self.arguments = append(self.arguments, step.text)
			self.push(decimal.Whole(0))
		case 'l':
			self.push(self.variable(step.text))
		case 's':
			self.assign(step.to, step.text, self.top())
		case 'i', 'd':
			change := decimal.Whole(1)
			if step.operation == 'd' {
				change = decimal.Whole(-1)
			}
			self.assign(step.to, step.text, self.variable(step.text).Add(change))
		case 'L':
			if at, ok := self.index(step.to, step.text, self.pop()); ok {
				self.push(self.element(step.text, at))
			}
		case 'S':
			value := self.pop()
			if at, ok := self.index(step.to, step.text, self.pop()); ok {
				self.setElement(step.to, step.text, at, value)
				self.push(value)
			}
		case 'A', 'M':
			change := decimal.Whole(1)
			if step.operation == 'M' {
				change = decimal.Whole(-1)
			}
			if at, ok := self.index(step.to, step.text, self.pop()); ok {
				self.setElement(step.to, step.text, at, self.element(step.text, at).Add(change))
			}
		case 'D':
			self.push(self.top())
		case 'x':
			top, below := self.pop(), self.pop()
			self.push(top)
			self.push(below)
		case 'p':
			self.pop()
		case 'W', 'P':
			value := self.pop()
			self.print(bcTextIn(value, self.outputBase), true)
			if step.operation == 'W' {
				self.print("\n", true)
			}
			self.last = value
		case 'w':
			self.print(step.text, !self.standard)
		case 'O':
			self.print(bcUnescape(step.text), !self.standard)
		case 'h':
			return true
		case 'n':
			self.push(self.pop().Negate())
		case '!':
			self.push(bcTruth(self.pop().Value.Sign() == 0))
		case '=', '#', '<', '>', '{', '}':
			right := self.pop()
			order := self.pop().Compare(right)
			self.push(bcTruth(map[byte]bool{'=': order == 0, '#': order != 0, '<': order < 0, '>': 0 < order, '{': order <= 0, '}': 0 <= order}[step.operation]))
		case '+', '-', '*', '/', '%', '^':
			right := self.pop()
			self.reckon(step, self.pop(), right)
		case 'c':
			self.special(step)
		case 'C':
			self.enter(step)
		case 'R':
			if len(self.frames) == 0 {
				self.fail(step.to, "Return from main program.")
				break
			}
			self.leave()
		}
	}
	return false
}

// A text of print, whose \q is a quote. A backslash before another letter goes with it.
func bcUnescape(text string) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			out.WriteByte(text[i])
			continue
		}
		if i += 1; i < len(text) {
			if at := strings.IndexByte(`abfnqrt\`, text[i]); 0 <= at {
				out.WriteByte("\a\b\f\n\"\r\t\\"[at])
			}
		}
	}
	return out.String()
}

// Whether a number of so many digits is one that this bc reckons with. Work on a larger one couldn't be stopped.
func (self *bcMachine) fits(address int, digitCount int64) bool {
	if int64(self.call.Settings.DigitCount) < digitCount {
		self.fail(address, "%s", errHoldLimit)
		return false
	}
	return true
}

func (self *bcMachine) reckon(step *bcStep, left decimal.Number, right decimal.Number) {
	size := left.Size() + right.Size()
	if step.operation == '/' || step.operation == '%' {
		size += int64(self.scale)
	}
	if step.operation != '^' && !self.fits(step.to, size) {
		return
	}
	switch step.operation {
	case '+':
		self.push(left.Add(right))
	case '-':
		self.push(left.Add(right.Negate()))
	case '*':
		self.push(left.Multiply(right, self.scale))
	case '/', '%':
		if right.Value.Sign() == 0 {
			self.fail(step.to, "%s", map[byte]string{'/': "Divide by zero", '%': "Modulo by zero"}[step.operation])
			return
		}
		if step.operation == '/' {
			self.push(left.Divide(right, self.scale))
		} else {
			self.push(left.Remainder(right, self.scale))
		}
	case '^':
		self.raise(step, left, right)
	}
}

func (self *bcMachine) raise(step *bcStep, base decimal.Number, exponent decimal.Number) {
	if exponent.Scale != 0 {
		self.report("warning", step.to, "non-zero scale in exponent")
	}
	count := exponent.To(0).Value
	if count.Sign() == 0 {
		self.push(decimal.Whole(1))
		return
	}
	times := new(big.Int).Abs(count)
	if base.Value.Sign() == 0 || base.Value.CmpAbs(big.NewInt(1)) == 0 && base.Scale == 0 {
		// 0 and 1 stay small, however often
		times = new(big.Int).SetUint64(2 - uint64(times.Bit(0)))
	}
	size := new(big.Int).Mul(times, big.NewInt(base.Size()))
	if !size.IsInt64() || int64(self.call.Settings.DigitCount) < size.Int64() {
		self.fail(step.to, "exponent too large in raise")
		return
	}
	value := decimal.Number{Value: new(big.Int).Exp(base.Value, times, nil), Scale: base.Scale * int(times.Int64())}
	if count.Sign() < 0 {
		if value.Value.Sign() == 0 {
			self.fail(step.to, "divide by zero")
			return
		}
		if !self.fits(step.to, value.Size()+int64(self.scale)) {
			return
		}
		self.push(decimal.Whole(1).Divide(value, self.scale))
		return
	}
	self.push(value.To(min(value.Scale, max(self.scale, base.Scale))))
}

func (self *bcMachine) special(step *bcStep) {
	switch step.text {
	case "length":
		value := self.pop()
		count := value.WholeDigitCount() + value.Scale
		if value.Scale != 0 && value.WholeDigitCount() == 1 && value.To(0).Value.Sign() == 0 {
			count = value.Scale
		}
		self.push(decimal.Whole(int64(count)))
	case "scale":
		self.push(decimal.Whole(int64(self.pop().Scale)))
	case "read":
		self.push(parseBcNumber(self.read(), self.inputBase))
	case "sqrt":
		value := self.pop()
		scale := max(self.scale, value.Scale)
		switch {
		case value.Value.Sign() < 0:
			self.fail(step.to, "Square root of a negative number")
		case value.Value.Sign() == 0:
			self.push(decimal.Whole(0))
		case value.Compare(decimal.Whole(1)) == 0:
			self.push(decimal.Whole(1))
		case self.fits(step.to, value.Size()+2*int64(scale)):
			self.push(decimal.Number{Value: new(big.Int).Sqrt(value.To(2 * scale).Value), Scale: scale})
		}
	}
}

// The functions of -l by their names.
func (self *bcMachine) library(name string, values []decimal.Number) (result decimal.Number, err error) {
	x := values[len(values)-1]
	functions := &decimal.Functions{Scale: self.scale, DigitCount: self.call.Settings.DigitCount}
	switch name {
	case "e":
		result, err = functions.Exponential(self.ctx, x)
	case "l":
		if result, err = functions.Logarithm(self.ctx, x); err == decimal.ErrNotPositive {
			// GNU's answers its least number
			return decimal.Number{Value: new(big.Int).Mul(new(big.Int).Sub(big.NewInt(1), decimal.Power10(self.scale)), decimal.Power10(self.scale)), Scale: self.scale}, nil
		}
	case "s":
		result, err = functions.Sine(self.ctx, x)
	case "c":
		result, err = functions.Cosine(self.ctx, x)
	case "a":
		result, err = functions.Arctangent(self.ctx, x)
	case "j":
		result, err = functions.Bessel(self.ctx, values[0], x)
	}
	if err == decimal.ErrTooLarge {
		err = errHoldLimit
	}
	return result, err
}

// Calls a function: its parameters take the values on the stack, and its own variables begin at 0.
func (self *bcMachine) enter(step *bcStep) {
	address := step.to - len(step.kinds) - 1
	function := self.functions[step.text]
	if function == nil {
		self.fail(address, "Function %s not defined.", step.text)
		return
	}
	if function.native && len(function.parameters) == len(step.kinds) && !strings.Contains(step.kinds, "1") {
		from := max(0, len(self.stack)-len(step.kinds))
		result, err := self.library(function.name, self.stack[from:])
		if self.stack = self.stack[:from]; err != nil {
			self.fail(step.to, "%s", errorText(err))
			return
		}
		self.push(result)
		return
	}
	// as many calls inside each other as there is room for
	self.grow(step.to, len(function.parameters)+len(function.autos)+1)
	saved := []bcSaved{}
	save := func(one bcParameter) {
		kept := bcSaved{parameter: one, elements: self.arrays[one.name]}
		kept.value, kept.has = self.values[one.name]
		saved = append(saved, kept)
	}
	for i := len(step.kinds) - 1; 0 <= i; i-- {
		address += 1
		if len(function.parameters) < len(step.kinds)-i {
			self.fail(address, "Parameter number mismatch")
			break
		}
		// GNU's takes them from the last
		one, value := function.parameters[len(function.parameters)-(len(step.kinds)-i)], self.pop()
		if step.kinds[i] == '0' && !one.array {
			save(one)
			self.values[one.name] = value
			continue
		}
		if step.kinds[i] == '0' || !one.array {
			comma := ","
			if one.array {
				comma = ""
			}
			self.fail(address, "Parameter type mismatch%s parameter %s.", comma, one.name)
			self.fail(address+1, "Parameter number mismatch")
			break
		}
		from := self.array(self.arguments[len(self.arguments)-1])
		self.arguments = self.arguments[:len(self.arguments)-1]
		if save(one); !one.shared {
			if !self.grow(address, len(from.values)) {
				break
			}
			copied := &bcArray{values: make(map[int]decimal.Number, len(from.values))}
			for at, value := range from.values {
				copied.values[at] = value
			}
			from = copied
		}
		self.arrays[one.name] = from
	}
	if !self.failed && len(step.kinds) < len(function.parameters) {
		self.fail(step.to, "Parameter number mismatch")
	}
	for _, one := range function.autos {
		if save(one); one.array {
			delete(self.arrays, one.name)
		} else {
			delete(self.values, one.name)
		}
	}
	self.frames = append(self.frames, self.current)
	self.current = bcFrame{function: function, base: self.inputBase, saved: saved}
}

// Returns from a function, whose result is on the stack.
func (self *bcMachine) leave() {
	for i := len(self.current.saved) - 1; 0 <= i; i-- {
		one := self.current.saved[i]
		name := one.parameter.name
		if !one.parameter.array {
			if self.values[name] = one.value; !one.has {
				delete(self.values, name)
			}
			continue
		}
		if array := self.arrays[name]; array != nil && !one.parameter.shared {
			self.elementCount -= int64(len(array.values))
		}
		if self.arrays[name] = one.elements; one.elements == nil {
			delete(self.arrays, name)
		}
	}
	self.elementCount -= int64(len(self.current.function.parameters) + len(self.current.function.autos) + 1)
	self.current = self.frames[len(self.frames)-1]
	self.frames = self.frames[:len(self.frames)-1]
}
