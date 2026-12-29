package bash

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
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
