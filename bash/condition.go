package bash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/sh/expand"
)

// test and [, as bash's own have it, or as the program of that name has where program is set, whose words are others.
type condition struct {
	ctx     context.Context
	call    *Call
	program bool
	words   []string
	at      int
	// A name's value, where the shell knows more of it than the environment.
	variable func(name string) bool
	option   func(name string) bool
}

type conditionError struct {
	text string
}

func (self *condition) fail(format string, values ...any) {
	panic(&conditionError{text: fmt.Sprintf(format, values...)})
}

// Answers 0, 1, or 2 with what is wrong.
func (self *condition) judge() (status int, mistake string) {
	defer func() {
		if caught := recover(); caught != nil {
			found, ok := caught.(*conditionError)
			if !ok {
				panic(caught)
			}
			status, mistake = 2, found.text
		}
	}()
	if len(self.words) == 0 {
		return 1, ""
	}
	holds := self.whole(len(self.words))
	if self.at < len(self.words) {
		if self.program {
			self.fail("extra argument %s", quoteOperand(self.words[self.at]))
		}
		if word := self.words[self.at]; strings.HasPrefix(word, "-") {
			self.fail("syntax error: `%s' unexpected", word)
		}
		self.fail("too many arguments")
	}
	if holds {
		return 0, ""
	}
	return 1, ""
}

func (self *condition) word(ahead int) string {
	if self.at+ahead < len(self.words) {
		return self.words[self.at+ahead]
	}
	return ""
}

func (self *condition) short() {
	if self.program {
		self.fail("missing argument after %s", quoteOperand(self.words[len(self.words)-1]))
	}
	self.fail("argument expected")
}

func (self *condition) whole(count int) bool {
	switch count {
	case 1:
		self.at += 1
		return self.words[self.at-1] != ""
	case 2:
		return self.two()
	case 3:
		return self.three()
	case 4:
		if self.word(0) == "!" {
			self.at += 1
			return !self.three()
		}
		if self.word(0) == "(" && self.words[len(self.words)-1] == ")" {
			self.at += 1
			holds := self.two()
			self.at = len(self.words)
			return holds
		}
	}
	return self.expression()
}

func isUnaryTest(word string) bool {
	return len(word) == 2 && word[0] == '-' && strings.IndexByte("abcdefghknoprstuvwxzGLNORS", word[1]) >= 0
}

func isBinaryTest(word string) bool {
	switch word {
	case "=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef":
		return true
	}
	return false
}

func (self *condition) two() bool {
	first := self.word(0)
	switch {
	case first == "!":
		self.at += 2
		return self.words[self.at-1] == ""
	case isUnaryTest(first):
		return self.unary()
	case self.program && !(len(first) == 2 && first[0] == '-'):
		self.short()
	case self.program:
		self.fail("%s: unary operator expected", quoteOperand(first))
	}
	self.fail("%s: unary operator expected", first)
	return false
}

func (self *condition) three() bool {
	first, middle := self.word(0), self.word(1)
	switch {
	case isBinaryTest(middle):
		return self.binary()
	case !self.program && (middle == "-a" || middle == "-o"):
		self.at += 3
		left, right := first != "", self.words[self.at-1] != ""
		if middle == "-a" {
			return left && right
		}
		return left || right
	case first == "!":
		self.at += 1
		return !self.two()
	case first == "(" && self.word(2) == ")":
		self.at += 3
		return middle != ""
	case self.program && (middle == "-a" || middle == "-o"):
		return self.expression()
	case self.program:
		self.fail("%s: binary operator expected", quoteOperand(middle))
	}
	self.fail("%s: binary operator expected", middle)
	return false
}

func (self *condition) expression() bool {
	if len(self.words) <= self.at {
		self.short()
	}
	return self.or()
}

func (self *condition) or() bool {
	holds := self.and()
	for self.word(0) == "-o" && self.at < len(self.words) {
		self.at += 1
		right := self.and()
		holds = holds || right
	}
	return holds
}

func (self *condition) and() bool {
	holds := self.term()
	for self.word(0) == "-a" && self.at < len(self.words) {
		self.at += 1
		right := self.term()
		holds = holds && right
	}
	return holds
}

func (self *condition) term() bool {
	if len(self.words) <= self.at {
		self.short()
	}
	if self.word(0) == "!" {
		self.at += 1
		return !self.term()
	}
	if self.word(0) == "(" && self.at+1 < len(self.words) {
		self.at += 1
		holds := self.expression()
		switch {
		case len(self.words) <= self.at:
			if self.program {
				self.fail("')' expected")
			}
			self.fail("`)' expected")
		case self.word(0) != ")":
			if self.program {
				self.fail("')' expected, found %s", self.word(0))
			}
			self.fail("`)' expected, found %s", self.word(0))
		}
		self.at += 1
		return holds
	}
	left := len(self.words) - self.at
	switch {
	case self.program && 4 <= left && self.word(0) == "-l" && isBinaryTest(self.word(2)):
		return self.binary()
	case 3 <= left && isBinaryTest(self.word(1)):
		return self.binary()
	case 2 <= left && isUnaryTest(self.word(0)):
		return self.unary()
	}
	self.at += 1
	return self.words[self.at-1] != ""
}

func parseTestNumber(word string) (int64, error) {
	return strconv.ParseInt(strings.TrimPrefix(strings.Trim(word, " \t\n\r\v\f"), "+"), 10, 64)
}

// A whole number as test takes it, with spaces around it. Fails, which judge catches, at any other word.
func (self *condition) number(word string) int64 {
	value, err := parseTestNumber(word)
	if err != nil {
		if self.program {
			digits := strings.TrimLeft(strings.Trim(word, " \t\n\r\v\f"), "+-")
			if errors.Is(err, strconv.ErrRange) && isDigits(digits) {
				// the program counts without an end
				if strings.HasPrefix(strings.TrimLeft(word, " \t"), "-") {
					return math.MinInt64
				}
				return math.MaxInt64
			}
			self.fail("invalid integer %s", quoteOperand(word))
		}
		self.fail("%s: integer expression expected", word)
	}
	return value
}

func (self *condition) binary() bool {
	length := func() (word string, value int64, counted bool) {
		if self.program && self.word(0) == "-l" && !isBinaryTest(self.word(1)) && self.at+1 < len(self.words) {
			self.at += 2
			return "", int64(len(self.words[self.at-1])), true
		}
		self.at += 1
		return self.words[self.at-1], 0, false
	}
	left, leftValue, leftCounted := length()
	operator := self.word(0)
	self.at += 1
	right, rightValue, rightCounted := length()
	switch operator {
	case "=", "==":
		return left == right
	case "!=":
		return left != right
	case "<":
		return left < right
	case ">":
		return right < left
	case "-nt", "-ot", "-ef":
		return self.compareFiles(left, operator, right)
	}
	if !leftCounted {
		leftValue = self.number(left)
	}
	if !rightCounted {
		rightValue = self.number(right)
	}
	return holdsBetween(leftValue, operator, rightValue)
}

func holdsBetween(left int64, operator string, right int64) bool {
	switch operator {
	case "-eq":
		return left == right
	case "-ne":
		return left != right
	case "-lt":
		return left < right
	case "-le":
		return left <= right
	case "-gt":
		return left > right
	}
	return left >= right
}

func (self *condition) compareFiles(left string, operator string, right string) bool {
	first, firstErr := self.stat(left)
	second, secondErr := self.stat(right)
	switch operator {
	case "-nt":
		return firstErr == nil && (secondErr != nil || first.ModTime().After(second.ModTime()))
	case "-ot":
		return secondErr == nil && (firstErr != nil || second.ModTime().After(first.ModTime()))
	}
	if firstErr != nil || secondErr != nil {
		return false
	}
	return realName(self.ctx, self.call.Files, self.call.Path(left)) == realName(self.ctx, self.call.Files, self.call.Path(right))
}

// A name without the links on its way, as far as they lead.
func realName(ctx context.Context, files Files, name string) string {
	resolved, rest := "/", strings.Split(strings.Trim(name, "/"), "/")
	for links := 0; 0 < len(rest) && links < 64; {
		next := wholeName(resolved, rest[0])
		rest = rest[1:]
		target, err := files.Readlink(ctx, next)
		if err != nil {
			resolved = next
			continue
		}
		links += 1
		target = wholeName(resolved, target)
		resolved, rest = "/", append(strings.Split(strings.Trim(target, "/"), "/"), rest...)
	}
	return resolved
}

func (self *condition) stat(name string) (fs.FileInfo, error) {
	if name == "" {
		return nil, fs.ErrNotExist
	}
	info, err := self.call.Files.Stat(self.ctx, self.call.Path(name))
	if err == nil && strings.HasSuffix(name, "/") && !info.IsDir() {
		return nil, ErrNotDirectory
	}
	return info, err
}

func (self *condition) unary() bool {
	letter, word := self.words[self.at][1], self.words[self.at+1]
	self.at += 2
	return self.unaryTest(letter, word)
}

func (self *condition) unaryTest(letter byte, word string) bool {
	switch letter {
	case 'z':
		return word == ""
	case 'n':
		return word != ""
	case 't':
		if self.program {
			return self.call.shell.isTerminal(self.call, self.number(word))
		}
		// to bash a word that is no number is no terminal either
		number, err := parseTestNumber(word)
		return err == nil && self.call.shell.isTerminal(self.call, number)
	case 'o':
		return self.option != nil && self.option(word)
	case 'v':
		return self.variable != nil && self.variable(word)
	case 'R':
		return self.call.environ != nil && self.call.environ.Get(word).Kind == expand.NameRef
	case 'L', 'h':
		if word == "" {
			return false
		}
		info, err := self.call.Files.Lstat(self.ctx, self.call.Path(word))
		return err == nil && info.Mode()&fs.ModeSymlink != 0
	}
	info, err := self.stat(word)
	if err != nil {
		return false
	}
	switch letter {
	case 'a', 'e':
		return true
	case 'f':
		return info.Mode().IsRegular()
	case 'd':
		return info.IsDir()
	case 's':
		// a folder has its own list in it
		return info.IsDir() || 0 < info.Size()
	case 'c':
		return info.Mode()&fs.ModeCharDevice != 0
	case 'b':
		return info.Mode()&fs.ModeDevice != 0 && info.Mode()&fs.ModeCharDevice == 0
	case 'p':
		return info.Mode()&fs.ModeNamedPipe != 0
	case 'S':
		return info.Mode()&fs.ModeSocket != 0
	case 'k':
		return info.Mode()&fs.ModeSticky != 0
	case 'u':
		return info.Mode()&fs.ModeSetuid != 0
	case 'g':
		return info.Mode()&fs.ModeSetgid != 0
	case 'O', 'G':
		// everything here is the person's own
		return !self.isLocked(info, word)
	case 'r':
		return info.Mode()&0o444 != 0 && !self.isLocked(info, word)
	case 'w':
		return info.Mode()&0o222 != 0 && !self.isLocked(info, word)
	case 'x':
		if info.IsDir() {
			return info.Mode()&0o111 != 0 && !self.isLocked(info, word)
		}
		return info.Mode()&0o111 != 0
	}
	return false
}

// Whether a folder is one whose name is there and nothing else of it.
func (self *condition) isLocked(info fs.FileInfo, name string) bool {
	return info.IsDir() && isLockedFolder(self.ctx, self.call.Files, self.call.Path(name))
}

func isLockedFolder(ctx context.Context, files Files, name string) bool {
	_, err := files.ReadDir(ctx, name)
	return errors.Is(err, fs.ErrPermission)
}

// env test and /usr/bin/[: the programs.
func testProgram(ctx context.Context, call *Call) int {
	words := call.Args
	if call.Name == "[" {
		if len(words) == 0 || words[len(words)-1] != "]" {
			call.Fail("missing ']'")
			return 2
		}
		words = words[:len(words)-1]
	}
	status, mistake := (&condition{ctx: ctx, call: call, program: true, words: words}).judge()
	if mistake != "" {
		call.Fail("%s", mistake)
	}
	return status
}
