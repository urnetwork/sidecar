package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// How sort compares by one key.
type sortKey struct {
	// Fields and characters to pass before the key begins, and before it ends. -1 fields are for the line's own begin and
	// end, and an end of 0 characters is its field's.
	fromField, fromChar, toField, toChar int
	// Blanks are passed before the characters are counted.
	fromBlanks, toBlanks bool
	// Orders other than by bytes. Several at once are refused.
	numeric, general, human, month, random, version bool
	// What isn't looked at: d for all but blanks, letters and digits, i for what can't be printed, 0 for nothing.
	ignored       byte
	folds, turned bool
	// It was given as sort +1 -2.
	old bool
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// The count that a key's text begins with, and what is after it.
func keyCount(text string, what string) (count int, rest string, err error) {
	end := 0
	for end < len(text) && '0' <= text[end] && text[end] <= '9' {
		end += 1
	}
	if end == 0 {
		return 0, "", fmt.Errorf("%s: invalid count at start of '%s'", what, text)
	}
	value, _, _ := parseUnits(text[:end], "")
	return int(min(value, 1<<31)), text[end:], nil
}

// Takes the order's letters that text begins with, and answers the rest.
func (self *sortKey) take(text string, from bool, to bool) string {
	for text != "" {
		switch text[0] {
		case 'b':
			self.fromBlanks, self.toBlanks = self.fromBlanks || from, self.toBlanks || to
		case 'd':
			self.ignored = 'd'
		case 'f':
			self.folds = true
		case 'g':
			self.general = true
		case 'h':
			self.human = true
		case 'i':
			if self.ignored == 0 {
				self.ignored = 'i'
			}
		case 'M':
			self.month = true
		case 'n':
			self.numeric = true
		case 'R':
			self.random = true
		case 'r':
			self.turned = true
		case 'V':
			self.version = true
		default:
			return text
		}
		text = text[1:]
	}
	return ""
}

// A key as -k gives it: F[.C][letters][,F[.C][letters]].
func parseSortKey(text string) (*sortKey, error) {
	wrong := func(what string) error { return fmt.Errorf("%s: invalid field specification '%s'", what, text) }
	key := &sortKey{toField: -1}
	field, rest, err := keyCount(text, "invalid number at field start")
	if err != nil {
		return nil, err
	}
	if field == 0 {
		return nil, wrong("field number is zero")
	}
	key.fromField = field - 1
	if inner, ok := strings.CutPrefix(rest, "."); ok {
		if key.fromChar, rest, err = keyCount(inner, "invalid number after '.'"); err != nil {
			return nil, err
		}
		if key.fromChar == 0 {
			return nil, wrong("character offset is zero")
		}
		key.fromChar -= 1
	}
	if key.fromField == 0 && key.fromChar == 0 {
		key.fromField = -1
	}
	rest = key.take(rest, true, false)
	if inner, ok := strings.CutPrefix(rest, ","); ok {
		if field, rest, err = keyCount(inner, "invalid number after ','"); err != nil {
			return nil, err
		}
		if field == 0 {
			return nil, wrong("field number is zero")
		}
		key.toField = field - 1
		if inner, ok := strings.CutPrefix(rest, "."); ok {
			if key.toChar, rest, err = keyCount(inner, "invalid number after '.'"); err != nil {
				return nil, err
			}
		}
		rest = key.take(rest, false, true)
	}
	if rest != "" {
		return nil, wrong("stray character in field spec")
	}
	return key, nil
}

// The keys of old, +F[.C][letters] and maybe -F[.C][letters] after it, counted from 0. taken is how many of the words
// they are, 0 for a file's name.
func parseOldSortKey(words []string) (key *sortKey, taken int, err error) {
	key = &sortKey{toField: -1, old: true}
	field, rest, err := keyCount(words[0][1:], "")
	if err != nil {
		return nil, 0, nil
	}
	key.fromField = field
	if inner, ok := strings.CutPrefix(rest, "."); ok {
		if key.fromChar, rest, err = keyCount(inner, ""); err != nil {
			return nil, 0, nil
		}
	}
	if key.fromField == 0 && key.fromChar == 0 {
		key.fromField = -1
	}
	if key.take(rest, true, false) != "" {
		return nil, 0, nil
	}
	if len(words) < 2 || len(words[1]) < 2 || words[1][0] != '-' || !isDigits(words[1][1:2]) {
		return key, 1, nil
	}
	if key.toField, rest, err = keyCount(words[1][1:], "invalid number after '-'"); err != nil {
		return nil, 0, err
	}
	if inner, ok := strings.CutPrefix(rest, "."); ok {
		if key.toChar, rest, err = keyCount(inner, "invalid number after '.'"); err != nil {
			return nil, 0, err
		}
	}
	if key.toChar == 0 {
		// up to the end of the field before
		key.toField -= 1
	}
	if key.take(rest, false, true) != "" {
		return nil, 0, fmt.Errorf("stray character in field spec: invalid field specification '%s'", words[1])
	}
	return key, 2, nil
}

// Whether it says nothing of the order, so that the options for all keys are for it too.
func (self *sortKey) isPlain() bool {
	return !(self.ignored != 0 || self.folds || self.fromBlanks || self.toBlanks || self.isNumeric() || self.month || self.version || self.random)
}

func (self *sortKey) isNumeric() bool { return self.numeric || self.general || self.human }

// Its letters, in GNU's order.
func (self *sortKey) letters() string {
	text := ""
	for _, one := range []struct {
		letter string
		is     bool
	}{{"b", self.fromBlanks || self.toBlanks}, {"d", self.ignored == 'd'}, {"f", self.folds}, {"g", self.general}, {"h", self.human}, {"i", self.ignored == 'i'},
		{"M", self.month}, {"n", self.numeric}, {"R", self.random}, {"r", self.turned}, {"V", self.version}} {
		if one.is {
			text += one.letter
		}
	}
	return text
}

// Whether its orders can't be had together.
func (self *sortKey) isMixed() bool {
	count := 0
	for _, is := range []bool{self.numeric, self.general, self.human, self.month, self.version || self.random || self.ignored != 0} {
		if is {
			count += 1
		}
	}
	return 1 < count
}

// The lines of a call of sort and what they are compared by.
type sorter struct {
	ctx  context.Context
	call *Call
	// None, for the lines as they are.
	keys []*sortKey
	// What is between fields, -1 for the change from blanks to others.
	separator int
	end       byte
	// Lines whose keys are the same are equal, and don't go by the rest.
	stable, unique bool
	turned         bool
	debug          bool
	// What a random order is drawn from.
	salt []byte

	compareCount int
	stopped      bool
}

// Where a line's key begins.
func (self *sorter) begin(line []byte, key *sortKey) int {
	at := 0
	for left := key.fromField; 0 < left && at < len(line); left-- {
		at = self.fieldEnd(line, at)
		if 0 <= self.separator && at < len(line) {
			at += 1
		}
	}
	for key.fromBlanks && at < len(line) && isBlank(line[at]) {
		at += 1
	}
	return min(len(line), at+key.fromChar)
}

// The end of the field that begins at a place, with the blanks before it.
func (self *sorter) fieldEnd(line []byte, at int) int {
	if 0 <= self.separator {
		if next := bytes.IndexByte(line[at:], byte(self.separator)); 0 <= next {
			return at + next
		}
		return len(line)
	}
	for at < len(line) && isBlank(line[at]) {
		at += 1
	}
	for at < len(line) && !isBlank(line[at]) {
		at += 1
	}
	return at
}

func (self *sorter) limit(line []byte, key *sortKey) int {
	if key.toField < 0 {
		return len(line)
	}
	at, left := 0, key.toField
	if key.toChar == 0 {
		left += 1
	}
	for ; 0 < left && at < len(line); left-- {
		at = self.fieldEnd(line, at)
		if 0 <= self.separator && at < len(line) && (1 < left || key.toChar != 0) {
			at += 1
		}
	}
	if key.toChar != 0 {
		for key.toBlanks && at < len(line) && isBlank(line[at]) {
			at += 1
		}
		at = min(len(line), at+key.toChar)
	}
	return at
}

// The part of a line that a key names. One that ends before it begins is empty.
func (self *sorter) part(line []byte, key *sortKey) []byte {
	from := 0
	if 0 <= key.fromField {
		from = self.begin(line, key)
	} else {
		for key.fromBlanks && from < len(line) && isBlank(line[from]) {
			from += 1
		}
	}
	return line[from:max(from, self.limit(line, key))]
}

// The digits a number begins with after its minus, and whether one of them is more than 0. A point without a digit after
// it belongs to them.
func numberEnd(text []byte) (end int, digits bool, filled bool) {
	run := func() {
		for end < len(text) && '0' <= text[end] && text[end] <= '9' {
			digits, filled = true, filled || text[end] != '0'
			end += 1
		}
	}
	run()
	if end < len(text) && text[end] == '.' {
		end += 1
		run()
	}
	return end, digits, filled
}

// The number a text begins with, as sort -n reads it: blanks, a minus, digits and a decimal part. Compared digit by
// digit, so that no size is lost.
func compareNumbers(a []byte, b []byte) int {
	type number struct {
		minus           bool
		whole, fraction []byte
	}
	read := func(text []byte) number {
		text = bytes.TrimLeft(text, " \t")
		one := number{}
		if one.minus = bytes.HasPrefix(text, []byte("-")); one.minus {
			text = text[1:]
		}
		digits := func() []byte {
			end := 0
			for end < len(text) && '0' <= text[end] && text[end] <= '9' {
				end += 1
			}
			part := text[:end]
			text = text[end:]
			return part
		}
		one.whole = bytes.TrimLeft(digits(), "0")
		if bytes.HasPrefix(text, []byte(".")) {
			text = text[1:]
			one.fraction = bytes.TrimRight(digits(), "0")
		}
		if len(one.whole) == 0 && len(one.fraction) == 0 {
			one.minus = false
		}
		return one
	}
	x, y := read(a), read(b)
	if x.minus != y.minus {
		if x.minus {
			return -1
		}
		return 1
	}
	order := cmp.Or(cmp.Compare(len(x.whole), len(y.whole)), bytes.Compare(x.whole, y.whole), bytes.Compare(x.fraction, y.fraction))
	if x.minus {
		return -order
	}
	return order
}

// Which of sort -h's units a byte is, 0 for none.
func unitRank(c byte) int {
	if c == 'k' {
		return 1
	}
	return strings.IndexByte("KMGTPEZYRQ", c) + 1
}

// A size as sort -h reads it: by its unit first, then its number.
func compareSizes(a []byte, b []byte) int {
	rank := func(text []byte) int {
		text = bytes.TrimLeft(text, " \t")
		plain := bytes.TrimPrefix(text, []byte("-"))
		end, _, filled := numberEnd(plain)
		if !filled || len(plain) <= end {
			return 0
		}
		if len(plain) < len(text) {
			return -unitRank(plain[end])
		}
		return unitRank(plain[end])
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), compareNumbers(a, b))
}

// How much of a text is a number as C's strtod reads one: a sign, decimal or hexadecimal digits with an exponent, inf or
// nan. 0 for none.
func floatEnd(text string) int {
	at := 0
	if at < len(text) && (text[at] == '-' || text[at] == '+') {
		at += 1
	}
	lower := strings.ToLower(text[at:min(len(text), at+8)])
	switch {
	case strings.HasPrefix(lower, "infinity"):
		return at + 8
	case strings.HasPrefix(lower, "inf"):
		return at + 3
	case strings.HasPrefix(lower, "nan"):
		at += 3
		if inner, _, ok := strings.Cut(text[at:], ")"); ok && strings.HasPrefix(inner, "(") && !strings.ContainsFunc(inner[1:], func(c rune) bool {
			return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_')
		}) {
			at += len(inner) + 1
		}
		return at
	}
	digits, exponents, from := "0123456789", "eE", at
	if strings.HasPrefix(lower, "0x") {
		digits, exponents, from = digits+"abcdefABCDEF", "pP", at+2
	}
	run := func(from int, set string) int {
		for from < len(text) && strings.IndexByte(set, text[from]) >= 0 {
			from += 1
		}
		return from
	}
	end := run(from, digits)
	count := end - from
	if end < len(text) && text[end] == '.' {
		point := run(end+1, digits)
		count += point - end - 1
		end = point
	}
	if count == 0 {
		if from == at+2 {
			// the 0 before an x that means nothing
			return at + 1
		}
		return 0
	}
	if end < len(text) && strings.IndexByte(exponents, text[end]) >= 0 {
		next := end + 1
		if next < len(text) && (text[next] == '-' || text[next] == '+') {
			next += 1
		}
		if last := run(next, "0123456789"); next < last {
			end = last
		}
	}
	return end
}

const (
	// The digits that a float64 holds for sure, and the bits of the number GNU's sort -g has where it has the most.
	exactDigitCount = 15
	longDoubleBits  = 113
	// An exponent of more digits isn't worked out to the last one.
	exponentDigitCount = 4
)

// Numbers as sort -g has them: what is none first, then what isn't a number by its name, then by size.
func compareFloats(a []byte, b []byte) int {
	read := func(text []byte) (number string, value float64) {
		number = string(bytes.TrimLeft(text, " \t\v\f\r"))
		number = number[:floatEnd(number)]
		if strings.HasPrefix(strings.ToLower(strings.TrimLeft(number, "+-")), "nan") {
			return "nan", 0
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimLeft(number, "+-")), "0x") && !strings.ContainsAny(number, "pP") {
			number += "p0"
		}
		value, _ = strconv.ParseFloat(number, 64)
		return number, value
	}
	rank := func(number string) int {
		switch number {
		case "":
			return 0
		case "nan":
			return 1
		}
		return 2
	}
	x, one := read(a)
	y, two := read(b)
	if order := cmp.Compare(rank(x), rank(y)); order != 0 || rank(x) < 2 {
		return order
	}
	if one != two || max(len(x), len(y)) <= exactDigitCount {
		return cmp.Compare(one, two)
	}
	exact := func(number string) *big.Float {
		if at := strings.LastIndexAny(number, "eEpP"); 0 <= at && exponentDigitCount+2 < len(number)-at {
			return nil
		}
		value, _, err := big.ParseFloat(number, 0, longDoubleBits, big.ToNearestEven)
		if err != nil {
			return nil
		}
		return value
	}
	if first, second := exact(x), exact(y); first != nil && second != nil {
		return first.Cmp(second)
	}
	return 0
}

// The length of a name without its endings, as .tar.gz, which GNU compares by themselves.
func versionPrefix(name string) int {
	letter := func(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' || c == '~' }
	for at := 0; ; {
		if at == len(name) {
			return at
		}
		at += 1
		end := at
		for end+1 < len(name) && name[end] == '.' && letter(name[end+1]) {
			for end += 2; end < len(name) && (letter(name[end]) || '0' <= name[end] && name[end] <= '9'); end++ {
			}
		}
		if end == len(name) {
			return at
		}
		at = end
	}
}

// Names with version numbers in them, as sort -V orders them, 0 for those that mean the same.
func compareVersionNames(a string, b string) int {
	if a == "" || b == "" {
		return cmp.Compare(min(1, len(a)), min(1, len(b)))
	}
	// names that begin with a point are first, and of those . and ..
	place := func(name string) int {
		switch {
		case name == ".":
			return 0
		case name == "..":
			return 1
		case name[0] == '.':
			return 2
		}
		return 3
	}
	if order := cmp.Compare(place(a), place(b)); order != 0 || place(a) < 2 {
		return order
	}
	x, y := versionPrefix(a), versionPrefix(b)
	return cmp.Or(compareRevisions(a[:x], b[:y]), compareRevisions(a, b))
}

func compareRevisions(x string, y string) int {
	order := func(text string) int {
		switch {
		case text == "":
			return -1
		case '0' <= text[0] && text[0] <= '9':
			return 0
		case text[0] == '~':
			return -2
		case 'a' <= text[0]|0x20 && text[0]|0x20 <= 'z':
			return int(text[0])
		}
		return int(text[0]) + 256
	}
	digit := func(text string) bool { return order(text) == 0 }
	for x != "" || y != "" {
		for x != "" && !digit(x) || y != "" && !digit(y) {
			if one, two := order(x), order(y); one != two {
				return cmp.Compare(one, two)
			}
			x, y = x[min(1, len(x)):], y[min(1, len(y)):]
		}
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
		first := 0
		for ; digit(x) && digit(y); x, y = x[1:], y[1:] {
			first = cmp.Or(first, cmp.Compare(x[0], y[0]))
		}
		if digit(x) {
			return 1
		}
		if digit(y) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}

// The same with an order for every two names, as ls -v has it.
func compareVersions(a string, b string) int {
	return cmp.Or(compareVersionNames(a, b), strings.Compare(a, b))
}

var monthNames = []string{"JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"}

// Which month a text begins with, 0 for none.
func monthOf(text []byte) int {
	text = bytes.TrimLeft(text, " \t")
	return slices.Index(monthNames, string(upperLetters(text[:min(3, len(text))]))) + 1
}

// The text with its small letters as capitals. Others than a to z stay as they are, whatever the locale.
func upperLetters(text []byte) []byte {
	turned := bytes.Clone(text)
	for i, c := range turned {
		if 'a' <= c && c <= 'z' {
			turned[i] = c - 'a' + 'A'
		}
	}
	return turned
}

// How two lines are to each other by one key, without r.
func (self *sorter) compareKey(key *sortKey, a []byte, b []byte) int {
	if key.ignored != 0 {
		keep := func(text []byte) []byte {
			kept := make([]byte, 0, len(text))
			for _, c := range text {
				if key.ignored == 'i' && 0x20 <= c && c < 0x7f || key.ignored == 'd' && (isBlank(c) || '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z') {
					kept = append(kept, c)
				}
			}
			return kept
		}
		a, b = keep(a), keep(b)
	}
	if key.folds {
		a, b = upperLetters(a), upperLetters(b)
	}
	switch {
	case key.numeric:
		return compareNumbers(a, b)
	case key.general:
		return compareFloats(a, b)
	case key.human:
		return compareSizes(a, b)
	case key.month:
		return cmp.Compare(monthOf(a), monthOf(b))
	case key.random:
		x, y := md5.Sum(slices.Concat(self.salt, a)), md5.Sum(slices.Concat(self.salt, b))
		return bytes.Compare(x[:], y[:])
	case key.version:
		return compareVersionNames(string(a), string(b))
	}
	return bytes.Compare(a, b)
}

// How many comparisons there are between two looks at whether to go on.
const compareInterval = 64 * 1024

func (self *sorter) compare(a []byte, b []byte) int {
	if self.compareCount += 1; self.compareCount%compareInterval == 0 && self.ctx.Err() != nil {
		self.stopped = true
	}
	if self.stopped {
		return 0
	}
	for _, key := range self.keys {
		if order := self.compareKey(key, self.part(a, key), self.part(b, key)); order != 0 {
			if key.turned {
				return -order
			}
			return order
		}
	}
	if 0 < len(self.keys) && (self.stable || self.unique) {
		return 0
	}
	// the whole line decides between equal keys
	if order := bytes.Compare(a, b); self.turned {
		return -order
	} else {
		return order
	}
}

// What sort ends with after a mistake, since 1 is for lines out of order.
const sortStatus = 2

// A number of one of sort's options, with the units that suffixes has. It says what is wrong with any other.
func (self *Call) sortNumber(option string, text string, suffixes string) (int64, bool) {
	plain := strings.TrimPrefix(text, "+")
	unit := strings.TrimLeft(plain, "0123456789")
	known := unit == "" || strings.Contains(suffixes, unit[:1])
	switch {
	case unit == plain && (unit == "" || !known):
		self.Fail("invalid %s argument %s", option, self.quoteWord(text))
		return 0, false
	case !known, 1 < len(unit) && unit[1:] != "B" && unit[1:] != "iB":
		self.Fail("invalid suffix in %s argument %s", option, self.quoteWord(text))
		return 0, false
	}
	value, over, _ := parseUnits(strings.TrimSuffix(plain, "%"), countSuffixes)
	if over {
		self.Fail("%s argument %s too large", option, self.quoteWord(text))
	}
	return value, !over
}

func sortLines(ctx context.Context, call *Call) int {
	var keys []*sortKey
	var keyErr error
	parsed, status := call.options(optionSpec{usage: sortStatus, short: "bcCdfghik:mMno:rRsS:t:T:uVy:z",
		order: "ignore-leading-blanks check compress-program debug dictionary-order ignore-case files0-from general-numeric-sort ignore-nonprinting key merge month-sort numeric-sort human-numeric-sort version-sort random-sort random-source sort output reverse stable batch-size buffer-size field-separator temporary-directory unique zero-terminated parallel",
		long: map[string]string{"ignore-leading-blanks": "b", "dictionary-order": "d", "ignore-case": "f", "general-numeric-sort": "g", "ignore-nonprinting": "i",
			"month-sort": "M", "human-numeric-sort": "h", "numeric-sort": "n", "random-sort": "R", "reverse": "r", "version-sort": "V", "check?": "check",
			"key=": "k", "merge": "m", "output=": "o", "stable": "s", "buffer-size=": "buffer", "field-separator=": "t", "temporary-directory=": "T", "unique": "u",
			"zero-terminated": "z", "parallel=": "parallel", "sort=": "sort", "debug": "debug", "files0-from=": "from", "batch-size=": "batch",
			"random-source=": "source", "compress-program=": "T"},
		operand: func(parsed *options, words []string) int {
			if words[0] == "" || words[0][0] != '+' {
				return 0
			}
			_, taken, err := parseOldSortKey(words)
			if err != nil {
				keyErr = cmp.Or(keyErr, err)
				return 2
			}
			if 0 < taken {
				parsed.given = append(parsed.given, option{name: "old", value: strings.Join(words[:taken], " ")})
			}
			return taken
		}})
	if parsed == nil {
		return status
	}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return sortStatus
	}
	refuse := func(letters string) int { return fail("options '-%s' are incompatible", letters) }
	all := &sortKey{fromField: -1, toField: -1}
	self := &sorter{ctx: ctx, call: call, separator: -1, end: '\n', stable: parsed.has("s"), unique: parsed.has("u"), debug: parsed.has("debug")}
	checks, output, hasOutput, source := "", "", false, ""
	for _, given := range parsed.given {
		switch given.name {
		case "b", "d", "f", "g", "h", "i", "M", "n", "r", "R", "V":
			all.take(given.name, true, true)
		case "sort":
			word := call.choice("sort", given.value, "general-numeric", "human-numeric", "month", "numeric", "random", "version")
			if word == "" {
				return 1
			}
			all.take(map[string]string{"general-numeric": "g", "human-numeric": "h", "month": "M", "numeric": "n", "random": "R", "version": "V"}[word], true, true)
		case "k":
			key, err := parseSortKey(given.value)
			if err != nil {
				return fail("%s", err)
			}
			keys = append(keys, key)
		case "old":
			key, _, _ := parseOldSortKey(strings.Split(given.value, " "))
			keys = append(keys, key)
		case "c", "C", "check":
			how := given.name
			if how == "check" {
				how = "c"
				if given.joined {
					switch call.choice("check", given.value, "quiet, silent", "diagnose-first") {
					case "":
						return 1
					case "quiet", "silent":
						how = "C"
					}
				}
			}
			if checks != "" && checks != how {
				return refuse("cC")
			}
			checks = how
		case "o":
			if hasOutput && output != given.value {
				return fail("multiple output files specified")
			}
			output, hasOutput = given.value, true
		case "source":
			if source != "" && source != given.value {
				return fail("multiple random sources specified")
			}
			source = given.value
		case "t":
			separator := given.value
			if separator == `\0` {
				separator = "\x00"
			}
			if separator == "" {
				return fail("empty tab")
			}
			if 1 < len(separator) {
				return fail("multi-character tab %s", call.quoteWord(separator))
			}
			if 0 <= self.separator && self.separator != int(separator[0]) {
				return fail("incompatible tabs")
			}
			self.separator = int(separator[0])
		case "S", "buffer":
			// nothing here is as large as that
			if _, ok := call.sortNumber(map[string]string{"S": "-S", "buffer": "--buffer-size"}[given.name], given.value, "%bEgGkKmMPQRtTYZ"); !ok {
				return sortStatus
			}
		case "parallel":
			value, ok := call.sortNumber("--parallel", given.value, "")
			if !ok {
				return sortStatus
			}
			if value == 0 {
				return fail("number in parallel must be nonzero")
			}
		case "batch":
			value, ok := call.sortNumber("--batch-size", given.value, "")
			if !ok {
				return sortStatus
			}
			if value < 2 {
				call.Fail("invalid --batch-size argument %s", call.quoteWord(given.value))
				return fail("minimum --batch-size argument is '2'")
			}
		case "z":
			self.end = 0
		}
	}
	if keyErr != nil {
		return fail("%s", keyErr)
	}
	names := parsed.operands
	if parsed.has("from") {
		if names, status = call.sortNames(ctx, parsed.value("from", ""), names); names == nil {
			return status
		}
	}
	for _, key := range keys {
		if key.isPlain() && !key.turned {
			key.fromBlanks, key.toBlanks, key.ignored, key.folds, key.turned = all.fromBlanks, all.toBlanks, all.ignored, all.folds, all.turned
			key.numeric, key.general, key.human, key.month, key.random, key.version = all.numeric, all.general, all.human, all.month, all.random, all.version
		}
	}
	alone := len(keys) == 0 && !all.isPlain()
	if alone {
		keys = []*sortKey{all}
	}
	random := false
	for _, key := range keys {
		random = random || key.random
		if key.isMixed() {
			shown := *key
			shown.fromBlanks, shown.toBlanks, shown.turned = false, false, false
			return refuse(shown.letters())
		}
	}
	self.keys, self.turned = keys, all.turned
	if self.debug {
		if checks != "" || hasOutput {
			return refuse(cmp.Or(checks, "o") + " --debug")
		}
		call.Fail("text ordering performed using simple byte comparison")
		self.warn(all, alone)
	}
	if random {
		self.salt = make([]byte, md5.Size)
		if source == "" {
			_, _ = rand.Read(self.salt)
		} else if reader, err := call.openInput(ctx, source); err != nil {
			return fail("open failed: %s: %s", call.quoteName(source), errorText(err))
		} else {
			_, err := io.ReadFull(reader, self.salt)
			_ = reader.Close()
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return fail("%s: end of file", call.quoteFile(source))
			}
			if err != nil {
				return fail("%s: read error: %s", call.quoteFile(source), errorText(err))
			}
		}
	}
	if len(names) == 0 {
		names = []string{"-"}
	}
	if checks != "" {
		if 1 < len(names) {
			return fail("extra operand %s not allowed with -%s", call.quoteFile(names[1]), checks)
		}
		if hasOutput {
			return refuse(checks + "o")
		}
		return self.check(names[0], checks == "c")
	}
	for _, name := range names {
		if _, err := call.Files.Stat(ctx, call.Path(name)); name != "-" && (err != nil || name == "") {
			return fail("cannot read: %s: %s", call.quoteName(name), errorText(cmp.Or(err, error(fs.ErrNotExist))))
		}
	}
	if hasOutput {
		if err := call.checkOutput(ctx, output); err != nil {
			return fail("open failed: %s: %s", call.quoteName(output), errorText(err))
		}
	}
	lines, ok := self.read(names, parsed.has("m"))
	if !ok {
		return sortStatus
	}
	target, saved := io.Writer(call.Stdout), func() int { return 0 }
	if hasOutput {
		// after everything is read, since it may be one of the inputs
		file, err := call.openStream(ctx, output, writeNew)
		if err != nil {
			return fail("open failed: %s: %s", call.quoteName(output), errorText(err))
		}
		saved = func() int {
			if err := file.Close(); err != nil {
				call.FailFile(output, err)
				return sortStatus
			}
			return 0
		}
		target = file
	}
	if err := self.write(target, lines); err != nil && !isPipeClosed(err) {
		saved()
		return fail("write failed: %s: %s", call.quoteFile(cmp.Or(output, "standard output")), errorText(err))
	}
	return saved()
}

// Whether a file can be written, before anything is read. One that isn't there is made.
func (self *Call) checkOutput(ctx context.Context, name string) error {
	info, err := self.Files.Stat(ctx, self.Path(name))
	if err == nil && name != "" {
		if info.IsDir() {
			return ErrIsDirectory
		}
		return nil
	}
	file, err := self.openStream(ctx, name, writeNew)
	if err != nil {
		return err
	}
	// what keeps it from being saved is said once there is something in it
	_ = file.Close()
	return nil
}

// The names in the list of --files0-from, nil after a mistake, which it has said.
func (self *Call) sortNames(ctx context.Context, list string, operands []string) ([]string, int) {
	fail := func(format string, values ...any) ([]string, int) {
		self.Fail(format, values...)
		return nil, sortStatus
	}
	if 0 < len(operands) {
		return fail("extra operand %s\nfile operands cannot be combined with --files0-from", self.quoteFile(operands[0]))
	}
	names, opened, err := self.namesFrom(ctx, list)
	switch {
	case !opened && err != nil:
		return fail("open failed: %s: %s", self.quoteName(list), errorText(err))
	case err != nil:
		return fail("cannot read file names from %s", self.quoteFile(list))
	case len(names) == 0:
		return fail("no input from %s", self.quoteFile(list))
	}
	for i, name := range names {
		if name == "-" {
			return fail("when reading file names from stdin, no file name of '-' allowed")
		}
		if name == "" {
			return fail("%s:%d: invalid zero-length file name", self.quoteName(list), i+1)
		}
	}
	return names, 0
}

// Calls visit with each line of a file, and says why it can't be read.
func (self *sorter) each(name string, visit func(line []byte) error) bool {
	reader, err := self.call.openInput(self.ctx, name)
	if err != nil {
		self.call.Fail("open failed: %s: %s", self.call.quoteName(name), errorText(err))
		return false
	}
	defer reader.Close()
	err = self.call.lines(reader, self.end).each(func(line []byte, _ bool) error { return visit(line) })
	if err != nil && err != errOutOfOrder {
		self.call.Fail("read failed: %s: %s", self.call.quoteName(name), errorText(err))
	}
	return err == nil
}

var errOutOfOrder = errors.New("out of order")

// Whether a file is in order: 0, or 1 with the first line that isn't.
func (self *sorter) check(name string, says bool) int {
	var before []byte
	number, status := 0, sortStatus
	ok := self.each(name, func(line []byte) error {
		if number += 1; 1 < number {
			if order := self.compare(before, line); 0 < order || order == 0 && self.unique {
				if status = 1; says {
					fmt.Fprintf(self.call.Stderr, "%s: %s:%d: disorder: %s%c", self.call.Name, self.call.quoteName(name), number, line, self.end)
				}
				return errOutOfOrder
			}
		}
		before = line
		return nil
	})
	if ok {
		return 0
	}
	return status
}

// Every line in its order. To merge, files that are each in order become one without a sort, and those that aren't come
// out as a merge makes them.
func (self *sorter) read(names []string, merges bool) ([][]byte, bool) {
	files, heldByteCount := [][][]byte{}, int64(0)
	for _, name := range names {
		lines := [][]byte{}
		if !self.each(name, func(line []byte) error {
			if heldByteCount += int64(len(line)) + 1; self.call.Settings.HoldByteCount < heldByteCount {
				return errHoldLimit
			}
			lines = append(lines, line)
			return nil
		}) {
			return nil, false
		}
		files = append(files, lines)
	}
	lines := [][]byte{}
	if merges {
		for {
			least := -1
			for i, left := range files {
				if 0 < len(left) && (least < 0 || self.compare(left[0], files[least][0]) < 0) {
					least = i
				}
			}
			if least < 0 {
				break
			}
			lines, files[least] = append(lines, files[least][0]), files[least][1:]
		}
	} else {
		lines = slices.Concat(files...)
		slices.SortStableFunc(lines, self.compare)
	}
	if self.unique {
		lines = slices.CompactFunc(lines, func(a []byte, b []byte) bool { return self.compare(a, b) == 0 })
	}
	return lines, !self.stopped
}

func (self *sorter) write(target io.Writer, lines [][]byte) error {
	out := bufio.NewWriterSize(target, self.call.Settings.CopyByteCount)
	for _, line := range lines {
		if self.debug {
			out.Write(bytes.ReplaceAll(line, []byte{'\t'}, []byte{'>'}))
			out.WriteByte('\n')
			self.mark(out, line)
			continue
		}
		out.Write(line)
		if err := out.WriteByte(self.end); err != nil {
			return err
		}
	}
	return out.Flush()
}

// Underlines what each key takes of a line, and the line where the whole of it decides, as --debug does.
func (self *sorter) mark(out *bufio.Writer, line []byte) {
	// a tab is shown as one character
	width := func(text []byte) int { return self.call.textWidth(string(text)) + bytes.Count(text, []byte{'\t'}) }
	draw := func(from int, to int) {
		out.WriteString(strings.Repeat(" ", width(line[:from])))
		if count := width(line[from:to]); 0 < count {
			out.WriteString(strings.Repeat("_", count) + "\n")
		} else {
			out.WriteString("^ no match for key\n")
		}
	}
	for _, key := range self.keys {
		from := 0
		if 0 <= key.fromField {
			from = self.begin(line, key)
		}
		to := max(from, self.limit(line, key))
		if key.fromBlanks && key.fromField < 0 || key.month || key.isNumeric() {
			for from < to && isBlank(line[from]) {
				from += 1
			}
			text := line[from:to]
			switch {
			case key.month:
				if to = from; 0 < monthOf(text) {
					to += len(monthNames[0])
				}
			case key.general:
				to = from + floatEnd(string(text))
			case key.isNumeric():
				plain := bytes.TrimPrefix(text, []byte("-"))
				end, digits, _ := numberEnd(plain)
				if to = from; digits {
					if key.human && end < len(plain) && 0 < unitRank(plain[end]) {
						end += 1
					}
					to += len(text) - len(plain) + end
				}
			}
		}
		draw(from, to)
	}
	if len(self.keys) == 0 || !self.unique && !self.stable {
		draw(0, len(line))
	}
}

// Says what is questionable about the keys, as --debug does. all is what the options for every key say, and alone that
// it is the only key.
func (self *sorter) warn(all *sortKey, alone bool) {
	say := func(format string, values ...any) { self.call.Fail(format, values...) }
	left := *all
	basic, general, basicSpan, generalSpan := false, false, false, false
	for i, key := range self.keys {
		number := i + 1
		general = general || key.general
		basic = basic || key.isNumeric() && !key.general
		from, to := max(0, key.fromField), key.toField
		if key.old {
			old, now := fmt.Sprintf("+%d", from), fmt.Sprintf("-k %d", from+1)
			if 0 <= to {
				old += fmt.Sprintf(" -%d", to+1)
				now += fmt.Sprintf(",%d", to+1)
			}
			say("obsolescent key '%s' used; consider '%s' instead", old, now)
		}
		empty := 0 <= key.fromField && 0 <= to && to < from
		if empty {
			say("key %d has zero width and will be ignored", number)
		}
		skips := key.isNumeric() || key.month
		if !empty && !alone && self.separator < 0 && !(to == 0 && key.toChar != 0) &&
			(!key.fromBlanks && !skips || !key.fromBlanks && 0 < key.fromChar || !key.toBlanks && 0 < key.toChar) {
			say("leading blanks are significant in key %d; consider also specifying 'b'", number)
		}
		if !alone && key.isNumeric() && (to < 0 || from < to) {
			say("key %d is numeric and spans multiple fields", number)
			generalSpan = generalSpan || key.general
			basicSpan = basicSpan || !key.general
		}
		if left.ignored == key.ignored {
			left.ignored = 0
		}
		left.folds = left.folds && !key.folds
		left.fromBlanks, left.toBlanks = left.fromBlanks && !key.fromBlanks, left.toBlanks && !key.toBlanks
		left.month, left.numeric, left.general = left.month && !key.month, left.numeric && !key.numeric, left.general && !key.general
		left.human, left.random, left.version = left.human && !key.human, left.random && !key.random, left.version && !key.version
		left.turned = left.turned && !key.turned
	}
	warned := false
	if basicSpan || generalSpan {
		switch {
		case self.separator == '.':
			say("field separator '.' is treated as a decimal point in numbers")
			warned = true
		case self.separator == '-':
			say("field separator '-' is treated as a minus sign in numbers")
		case generalSpan && self.separator == '+':
			say("field separator '+' is treated as a plus sign in numbers")
		}
	}
	if (basic || general) && !warned {
		say("numbers use '.' as a decimal point in this locale")
	}
	lasting := self.stable || self.unique
	if !left.isPlain() || left.turned && lasting && 0 < len(self.keys) {
		shown := left
		shown.turned = left.turned && lasting
		letters := shown.letters()
		if len(letters) == 1 {
			say("option '-%s' is ignored", letters)
		} else {
			say("options '-%s' are ignored", letters)
		}
	}
	if left.turned && !lasting && 0 < len(self.keys) {
		say("option '-r' only applies to last-resort comparison")
	}
}
