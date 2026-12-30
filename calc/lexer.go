package calc

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind uint8

const (
	tokenEnd tokenKind = iota
	tokenNumber
	tokenName
	// A text between double quotes: a column's name, or a text.
	tokenQuoted
	// A name in square brackets, which is always a column's.
	tokenBracketed
	tokenDay
	tokenSign
)

// One word of an expression.
type token struct {
	kind tokenKind
	text string
	from int
	to   int
	// A space stands before it.
	spaced bool
	number numberReading
	// The row that is written right after a column's name in quotes or brackets, 0 for none: [unit price]2.
	row int
	// It is written with a $, as a cell or a column that stays, so its name is of letters: $C$2.
	isLetters bool
	// It is one of the table's own headers, as it is written there.
	isHeader bool
}

// What signs are written as, and which one of the evaluator's each is.
var signNames = []struct{ text, sign string }{
	{"**", "^"}, {"<=", "<="}, {">=", ">="}, {"<>", "<>"}, {"!=", "<>"}, {"==", "="}, {"≤", "<="}, {"≥", ">="}, {"≠", "<>"},
	{"×", "*"}, {"·", "*"}, {"∙", "*"}, {"⋅", "*"}, {"÷", "/"}, {"−", "-"}, {"–", "-"}, {"∶", ":"},
	{"+", "+"}, {"-", "-"}, {"*", "*"}, {"/", "/"}, {"%", "%"}, {"^", "^"}, {"(", "("}, {")", ")"}, {"=", "="}, {"<", "<"}, {">", ">"},
	{",", ","}, {";", ";"}, {":", ":"}, {"!", "!"}, {"&", "&"}, {"\n", ";"},
}

// Parts an expression into words. headers are those of the table it is about, so that a name with spaces or signs in it is
// known as one.
type lexer struct {
	text    string
	at      int
	headers []string
	tokens  []token
	// Money's sign, once an amount has one.
	sign string
}

func (self *lexer) rest() string { return self.text[self.at:] }

func (self *lexer) add(kind tokenKind, text string, length int, spaced bool) *token {
	self.tokens = append(self.tokens, token{kind: kind, text: text, from: self.at, to: self.at + length, spaced: spaced})
	self.at += length
	return &self.tokens[len(self.tokens)-1]
}

func (self *lexer) run() ([]token, error) {
	for {
		from := self.at
		for self.at < len(self.text) {
			c, size := utf8.DecodeRuneInString(self.rest())
			if c == '\n' || !unicode.IsSpace(c) {
				break
			}
			self.at += size
		}
		spaced := from < self.at
		if self.at == len(self.text) {
			self.add(tokenEnd, "", 0, spaced)
			return self.tokens, nil
		}
		if err := self.next(spaced); err != nil {
			return nil, err
		}
	}
}

func (self *lexer) next(spaced bool) error {
	rest := self.rest()
	first, size := utf8.DecodeRuneInString(rest)
	if header := self.header(rest); header != "" {
		self.add(tokenBracketed, rest[:len(header)], len(header), spaced).isHeader = true
		return self.row()
	}
	if day, length := self.wordDay(rest); length != 0 {
		self.add(tokenDay, day, length, spaced)
		return nil
	}
	switch {
	case '0' <= first && first <= '9' || first == '.' && 1 < len(rest) && '0' <= rest[1] && rest[1] <= '9':
		return self.number(spaced)
	case first == '"' || first == '“' || first == '”' || first == '„' || first == '\'' || first == '[':
		return self.quoted(first, size, spaced)
	case first == '$':
		return self.dollar(spaced)
	case first == '_' || unicode.IsLetter(first):
		length := nameLength(rest)
		self.add(tokenName, rest[:length], length, spaced)
		return nil
	}
	for _, one := range signNames {
		if strings.HasPrefix(rest, one.text) {
			self.add(tokenSign, one.sign, len(one.text), spaced)
			return nil
		}
	}
	for _, sign := range moneySigns {
		if after, ok := strings.CutPrefix(rest, sign); ok && after != "" && '0' <= after[0] && after[0] <= '9' {
			return self.money(sign, spaced)
		}
	}
	return &problem{text: "there is no operator " + rest[:size], listsFunctions: true}
}

// The day with its month as a word that the text begins with. 14-Mar-2025 is a sum where the table has a column Mar.
func (self *lexer) wordDay(rest string) (day string, length int) {
	if day, length = wordDayOf(rest); length == 0 {
		return "", 0
	}
	if next, _ := utf8.DecodeRuneInString(rest[length:]); isNameRune(next) || next == '.' {
		return "", 0
	}
	if parts := strings.Split(rest[:length], "-"); len(parts) == 3 && slices.ContainsFunc(self.headers, func(header string) bool { return alike(header, parts[1]) }) {
		return "", 0
	}
	return day, length
}

// The longest of the headers that the text begins with and that no plain name could be, "" for none.
func (self *lexer) header(rest string) string {
	found := ""
	for _, header := range self.headers {
		if len(found) < len(header) && len(header) <= len(rest) && nameLength(header) < len(header) && strings.ContainsFunc(header, unicode.IsLetter) &&
			strings.EqualFold(rest[:len(header)], header) {
			last, _ := utf8.DecodeLastRuneInString(header)
			next, _ := utf8.DecodeRuneInString(rest[len(header):])
			if len(header) == len(rest) || !isNameRune(last) || !isNameRune(next) || !unicode.IsDigit(last) && unicode.IsDigit(next) {
				found = rest[:len(header)]
			}
		}
	}
	return found
}

func isNameRune(c rune) bool { return c == '_' || unicode.IsLetter(c) || unicode.IsDigit(c) }

// How much of a text is a name: letters, digits and _, and a point between two of them, as in STDEV.S.
func nameLength(text string) int {
	at := 0
	for i, c := range text {
		if c == '.' && 0 < i {
			next, _ := utf8.DecodeRuneInString(text[i+1:])
			if unicode.IsLetter(next) {
				continue
			}
			break
		}
		if !isNameRune(c) || i == 0 && unicode.IsDigit(c) {
			break
		}
		at = i + utf8.RuneLen(c)
	}
	return at
}

// The row that follows a column's name at once.
func (self *lexer) row() error {
	rest, length := self.rest(), 0
	for length < len(rest) && '0' <= rest[length] && rest[length] <= '9' {
		length += 1
	}
	last := &self.tokens[len(self.tokens)-1]
	if length == 0 {
		if strings.HasPrefix(rest, "$") {
			self.at += 1
			if err := self.row(); err != nil || last.row != 0 {
				return err
			}
			self.at -= 1
		}
		return nil
	}
	row, err := strconv.Atoi(rest[:length])
	if err != nil || row == 0 {
		return refuse("%s is no row of a table", rest[:length])
	}
	self.at += length
	last.row, last.to = row, self.at
	return nil
}

func (self *lexer) quoted(first rune, size int, spaced bool) error {
	rest := self.rest()
	closes, kind := string(first), tokenQuoted
	switch first {
	case '“', '”', '„':
		closes = "”"
		if at := strings.IndexAny(rest[size:], "“”"); 0 <= at {
			closes = string([]rune(rest[size+at:])[0])
		}
	case '[':
		closes, kind = "]", tokenBracketed
	}
	inner, _, ok := strings.Cut(rest[size:], closes)
	if !ok {
		return refuse("%s opens and nothing closes it", string(first))
	}
	text := inner
	if kind == tokenBracketed {
		text = strings.TrimSpace(inner)
	}
	self.add(kind, text, size+len(inner)+len(closes), spaced)
	return self.row()
}

// $C$2, $C and C$2 are C2 and C. $40 is money.
func (self *lexer) dollar(spaced bool) error {
	rest := self.rest()[1:]
	letters := 0
	for letters < len(rest) && ('a' <= rest[letters]|0x20 && rest[letters]|0x20 <= 'z') {
		letters += 1
	}
	if letters == 0 {
		if rest != "" && ('0' <= rest[0] && rest[0] <= '9') {
			return self.money("$", spaced)
		}
		return refuse("a $ stands before a column's letter, as in $C$2")
	}
	from := self.at
	self.at += 1
	made := self.add(tokenName, rest[:letters], letters, spaced)
	made.from, made.isLetters = from, true
	return self.row()
}

// An amount of money is its number. Those of two kinds don't add up.
func (self *lexer) money(sign string, spaced bool) error {
	if self.sign != "" && self.sign != sign {
		return refuse("the expression has amounts in %s and in %s. Reckon with each by itself", self.sign, sign)
	}
	self.sign = sign
	self.at += len(sign)
	return self.number(spaced)
}

func (self *lexer) number(spaced bool) error {
	rest, length := self.rest(), 0
	if at := dayLength(rest); at != 0 {
		self.add(tokenDay, rest[:at], at, spaced)
		return nil
	}
	isDigit := func(at int) bool { return at < len(rest) && '0' <= rest[at] && rest[at] <= '9' }
	for isDigit(length) || length < len(rest) && (rest[length] == '.' || rest[length] == ',') && isDigit(length+1) {
		length += 1
	}
	if length < len(rest) && rest[length] == '.' && !strings.Contains(rest[:length], ".") {
		// 5. is 5
		length += 1
	}
	text, whole := rest[:length], length
	exponent := 0
	if length < len(rest) && rest[length]|0x20 == 'e' && !strings.Contains(text, ",") {
		at := length + 1
		if at < len(rest) && (rest[at] == '-' || rest[at] == '+') {
			at += 1
		}
		from := at
		for isDigit(at) {
			at += 1
		}
		if after, _ := utf8.DecodeRuneInString(rest[at:]); from < at && !isNameRune(after) {
			power, err := strconv.Atoi(rest[length+1 : at])
			if err != nil || 100*1000 < max(power, -power) {
				return refuse("%s is too large or too small", rest[:at])
			}
			exponent, whole = power, at
		}
	}
	if whole <= 2 && allDigits(rest[:whole]) && whole+2 < len(rest) && rest[whole] == ':' && allDigits(rest[whole+1:whole+3]) {
		return refuse("%s reads as a time, and ur calc has no times yet. Cells are named with their column, as A2:A9", rest[:whole+3])
	}
	if after, _ := utf8.DecodeRuneInString(rest[whole:]); isNameRune(after) {
		name := rest[whole:]
		return refuse("nothing stands between %s and %s", text, name[:max(nameLength(name), 1)])
	}
	made := self.add(tokenNumber, rest[:whole], whole, spaced)
	made.number, _ = readNumber(text)
	if exponent != 0 && made.number.ok {
		made.number = powered(made.number, exponent)
	}
	return nil
}

// How much of a text is a date: 2025-03-14, with a time or without, and 3/14/2025.
func dayLength(text string) int {
	if 10 <= len(text) && isDay(text[:10]) {
		length := 10
		if after := text[length:]; strings.HasPrefix(after, "T") {
			for length < len(text) && strings.ContainsRune("T0123456789:.+-Z", rune(text[length])) {
				length += 1
			}
			return length
		}
		if next, _ := utf8.DecodeRuneInString(text[length:]); !isNameRune(next) && next != '.' {
			return length
		}
		return 0
	}
	parts := strings.SplitN(text, "/", 3)
	if len(parts) < 3 || len(parts[2]) < 4 || !allDigits(parts[2][:4]) {
		return 0
	}
	if next, _ := utf8.DecodeRuneInString(parts[2][4:]); isNameRune(next) || next == '.' {
		return 0
	}
	for _, part := range parts[:2] {
		if len(part) == 0 || 2 < len(part) || !allDigits(part) {
			return 0
		}
	}
	return len(parts[0]) + len(parts[1]) + 6
}

// One pair of brackets of an expression, as the marks between its numbers are read: a function's or plain.
type bracket struct {
	function *function
	// The numbers with a comma in them that stand right inside it, by their place among the tokens.
	candidates []int
	// It has a comma with a space after it, or a semicolon.
	hasSpaced    bool
	hasSemicolon bool
	commaCount   int
}

// Decides what each comma between two digits is: a part of a number, or what parts a function's arguments, as it does in
// Excel. Where both can be, it is asked and never guessed.
func settleCommas(tokens []token) ([]token, error) {
	open := []*bracket{{}}
	replacedTokens := map[int][]token{}
	settle := func(one *bracket) error {
		for _, at := range one.candidates {
			parts, err := one.read(tokens[at])
			if err != nil {
				return err
			}
			replacedTokens[at] = parts
		}
		return nil
	}
	for i, one := range tokens {
		last := open[len(open)-1]
		switch {
		case one.kind == tokenNumber && !one.number.ok || one.kind == tokenNumber && strings.Contains(one.text, ","):
			last.candidates = append(last.candidates, i)
			last.commaCount += strings.Count(one.text, ",")
		case one.kind == tokenSign && one.text == "(":
			inner := &bracket{}
			if 0 < i && tokens[i-1].kind == tokenName {
				inner.function = functionNamed(tokens[i-1].text)
				if inner.function == nil {
					// an unknown one's arguments are parted as any
					inner.function = &function{most: anyCount}
				}
			}
			open = append(open, inner)
		case one.kind == tokenSign && one.text == ")" && 1 < len(open):
			if err := settle(last); err != nil {
				return nil, err
			}
			open = open[:len(open)-1]
		case one.kind == tokenSign && one.text == ",":
			last.commaCount += 1
			last.hasSpaced = last.hasSpaced || tokens[i+1].spaced
		case one.kind == tokenSign && one.text == ";" && 1 < len(open):
			last.hasSemicolon = true
		}
	}
	for _, one := range slices.Backward(open) {
		if err := settle(one); err != nil {
			return nil, err
		}
	}
	if len(replacedTokens) == 0 {
		return tokens, nil
	}
	settled := []token{}
	for i, one := range tokens {
		if parts, ok := replacedTokens[i]; ok {
			settled = append(settled, parts...)
		} else {
			settled = append(settled, one)
		}
	}
	return settled, nil
}

func (self *bracket) read(one token) ([]token, error) {
	point, comma := readNumber(one.text)
	whole := func(reading numberReading) ([]token, error) {
		made := one
		made.number = reading
		return []token{made}, nil
	}
	only := cmp.Or(point.ok, comma.ok) && (!point.ok || !comma.ok || point.same(comma))
	if self.function == nil || self.hasSemicolon {
		switch {
		case only && point.ok:
			return whole(point)
		case only || comma.ok && self.hasSemicolon:
			return whole(comma)
		case point.ok:
			return nil, refuse("%s can be %s or %s. Write the one you mean", one.text, plainNumber(point), plainNumber(comma))
		}
		return nil, refuse("%s isn't a number", one.text)
	}
	parts, spelled := []token{}, []string{}
	from := one.from
	for i, text := range strings.Split(one.text, ",") {
		if i != 0 {
			parts = append(parts, token{kind: tokenSign, text: ",", from: from - 1, to: from})
		}
		reading, _ := readNumber(text)
		if !reading.ok {
			return nil, refuse("%s isn't a number", text)
		}
		parts = append(parts, token{kind: tokenNumber, text: text, from: from, to: from + len(text), number: reading, spaced: i == 0 && one.spaced})
		spelled = append(spelled, text)
		from += len(text) + 1
	}
	if len(parts) == 1 || !point.ok && !comma.ok && !hasThousands(one.text) {
		return parts, nil
	}
	if joined := self.commaCount + 1 - strings.Count(one.text, ","); only && self.function.most < self.commaCount+1 && self.function.least <= joined && joined <= self.function.most {
		// so many arguments can't be
		if point.ok {
			return whole(point)
		}
		return whole(comma)
	}
	if self.hasSpaced || hasThousands(one.text) {
		together, number := "a number with a comma in it", point
		if !number.ok {
			number = comma
		}
		if number.ok {
			together = "the number " + plainNumber(number)
		}
		return nil, refuse("%s between the brackets of a function can be %s, or the numbers %s. Write a number without a comma, or a space after each comma between two", one.text,
			together, strings.Join(spelled, " and "))
	}
	return parts, nil
}

func plainNumber(reading numberReading) string {
	return numberValue(reading.number, reading.places).show(DefaultSettings())
}

// Whether a list of numbers has one in it that looks like 1,234.50, which Excel takes for two.
func hasThousands(text string) bool {
	groups := strings.Split(text, ",")
	for i := 1; i < len(groups); i++ {
		whole, _, hasFraction := strings.Cut(groups[i], ".")
		if hasFraction && len(whole) == 3 && len(groups[i-1]) <= 3 && !strings.Contains(groups[i-1], ".") && groups[i-1] != "0" {
			return true
		}
	}
	return false
}
