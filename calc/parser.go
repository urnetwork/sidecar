package calc

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/urnetwork/sidecar/ownline"
)

type nodeKind uint8

const (
	nodeValue nodeKind = iota
	// Cells of the table.
	nodeRegion
	nodeNegate
	nodePercent
	nodeFactorial
	// Two parts and the operator between them.
	nodeBinary
	// a^b^c, and -a^b, which Excel reads in another way than nearly everybody: taken where both ways give the same.
	nodePowers
	nodeCall
)

type node struct {
	kind nodeKind
	from int
	to   int
	// It stands between brackets of its own.
	inBrackets bool
	// It is days added to a day, so that nothing else may stand before them.
	wantsDay bool
	value    value
	region   *region
	operator string
	function *function
	parts    []*node
}

// Cells of the table: a column, a range or one cell.
type region struct {
	columns []int
	// Rows as the table numbers them, 0 for the first and the last there are.
	first, last int
	isCell      bool
}

// One statement of an expression: the results it asks for, or the name it sets, and what follows them.
type statement struct {
	results []*node
	// scale or a name of the expression's own, "" for none.
	sets string
	// Columns that part the rows into groups.
	by []group
	as []string
	// Which of the rows count, nil for all of them, and the words in it that are taken for texts since nothing has their name.
	where *node
	words []string
	// As parser.saysColumn, of this statement or one before it.
	saysColumn bool
}

// What groups are made by: a column, -1 for the file, or what is reckoned for each row.
type group struct {
	column int
	node   *node
	title  string
}

type parser struct {
	text     string
	tokens   []token
	at       int
	depth    int
	settings *Settings
	// Nil where no table is given.
	sheet *sheet
	// The names that the statements before have set.
	names map[string]bool
	// An e or a today stands by itself, which is a function here and would be a column of a table that has one.
	saysColumn bool
	// Inside of a where, and the words found there that name nothing.
	inWhere bool
	words   []string
}

// The expression names something that only a table has, and none is given.
type wantsTable struct {
	name string
	// What is said instead where no table comes: the word is nearly a function's name.
	unknown *problem
}

func (self *wantsTable) Error() string {
	return fmt.Sprintf("%s is a table's, and none is given. Name its file after the expression, or pipe it in", self.name)
}

func parse(text string, sheet *sheet, settings *Settings) ([]*statement, error) {
	if settings.TextByteCount < len(text) {
		return nil, refuse("an expression of more than %d bytes. Put the numbers in a file", settings.TextByteCount)
	}
	lexer := &lexer{text: text}
	if sheet != nil {
		lexer.headers = sheet.headers()
	}
	tokens, err := lexer.run()
	if err != nil {
		return nil, err
	}
	if last := len(tokens) - 2; 1 < last && tokens[last].kind == tokenSign && tokens[last].text == "=" {
		// 3 + 4 = asks on paper what the formula does without
		tokens = slices.Delete(tokens, last, last+1)
	}
	if tokens, err = settleCommas(tokens); err != nil {
		return nil, err
	}
	self := &parser{text: text, tokens: tokens, settings: settings, sheet: sheet, names: map[string]bool{}}
	statements, several := []*statement{}, false
	for depth := 0; ; self.at++ {
		one := self.tokens[self.at]
		if one.kind == tokenEnd {
			break
		}
		if one.text == "(" && one.kind == tokenSign {
			depth += 1
		} else if one.text == ")" && one.kind == tokenSign {
			depth -= 1
		}
		if one.text == ";" && one.kind == tokenSign && depth == 0 && 0 < self.at && self.tokens[self.at+1].kind != tokenEnd {
			several = true
		}
	}
	for self.at = 0; ; {
		for self.takes(";") {
		}
		if self.peek().kind == tokenEnd {
			return statements, nil
		}
		one, err := self.statement(several)
		if err != nil {
			return nil, err
		}
		one.saysColumn = self.saysColumn
		statements = append(statements, one)
		if next := self.peek(); next.kind != tokenEnd && !(next.kind == tokenSign && next.text == ";") {
			return nil, self.unexpected()
		}
	}
}

func (self *parser) peek() token { return self.tokens[self.at] }

func (self *parser) isSign(texts ...string) bool {
	one := self.peek()
	if one.kind != tokenSign {
		return false
	}
	for _, text := range texts {
		if one.text == text {
			return true
		}
	}
	return false
}

func (self *parser) takes(text string) bool {
	if self.isSign(text) {
		self.at += 1
		return true
	}
	return false
}

func (self *parser) isWord(word string) bool {
	return self.peek().kind == tokenName && strings.EqualFold(self.peek().text, word)
}

func (self *parser) source(from int, to int) string {
	return strings.TrimSpace(self.text[from:to])
}

// What is said of a word that fits nothing where it stands.
func (self *parser) unexpected() error {
	one := self.peek()
	last := token{}
	if 0 < self.at {
		last = self.tokens[self.at-1]
	}
	before := self.source(last.from, last.to)
	switch {
	case one.kind == tokenName && isMonth(one.text) && last.kind == tokenNumber && self.tokens[self.at+1].kind == tokenNumber:
		return refuse("%s isn't a day that ur calc reads. A day is written 2025-03-14 or 14 March 2025, with all four digits of its year", self.source(last.from, self.tokens[self.at+1].to))
	case one.kind == tokenEnd && self.at == 0:
		return refuse("there is nothing to reckon")
	case one.kind == tokenEnd:
		return refuse("something is missing after %s", before)
	case one.kind == tokenName && slices.Contains([]string{"where", "if", "having", "when"}, strings.ToLower(one.text)):
		return refuse("a condition stands at the end, as in: sum(price) where customer = \"Orla\"")
	case one.kind == tokenName && slices.Contains([]string{"and", "or"}, strings.ToLower(one.text)):
		return refuse("outside of a where it is %s(..., ...), as in Excel", strings.ToUpper(one.text))
	case one.kind == tokenName && slices.Contains([]string{"order", "sort", "sorted", "limit", "top"}, strings.ToLower(one.text)):
		return refuse("ur calc has no %s. Its rows go on to other commands, as in: | sort -t, -k2 -nr | head -3", one.text)
	case one.kind == tokenName && strings.EqualFold(one.text, "from"):
		return refuse("the file stands after the expression, as in: ur calc 'sum(price)' orders.csv")
	case one.kind == tokenSign && one.text == ")":
		return refuse("a ) has no ( before it")
	case one.kind == tokenSign && 0 < self.at:
		return refuse("something is missing between %s and %s", before, self.source(one.from, one.to))
	case one.kind == tokenSign:
		return refuse("something is missing before %s", one.text)
	}
	return refuse("nothing stands between %s and %s. An operator, or a comma between two results, has to", before, self.source(one.from, one.to))
}

func (self *parser) statement(several bool) (*statement, error) {
	made := &statement{}
	for self.takes("=") {
		// a formula begins so in a spreadsheet
	}
	if next := self.tokens[min(self.at+1, len(self.tokens)-1)]; self.isWord("select") && next.kind != tokenSign && next.kind != tokenEnd && !self.isColumn(self.peek()) {
		self.at += 1
	}
	if one := self.peek(); one.kind == tokenName && self.tokens[self.at+1].kind == tokenSign && self.tokens[self.at+1].text == "=" {
		name := strings.ToLower(one.text)
		switch {
		case name == "ibase" || name == "obase":
			return nil, refuse("ur calc reckons in tens, without bc's %s", name)
		case name == "scale" || several && !self.isColumn(one):
			self.at += 2
			made.sets = name
			result, err := self.expression()
			if err != nil {
				return nil, err
			}
			made.results = []*node{result}
			self.names[name] = name != "scale"
			return made, nil
		}
	}
	for {
		result, err := self.expression()
		if err != nil {
			return nil, err
		}
		made.results = append(made.results, result)
		as := ""
		if self.isWord("as") {
			self.at += 1
			one := self.peek()
			if one.kind != tokenName && one.kind != tokenQuoted && one.kind != tokenBracketed {
				return nil, refuse("a name is missing after as")
			}
			self.at += 1
			as = one.text
		}
		made.as = append(made.as, as)
		if !self.takes(",") {
			break
		}
	}
	for {
		switch {
		case self.isWord("where") && made.where == nil:
			self.at += 1
			if self.sheet == nil {
				return nil, &wantsTable{name: "where"}
			}
			self.inWhere, self.words = true, nil
			where, err := self.condition()
			if self.inWhere = false; err != nil {
				return nil, err
			}
			made.where, made.words = where, self.words
		case self.isWord("where"):
			return nil, refuse("one where is all there is. Put its conditions together with and")
		case self.isWord("group") && self.tokens[self.at+1].kind == tokenName && strings.EqualFold(self.tokens[self.at+1].text, "by"):
			self.at += 1
		case self.isWord("by") && made.by == nil:
			self.at += 1
			var err error
			if made.by, err = self.groupedBy(); err != nil {
				return nil, err
			}
		default:
			return made, nil
		}
	}
}

// The columns, or what is reckoned from one, that stand after by.
func (self *parser) groupedBy() ([]group, error) {
	made := []group{}
	for {
		one := self.peek()
		if one.kind != tokenName && one.kind != tokenQuoted && one.kind != tokenBracketed {
			return nil, refuse("a column is missing after by")
		}
		if self.sheet == nil {
			return nil, &wantsTable{name: one.text}
		}
		if next := self.tokens[self.at+1]; one.kind == tokenName && next.kind == tokenSign && next.text == "(" {
			node, err := self.expression()
			if err != nil {
				return nil, err
			}
			made = append(made, group{node: node, title: self.source(node.from, node.to)})
		} else {
			column, err := self.sheet.group(one.text)
			if err != nil {
				return nil, err
			}
			self.at += 1
			made = append(made, column)
		}
		if !self.takes(",") {
			return made, nil
		}
	}
}

// A where's condition: comparisons with and, or and not between them, of which and binds closer.
func (self *parser) condition() (*node, error) {
	left, err := self.conditions()
	for err == nil && self.isWord("or") {
		self.at += 1
		var right *node
		if right, err = self.conditions(); err == nil {
			left = self.binary("or", left, right)
		}
	}
	return left, err
}

func (self *parser) conditions() (*node, error) {
	left, err := self.oneCondition()
	for err == nil && self.isWord("and") {
		self.at += 1
		var right *node
		if right, err = self.oneCondition(); err == nil {
			left = self.binary("and", left, right)
		}
	}
	return left, err
}

func (self *parser) oneCondition() (*node, error) {
	if self.depth += 1; self.settings.Depth < self.depth {
		return nil, refuse("more than %d brackets inside each other", self.settings.Depth)
	}
	defer func() { self.depth -= 1 }()
	one, next := self.peek(), self.tokens[min(self.at+1, len(self.tokens)-1)]
	if self.isWord("not") && !(next.kind == tokenSign && next.text == "(") {
		self.at += 1
		inner, err := self.oneCondition()
		if err != nil {
			return nil, err
		}
		return &node{kind: nodeBinary, operator: "not", parts: []*node{inner}, from: one.from, to: inner.to}, nil
	}
	if self.isSign("(") {
		// brackets around conditions, or around a part of a sum
		at, words := self.at, self.words
		self.at += 1
		if inner, err := self.condition(); err == nil && self.takes(")") {
			if next := self.peek(); next.kind == tokenEnd || next.kind == tokenName || next.kind == tokenSign && (next.text == ")" || next.text == ";") {
				return inner, nil
			}
		}
		self.at, self.words = at, words
	}
	left, err := self.expression()
	if err != nil {
		return nil, err
	}
	isNot := self.isWord("not")
	if isNot {
		self.at += 1
	}
	what := self.source(left.from, left.to)
	switch {
	case self.isWord("like"):
		self.at += 1
		pattern := self.peek()
		if pattern.kind != tokenQuoted {
			return nil, refuse("like wants a text in quotes: %s like \"Il*\"", what)
		}
		self.at += 1
		made := self.binary("like", left, &node{value: textValue(pattern.text), from: pattern.from, to: pattern.to})
		if isNot {
			made = &node{kind: nodeBinary, operator: "not", parts: []*node{made}, from: made.from, to: made.to}
		}
		return made, nil
	case self.isWord("in"):
		return nil, refuse("write in as: %s = \"...\" or %s = \"...\"", what, what)
	case self.isWord("between"):
		return nil, refuse("write between as: %s >= ... and %s <= ...", what, what)
	case self.isWord("is"):
		return nil, refuse("write is as: %s = \"\" for an empty cell, %s <> \"\" for any other", what, what)
	}
	if isNot {
		return nil, self.unexpected()
	}
	return left, nil
}

func (self *parser) isColumn(one token) bool {
	if self.sheet == nil {
		return false
	}
	at, err := self.sheet.named(one.text)
	return err != nil || 0 <= at
}

func (self *parser) binary(operator string, left *node, right *node) *node {
	return &node{kind: nodeBinary, operator: operator, parts: []*node{left, right}, from: left.from, to: right.to}
}

// The whole of an expression: at most one comparison, of two sums.
func (self *parser) expression() (*node, error) {
	if self.depth += 1; self.settings.Depth < self.depth {
		return nil, refuse("more than %d brackets inside each other", self.settings.Depth)
	}
	defer func() { self.depth -= 1 }()
	left, err := self.joined()
	if err != nil || !self.isSign("=", "<>", "<", "<=", ">", ">=") {
		return left, err
	}
	operator := self.peek().text
	self.at += 1
	right, err := self.joined()
	if err != nil {
		return nil, err
	}
	if self.isSign("=", "<>", "<", "<=", ">", ">=") {
		return nil, refuse("two comparisons in a row, which Excel reads in a way that nobody means. Write AND(%s, ...)", self.source(left.from, right.to))
	}
	if self.inWhere {
		if err := self.isEither(left, right); err != nil {
			return nil, err
		}
	}
	return self.binary(operator, left, right), nil
}

// Texts put together with &, which binds less than a sum.
func (self *parser) joined() (*node, error) {
	left, err := self.sum()
	for err == nil && self.isSign("&") {
		if self.at += 1; self.isSign("&") {
			return nil, refuse("&& is AND(..., ...), as in Excel, or and in a where")
		}
		var right *node
		if right, err = self.sum(); err == nil {
			left = self.binary("&", left, right)
		}
	}
	return left, err
}

func (self *parser) sum() (*node, error) {
	left, err := self.product()
	for err == nil && self.isSign("+", "-") {
		operator := self.peek().text
		self.at += 1
		var right *node
		if right, err = self.product(); err == nil {
			left = self.inUnit(self.binary(operator, left, right))
		}
	}
	return left, err
}

// The units that a number added to a day may have after it: how many days or months each is.
var dayUnits = map[string]struct{ days, months int64 }{
	"day": {days: 1}, "days": {days: 1}, "week": {days: 7}, "weeks": {days: 7}, "month": {months: 1}, "months": {months: 1}, "year": {months: 12}, "years": {months: 12},
}

// 2025-03-14 + 24 months is EDATE(2025-03-14, 24), and + 2 weeks is + 14. Anything without a unit stays as it is.
func (self *parser) inUnit(made *node) *node {
	one := self.peek()
	unit, ok := dayUnits[strings.ToLower(one.text)]
	if !ok || one.kind != tokenName || one.isLetters {
		return made
	}
	self.at += 1
	left, right := made.parts[0], made.parts[1]
	count := &node{value: wholeValue(max(unit.days, unit.months)), from: right.from, to: right.to}
	right = self.binary("*", right, count)
	if made.to = one.to; unit.days != 0 {
		made.parts, made.wantsDay = []*node{left, right}, true
		return made
	}
	if made.operator == "-" {
		right = &node{kind: nodeNegate, parts: []*node{right}, from: right.from, to: right.to}
	}
	return &node{kind: nodeCall, function: functionNamed("edate"), parts: []*node{left, right}, from: made.from, to: made.to}
}

func (self *parser) product() (*node, error) {
	left, err := self.power()
	for err == nil {
		operator := ""
		switch {
		case self.isSign("*", "/"):
			operator = self.peek().text
		case self.isSign("%"):
			// a rest: one that is percent was taken with its number
			operator = "%"
		case self.isWord("mod"):
			operator = "%"
		case self.isWord("x"):
			operator = "*"
		case self.isWord("of") && left.kind == nodePercent:
			operator = "*"
		default:
			return left, nil
		}
		self.at += 1
		var right *node
		if right, err = self.power(); err == nil {
			left = self.binary(operator, left, right)
		}
	}
	return nil, err
}

func (self *parser) power() (*node, error) {
	left, err := self.unary()
	if err != nil || !self.isSign("^") {
		return left, err
	}
	parts := []*node{left}
	for self.takes("^") {
		right, err := self.unary()
		if err != nil {
			return nil, err
		}
		parts = append(parts, right)
	}
	if len(parts) == 2 && (left.kind != nodeNegate || left.inBrackets) {
		return self.binary("^", left, parts[1]), nil
	}
	return &node{kind: nodePowers, parts: parts, from: left.from, to: parts[len(parts)-1].to}, nil
}

func (self *parser) unary() (*node, error) {
	from := self.peek().from
	if self.isSign("-", "+") {
		negates := self.peek().text == "-"
		self.at += 1
		if self.depth += 1; self.settings.Depth < self.depth {
			return nil, refuse("more than %d signs in a row", self.settings.Depth)
		}
		inner, err := self.unary()
		self.depth -= 1
		if err != nil || !negates {
			return inner, err
		}
		return &node{kind: nodeNegate, parts: []*node{inner}, from: from, to: inner.to}, nil
	}
	left, err := self.primary()
	for err == nil {
		switch {
		case self.isWord("percent"):
			self.at += 1
			left = &node{kind: nodePercent, parts: []*node{left}, from: from, to: self.tokens[self.at-1].to}
		case self.isSign("%"):
			percent, err := self.isPercent(left)
			if err != nil {
				return nil, err
			}
			if !percent {
				return left, nil
			}
			self.at += 1
			left = &node{kind: nodePercent, parts: []*node{left}, from: from, to: self.tokens[self.at-1].to}
		case self.isSign("!"):
			self.at += 1
			left = &node{kind: nodeFactorial, parts: []*node{left}, from: from, to: self.tokens[self.at-1].to}
		default:
			return left, nil
		}
	}
	return nil, err
}

// Whether a % makes a percentage of what stands before it. Else it is the rest of a division, as in 7 % 3.
func (self *parser) isPercent(left *node) (bool, error) {
	sign, next := self.tokens[self.at], self.tokens[self.at+1]
	before := self.source(left.from, left.to)
	switch next.kind {
	case tokenEnd:
		return true, nil
	case tokenName:
		for _, word := range []string{"of", "by", "group", "as", "x", "mod", "where", "and", "or"} {
			if strings.EqualFold(next.text, word) {
				return true, nil
			}
		}
	case tokenSign:
		switch next.text {
		case "(":
		case "+", "-":
			after := self.tokens[self.at+2]
			if !sign.spaced && next.spaced {
				return true, nil
			}
			if sign.spaced && !after.spaced {
				return false, nil
			}
			return false, refuse("%s%%%s%s can be %s%% %s %s or MOD(%s, %s%s). Write the one you mean", before, next.text, self.source(after.from, after.to), before, next.text,
				self.source(after.from, after.to), before, next.text, self.source(after.from, after.to))
		default:
			return true, nil
		}
	}
	if !sign.spaced && next.spaced {
		after := self.source(next.from, next.to)
		return false, refuse("%s%% %s can be %s%% of %s or MOD(%s, %s). Write the one you mean", before, after, before, after, before, after)
	}
	return false, nil
}

func (self *parser) primary() (*node, error) {
	one := self.peek()
	made := &node{from: one.from, to: one.to}
	switch one.kind {
	case tokenNumber:
		if self.sheet != nil && allDigits(one.text) && self.standsAlone() {
			// SUM(2025) over a table with a column 2025 is of that column
			if at, err := self.sheet.named(one.text); err != nil || 0 <= at {
				return self.region(one)
			}
		} else if self.sheet != nil && allDigits(one.text) && !one.number.same(numberReading{number: wholeValue(0).number, ok: true}) {
			if at, _ := self.sheet.named(one.text); 0 <= at {
				return nil, refuse("%s is a number here, and a column of the table too. Write [%s] for the column, %s.0 for the number", one.text, one.text, one.text)
			}
		}
		self.at += 1
		made.value = numberValue(one.number.number, one.number.places)
		return made, nil
	case tokenDay:
		if !isDay(one.text) {
			return nil, refuse("%s can be two days. Write the year first, as in 2025-03-14, or spaces around the signs to divide", one.text)
		}
		if self.at == 0 && self.tokens[1].kind == tokenEnd {
			return nil, refuse("%s is a day. %s + 30 is 30 days on, edate(%s, 1) a month. To take one number from another, put spaces around the sign", one.text, one.text, one.text)
		}
		self.at += 1
		made.value = dayValue(one.text)
		return made, nil
	case tokenSign:
		if one.text != "(" {
			return nil, self.unexpected()
		}
		self.at += 1
		inner, err := self.expression()
		if err != nil {
			return nil, err
		}
		if !self.takes(")") {
			if self.peek().kind == tokenEnd {
				return nil, refuse("a ( opens and nothing closes it")
			}
			return nil, self.unexpected()
		}
		copied := *inner
		copied.inBrackets, copied.from, copied.to = true, one.from, self.tokens[self.at-1].to
		return &copied, nil
	case tokenName:
		if next := self.tokens[self.at+1]; next.kind == tokenSign && next.text == "(" && !one.isLetters {
			return self.call(one)
		}
		if made, err := self.callOfOne(one); made != nil || err != nil {
			return made, err
		}
		return self.name(one)
	case tokenQuoted, tokenBracketed:
		return self.region(one)
	}
	return nil, self.unexpected()
}

// sum price and sum of price are sum(price), where price is a column and sum isn't. Nil for anything else.
func (self *parser) callOfOne(one token) (*node, error) {
	function := functionNamed(one.text)
	if function == nil || len(one.text) == 1 || function.least != 1 || one.isLetters || self.isColumn(one) {
		return nil, nil
	}
	at := self.at
	if self.at += 1; self.isWord("of") {
		self.at += 1
	}
	if next := self.peek(); next.kind != tokenName && next.kind != tokenQuoted && next.kind != tokenBracketed || !self.isColumn(next) {
		self.at = at
		return nil, nil
	}
	part, err := self.region(self.peek())
	if err != nil {
		return nil, err
	}
	made := &node{kind: nodeCall, function: function, parts: []*node{part}, from: one.from, to: part.to}
	return made, self.complete(made)
}

// Whether the word at hand goes on with a text without quotes.
func (self *parser) isMoreText() bool {
	one := self.peek()
	return one.kind == tokenNumber || one.kind == tokenName && !slices.Contains([]string{"and", "or", "not", "by", "group", "as", "where", "like", "in", "is", "between"}, strings.ToLower(one.text))
}

// A word that is a column and that the column it is compared with holds as a text.
func (self *parser) isEither(left *node, right *node) error {
	word := self.source(right.from, right.to)
	if left.kind != nodeRegion || right.kind != nodeRegion || right.region.isCell || len(left.region.columns) != 1 || len(right.region.columns) != 1 ||
		strings.ContainsFunc(word, func(c rune) bool { return c != '_' && !unicode.IsLetter(c) && !unicode.IsDigit(c) }) {
		return nil
	}
	column, isLetter := self.sheet.columns[left.region.columns[0]], func(name string) bool {
		at, err := self.sheet.named(name)
		return err == nil && at < 0 && placeOf(name) != -1
	}
	if isLetter(word) && !isLetter(self.source(left.from, left.to)) {
		return refuse("%s is column %s here. Write \"%s\" for the text, %s:%s for the column", word, word, word, word, word)
	}
	for _, row := range self.sheet.rows {
		if alike(self.sheet.cell(column, row), word) {
			at := letterOf(right.region.columns[0])
			return refuse("%s is a text in %s, and column %s as well. Write \"%s\" for the text, %s:%s for the column", word, self.sheet.title(left.region.columns[0]), at, word, at, at)
		}
	}
	return nil
}

// Whether the word at hand is a side of a comparison by itself.
func (self *parser) isCompared() bool {
	isComparison := func(at int) bool {
		return 0 <= at && at < len(self.tokens) && self.tokens[at].kind == tokenSign && slices.Contains([]string{"=", "<>", "<", "<=", ">", ">="}, self.tokens[at].text)
	}
	return isComparison(self.at-1) || isComparison(self.at+1)
}

// Whether the word at hand is a whole argument of a function of ranges.
func (self *parser) standsAlone() bool {
	if self.at < 2 {
		return false
	}
	before, after := self.tokens[self.at-1], self.tokens[self.at+1]
	if before.kind != tokenSign || after.kind != tokenSign || !strings.Contains("(,;", before.text) || !strings.Contains("),;:", after.text) {
		return false
	}
	depth := 0
	for at := self.at - 1; 0 < at; at-- {
		if self.tokens[at].kind != tokenSign {
			continue
		}
		switch self.tokens[at].text {
		case ")":
			depth += 1
		case "(":
			if depth == 0 {
				function := functionNamed(self.tokens[at-1].text)
				return self.tokens[at-1].kind == tokenName && function != nil && function.all != nil && self.tokens[at+1].from == self.peek().from
			}
			depth -= 1
		}
	}
	return false
}

func (self *parser) call(one token) (*node, error) {
	function := functionNamed(one.text)
	if function == nil {
		return nil, unknownFunction(one.text)
	}
	made := &node{kind: nodeCall, function: function, from: one.from}
	if self.at += 2; (function.name == "count" || function.name == "counta") && self.isWord("distinct") && self.tokens[self.at+1].kind != tokenSign && !self.isColumn(self.peek()) {
		self.at += 1
		function = functionNamed("countunique")
		made.function = function
	}
	if function.name == "count" && self.isSign("*") && self.tokens[self.at+1].text == ")" {
		// as a database has it: the rows, whatever is in them
		self.at += 2
		made.function, made.to = functionNamed("rows"), self.tokens[self.at-1].to
		return made, self.complete(made)
	}
	for !self.takes(")") {
		if self.isSign(",", ";") {
			// an argument that is left out is an empty cell, as in Excel
			made.parts = append(made.parts, &node{from: self.peek().from, to: self.peek().from})
		} else {
			part, err := self.argument(function)
			if err != nil {
				return nil, err
			}
			made.parts = append(made.parts, part)
		}
		if self.takes(")") {
			break
		}
		if self.peek().kind == tokenEnd {
			return nil, refuse("a ( opens after %s and nothing closes it", one.text)
		}
		if !self.takes(",") && !self.takes(";") {
			return nil, self.unexpected()
		}
		if self.isSign(")") {
			made.parts = append(made.parts, &node{from: self.peek().from, to: self.peek().from})
		}
	}
	made.to = self.tokens[self.at-1].to
	return made, self.complete(made)
}

// One argument. SUMIF's condition is a text in Excel, ">100", and can mean nothing else without its quotes.
func (self *parser) argument(function *function) (*node, error) {
	if one := self.peek(); function.hasCriteria && self.isSign("=", "<>", "<", "<=", ">", ">=") {
		next := self.tokens[self.at+1]
		if next.kind == tokenNumber || next.kind == tokenName || next.kind == tokenQuoted || next.kind == tokenDay {
			self.at += 2
			return &node{value: textValue(one.text + next.text), from: one.from, to: next.to}, nil
		}
	}
	return self.expression()
}

// The first column of the table, which has a cell for every row.
func (self *parser) wholeTable(one *node) *node {
	return &node{kind: nodeRegion, region: &region{columns: []int{0}}, from: one.from, to: one.to}
}

// Checks how many arguments a call has. A function of ranges without any is of the table's one column of numbers.
func (self *parser) complete(made *node) error {
	function := made.function
	if function.name == "rows" && len(made.parts) == 0 {
		if self.sheet == nil {
			return &wantsTable{name: "rows without arguments"}
		}
		made.parts = []*node{self.wholeTable(made)}
	}
	if len(made.parts) == 0 && 0 < function.least && function.all != nil && function.least == 1 {
		if self.sheet == nil {
			return &wantsTable{name: function.name + " without arguments"}
		}
		column, err := self.sheet.onlyNumbers(function.name)
		if err != nil {
			return err
		}
		made.parts = []*node{{kind: nodeRegion, region: &region{columns: []int{column}}, from: made.from, to: made.to}}
	}
	if len(made.parts) < function.least || function.most < len(made.parts) || function.hasCriteria && function.most == anyCount && (len(made.parts)-function.least)%2 != 0 {
		return refuse("%s takes %s, and here it has %d of them", function.name, function.usage, len(made.parts))
	}
	return nil
}

// The one column with numbers of a table, for a function that names none.
func (self *sheet) onlyNumbers(name string) (int, error) {
	if len(self.columns) == 1 {
		return 0, nil
	}
	found := []int{}
	for i := range self.columns {
		if 0 < self.load(i).numberCount {
			found = append(found, i)
		}
	}
	if len(found) == 1 {
		return found[0], nil
	}
	return -1, &problem{text: fmt.Sprintf("%s of which column?", name), listsColumns: true}
}

func (self *sheet) group(name string) (group, error) {
	column, err := self.named(name)
	if err != nil {
		return group{}, err
	}
	if column < 0 {
		if column, err = self.lettered(name); err != nil {
			return group{}, err
		}
	}
	if column < 0 && strings.EqualFold(name, "file") {
		return group{column: -1}, nil
	}
	if column < 0 {
		return group{}, self.unknown(name)
	}
	return group{column: column}, nil
}

func (self *sheet) unknown(name string) error {
	text := fmt.Sprintf("there is no column %q", name)
	if near := nearest(name, self.headers()); near != "" {
		text += ". Nearest: " + ownline.Name(near)
	}
	if len(self.headers()) == 0 {
		text = fmt.Sprintf("there is no column %q, and no header: its first row reads as data. If it is one, say --header", name)
	}
	return &problem{text: text, listsColumns: true}
}

var constantNames = map[string]bool{"pi": true, "e": true, "true": true, "false": true, "today": true}

// A name alone: one that the expression set, a column or a cell, a constant, or a function of the whole table.
func (self *parser) name(one token) (*node, error) {
	made := &node{from: one.from, to: one.to}
	name := strings.ToLower(one.text)
	if self.names[name] && !one.isLetters {
		self.at += 1
		made.operator, made.value = name, value{}
		return made, nil
	}
	if self.sheet != nil {
		if reference, err := self.reference(one); err != nil || reference != nil {
			if err != nil {
				return nil, err
			}
			return self.region(one)
		}
	}
	if constantNames[name] && !one.isLetters && !(name == "e" && self.sheet != nil) {
		self.at += 1
		made.kind, made.function = nodeCall, functionNamed(name)
		self.saysColumn = self.saysColumn || name == "e" || name == "today"
		if name == "e" {
			made.parts = []*node{{value: wholeValue(1), from: one.from, to: one.to}}
		}
		return made, nil
	}
	if function := functionNamed(name); function != nil && function.all != nil && !one.isLetters {
		self.at += 1
		made.kind, made.function = nodeCall, function
		return made, self.complete(made)
	}
	if self.sheet == nil {
		if ending := path.Ext(name); slices.Contains(tableEndings, ending) {
			return nil, refuse("%s is a file, which stands after the expression, as in: ur calc 'sum(price)' %s", one.text, one.text)
		}
		wants := &wantsTable{name: one.text}
		if near, _, _ := strings.Cut(nearestFunction(name), " "); 3 < len(name) && editDistance(name, near) == 1 {
			wants.unknown = unknownFunction(one.text)
		}
		return nil, wants
	}
	if self.inWhere && self.isCompared() && 1 < len(name) {
		// where city = Port Ellery: nothing here is called so, which leaves a text
		for self.at += 1; self.isMoreText(); self.at++ {
			made.to = self.peek().to
		}
		made.value = textValue(self.source(made.from, made.to))
		self.words = append(self.words, made.value.text)
		return made, nil
	}
	if name == "e" {
		return nil, &problem{text: "there is no column E. The number e is EXP(1)", listsColumns: true}
	}
	return nil, self.sheet.unknown(one.text)
}

// A column or a cell that a word names, without what may follow a colon.
type reference struct {
	column int
	row    int
}

// What a word names in the table, nil for nothing. A header's own name comes before a letter.
func (self *parser) reference(one token) (*reference, error) {
	sheet := self.sheet
	if one.isLetters {
		column, err := sheet.lettered(one.text)
		if err != nil || column < 0 {
			return nil, err
		}
		return &reference{column: column, row: one.row}, nil
	}
	column, err := sheet.named(one.text)
	if err != nil {
		return nil, err
	}
	if one.kind == tokenNumber {
		if column < 0 {
			return nil, nil
		}
		return &reference{column: column}, nil
	}
	if one.isHeader && 0 <= column {
		if parts := self.parts(one.text); parts != "" {
			return nil, refuse("%s is a column, and can be %s as well. Write [%s] for the column, and spaces around the sign for the other", one.text, parts, one.text)
		}
	}
	// amount2 is the cell of row 2, as C2 is
	base, row := one.text, one.row
	for 0 < len(base) && '0' <= base[len(base)-1] && base[len(base)-1] <= '9' {
		base = base[:len(base)-1]
	}
	digits := one.text[len(base):]
	if one.kind == tokenName && digits != "" && digits[0] != '0' && base != "" && one.row == 0 {
		row, err = strconv.Atoi(digits)
		if err != nil {
			return nil, refuse("%s is no row of a table", digits)
		}
		other, err := sheet.named(base)
		switch {
		case err != nil:
			return nil, err
		case 0 <= column && 0 <= other:
			return nil, refuse("%s can be the column %s or row %d of the column %s. Write [%s] for the column, [%s]%d for the cell", one.text, sheet.title(column), row, sheet.title(other),
				sheet.title(column), sheet.title(other), row)
		case 0 <= column:
			return &reference{column: column}, nil
		case 0 <= other:
			return &reference{column: other, row: row}, nil
		}
		if column, err = sheet.lettered(base); err != nil || column < 0 {
			return nil, err
		}
		return &reference{column: column, row: row}, nil
	}
	if column < 0 && one.kind != tokenQuoted {
		if column, err = sheet.lettered(one.text); err != nil {
			return nil, err
		}
	}
	if column < 0 {
		return nil, nil
	}
	return &reference{column: column, row: one.row}, nil
}

// The column whose header is a name, but for letter case, -1 for none.
func (self *sheet) exactly(name string) (int, error) {
	at, err := self.named(name)
	if err != nil || at < 0 || !alike(self.columns[at].name, name) {
		return -1, err
	}
	return at, nil
}

// A header with a sign in it, as it reads where each of its parts is a column too, "" where they aren't.
func (self *parser) parts(header string) string {
	const signs = "+-*/%^"
	if !strings.ContainsAny(header, signs) {
		return ""
	}
	parts := strings.FieldsFunc(header, func(c rune) bool { return strings.ContainsRune(signs, c) })
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if at, err := self.sheet.exactly(part); (err != nil || at < 0) && !allDigits(part) {
			return ""
		}
	}
	at := strings.IndexAny(header, signs)
	return strings.TrimSpace(header[:at]) + " " + header[at:at+1] + " " + strings.TrimSpace(header[at+1:])
}

// A column, a cell, or a range from one to the other.
func (self *parser) region(one token) (*node, error) {
	made := &node{kind: nodeRegion, from: one.from, to: one.to}
	if self.sheet == nil {
		if one.kind == tokenQuoted {
			self.at += 1
			made.kind, made.value = nodeValue, textValue(one.text)
			return made, nil
		}
		return nil, &wantsTable{name: one.text}
	}
	first, err := self.reference(one)
	if err != nil {
		return nil, err
	}
	if first == nil {
		if one.kind == tokenQuoted && one.row == 0 {
			// a text that a cell is compared with
			self.at += 1
			made.kind, made.value = nodeValue, textValue(one.text)
			return made, nil
		}
		return nil, self.sheet.unknown(one.text)
	}
	self.at += 1
	made.region = &region{columns: []int{first.column}, first: first.row, last: first.row, isCell: first.row != 0}
	if !self.takes(":") {
		return made, nil
	}
	next := self.peek()
	last := &reference{column: first.column}
	switch {
	case next.kind == tokenNumber && allDigits(next.text):
		if last.row, err = strconv.Atoi(next.text); err != nil || last.row == 0 {
			return nil, refuse("%s is no row of a table", next.text)
		}
	case next.kind == tokenName || next.kind == tokenQuoted || next.kind == tokenBracketed:
		if last, err = self.reference(next); err != nil {
			return nil, err
		}
		if last == nil {
			return nil, self.sheet.unknown(next.text)
		}
	default:
		return nil, refuse("a range ends with a column or a cell, as in C2:C11")
	}
	self.at += 1
	made.to = next.to
	from, to := first.column, last.column
	if to < from {
		from, to = to, from
	}
	columns := []int{}
	for column := from; column <= to; column++ {
		columns = append(columns, column)
	}
	made.region = &region{columns: columns, first: first.row, last: last.row}
	if last.row != 0 && last.row < first.row {
		made.region.first, made.region.last = last.row, first.row
	}
	return made, nil
}

// The nearest of some names to a word, "" where none is near.
func nearest(word string, names []string) string {
	best, found := max(1, min(3, len(word)/2)), ""
	for _, name := range names {
		if distance := editDistance(strings.ToLower(word), strings.ToLower(name)); distance < best || distance == best && found == "" {
			best, found = distance, name
		}
	}
	if found == "" && 2 < len(word) {
		for _, name := range names {
			if strings.HasPrefix(strings.ToLower(name), strings.ToLower(word)) {
				return name
			}
		}
	}
	return found
}

// How many letters have to be put in, taken out, changed or swapped with the next to make one word of the other.
func editDistance(x string, y string) int {
	one, two := []rune(x), []rune(y)
	if 40 < max(len(one), len(two)) {
		return max(len(one), len(two))
	}
	rows := make([][]int, len(one)+1)
	for i := range rows {
		rows[i] = make([]int, len(two)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(one); i++ {
		for j := 1; j <= len(two); j++ {
			cost := 1
			if one[i-1] == two[j-1] {
				cost = 0
			}
			rows[i][j] = min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+cost)
			if 1 < i && 1 < j && one[i-1] == two[j-2] && one[i-2] == two[j-1] {
				rows[i][j] = min(rows[i][j], rows[i-2][j-2]+1)
			}
		}
	}
	return rows[len(one)][len(two)]
}
