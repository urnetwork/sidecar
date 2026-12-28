package filedoc

// formula.go -- a workbook's formula: cut into its pieces, so that its references can be moved in the text as it is
// written, and read into a tree that is calculated (formula_calculate.go).

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const formulaByteCount = 8192

type formulaTokenKind byte

const (
	tokenNumber formulaTokenKind = iota + 1
	tokenText
	tokenError
	// a cell, a range, whole rows or columns
	tokenReference
	// a function's or a defined name
	tokenName
	tokenSign
	tokenSpace
	// a table's column in brackets, a range over sheets, another file: kept, and not calculated
	tokenKept
)

type formulaToken struct {
	kind  formulaTokenKind
	start int
	end   int
	// what a text means, without its quotes, and a name in capitals
	text      string
	number    float64
	reference *formulaReference
}

// A reference with what is fixed in it. Its rows and columns are from 0, and -1 for a whole row's or column's.
type formulaReference struct {
	// the sheet's name, "" for the formula's own, and how that is written, with its !
	sheet    string
	sheetRaw string
	from     formulaCell
	to       formulaCell
	isRange  bool
}

type formulaCell struct {
	row, column            int
	isRowFixed, isColFixed bool
}

func (self formulaCell) name() string {
	name := ""
	if self.column >= 0 {
		if self.isColFixed {
			name += "$"
		}
		name += ColumnName(self.column)
	}
	if self.row >= 0 {
		if self.isRowFixed {
			name += "$"
		}
		name += formatInt(self.row + 1)
	}
	return name
}

func (self *formulaReference) String() string {
	if !self.isRange {
		return self.sheetRaw + self.from.name()
	}
	return self.sheetRaw + self.from.name() + ":" + self.to.name()
}

// A cell, a column ("$A") or a row ("3") at the start of text, and how long it is.
func lexCell(text string) (formulaCell, int) {
	none := formulaCell{row: -1, column: -1}
	cell := none
	i := 0
	isFixed := strings.HasPrefix(text, "$")
	if isFixed {
		i = 1
	}
	start := i
	column := 0
	for i < len(text) && i-start < 4 && (text[i]|0x20) >= 'a' && (text[i]|0x20) <= 'z' {
		column = column*26 + int(text[i]|0x20-'a') + 1
		i += 1
	}
	if i > start {
		if i-start > 3 || column > gridColumnMost {
			return none, 0
		}
		cell.column, cell.isColFixed = column-1, isFixed
		isFixed = i < len(text) && text[i] == '$'
		if isFixed {
			i += 1
		}
	}
	start = i
	row := 0
	for i < len(text) && i-start < 8 && text[i] >= '0' && text[i] <= '9' {
		row = row*10 + int(text[i]-'0')
		i += 1
	}
	if i > start {
		if row < 1 || row > gridRowMost {
			return none, 0
		}
		cell.row, cell.isRowFixed = row-1, isFixed
	} else if isFixed {
		return none, 0
	}
	return cell, i
}

func isNameLetter(r rune) bool {
	return r == '_' || r == '.' || r == '\\' || r == '?' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func nameLength(text string) int {
	i := 0
	for i < len(text) {
		r, size := utf8.DecodeRuneInString(text[i:])
		if !isNameLetter(r) {
			break
		}
		i += size
	}
	return i
}

// Where the bracket that opens at at closes, -1 for nowhere.
func bracketEnd(text string, at int) int {
	depth := 0
	for i := at; i < len(text); i += 1 {
		if text[i] == '[' {
			depth += 1
		} else if text[i] == ']' {
			if depth -= 1; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

var formulaErrors = []string{"#NULL!", "#DIV/0!", "#VALUE!", "#REF!", "#NAME?", "#NUM!", "#N/A", "#GETTING_DATA", "#SPILL!", "#CALC!"}

// The pieces of a formula, without its =. False for a text that isn't one.
func lexFormula(text string) ([]formulaToken, bool) {
	if len(text) > formulaByteCount {
		return nil, false
	}
	tokens := []formulaToken{}
	for i := 0; i < len(text); {
		start := i
		add := func(token formulaToken) {
			token.start, token.end = start, i
			tokens = append(tokens, token)
		}
		c := text[i]
		switch {
		case strings.IndexByte(" \n\r\t", c) >= 0:
			for i < len(text) && strings.IndexByte(" \n\r\t", text[i]) >= 0 {
				i += 1
			}
			add(formulaToken{kind: tokenSpace})
			continue
		case c == '"':
			end, value, ok := quotedCell(text, i)
			if !ok {
				return nil, false
			}
			i = end
			add(formulaToken{kind: tokenText, text: value})
			continue
		case c == '#':
			for _, one := range formulaErrors {
				if len(text)-i >= len(one) && strings.EqualFold(text[i:i+len(one)], one) {
					i += len(one)
					add(formulaToken{kind: tokenError, text: one})
					break
				}
			}
			if i == start {
				// the sign of a range that spills
				i += 1
				add(formulaToken{kind: tokenKept})
			}
			continue
		case '0' <= c && c <= '9' || c == '.' && i+1 < len(text) && '0' <= text[i+1] && text[i+1] <= '9':
			if reference, size := lexReference(text[i:]); size > 0 {
				// rows, 1:3
				i += size
				add(formulaToken{kind: tokenReference, reference: reference})
				continue
			}
			for i < len(text) && ('0' <= text[i] && text[i] <= '9' || text[i] == '.') {
				i += 1
			}
			if i < len(text) && text[i]|0x20 == 'e' {
				next := i + 1
				if next < len(text) && (text[next] == '+' || text[next] == '-') {
					next += 1
				}
				if next < len(text) && '0' <= text[next] && text[next] <= '9' {
					for i = next; i < len(text) && '0' <= text[i] && text[i] <= '9'; {
						i += 1
					}
				}
			}
			number, err := strconv.ParseFloat(text[start:i], 64)
			if err != nil {
				return nil, false
			}
			add(formulaToken{kind: tokenNumber, number: number})
			continue
		case c == '[':
			// another file, or a table's part
			if i = bracketEnd(text, i); i < 0 {
				return nil, false
			}
			if count := nameLength(text[i:]); count > 0 && strings.HasPrefix(text[i+count:], "!") {
				i += count + 1
				i += referenceLength(text[i:])
			}
			add(formulaToken{kind: tokenKept})
			continue
		}
		sheet, sheetRaw := "", ""
		isKept := false
		if c == '\'' {
			end := i + 1
			name := strings.Builder{}
			for {
				at := strings.IndexByte(text[end:], '\'')
				if at < 0 {
					return nil, false
				}
				name.WriteString(text[end : end+at])
				end += at + 1
				if !strings.HasPrefix(text[end:], "'") {
					break
				}
				name.WriteByte('\'')
				end += 1
			}
			if !strings.HasPrefix(text[end:], "!") {
				return nil, false
			}
			i = end + 1
			sheet, sheetRaw = name.String(), text[start:i]
			isKept = strings.ContainsAny(sheet, "[]:")
		} else if count := nameLength(text[i:]); count > 0 && strings.HasPrefix(text[i+count:], "!") {
			i += count + 1
			sheet, sheetRaw = text[start:i-1], text[start:i]
		} else if count > 0 && strings.HasPrefix(text[i+count:], ":") {
			// Sheet1:Sheet3!A1
			if second := nameLength(text[i+count+1:]); second > 0 && strings.HasPrefix(text[i+count+1+second:], "!") {
				i += count + second + 2
				isKept = true
			}
		}
		if isKept {
			i += referenceLength(text[i:])
			add(formulaToken{kind: tokenKept})
			continue
		}
		if reference, size := lexReference(text[i:]); size > 0 {
			i += size
			reference.sheet, reference.sheetRaw = sheet, sheetRaw
			add(formulaToken{kind: tokenReference, reference: reference})
			continue
		}
		if sheetRaw != "" && strings.HasPrefix(text[i:], "#REF!") {
			i += len("#REF!")
			add(formulaToken{kind: tokenError, text: "#REF!"})
			continue
		}
		if count := nameLength(text[i:]); count > 0 {
			i += count
			if strings.HasPrefix(text[i:], "[") {
				// a table's column
				if i = bracketEnd(text, i); i < 0 {
					return nil, false
				}
				add(formulaToken{kind: tokenKept})
				continue
			}
			if sheetRaw != "" {
				// a name that only that sheet has
				add(formulaToken{kind: tokenKept})
				continue
			}
			name := strings.ToUpper(text[start:i])
			name = strings.TrimPrefix(strings.TrimPrefix(name, "_XLFN."), "_XLWS.")
			add(formulaToken{kind: tokenName, text: name})
			continue
		}
		if sheetRaw != "" || strings.IndexByte("+-*/^&=<>%(),;{}:@", c) < 0 {
			return nil, false
		}
		i += 1
		if i < len(text) && (text[start:i+1] == "<=" || text[start:i+1] == ">=" || text[start:i+1] == "<>") {
			i += 1
		}
		add(formulaToken{kind: tokenSign, text: text[start:i]})
	}
	return tokens, true
}

// A1, A1:B2, A:B or 1:2 at the start of text. A name that only begins like a cell isn't one.
func lexReference(text string) (*formulaReference, int) {
	from, size := lexCell(text)
	if size == 0 {
		return nil, 0
	}
	ends := func(at int) bool {
		if at >= len(text) {
			return true
		}
		r, _ := utf8.DecodeRuneInString(text[at:])
		return !isNameLetter(r) && r != '(' && r != '[' && r != '!' && r != '$'
	}
	if strings.HasPrefix(text[size:], ":") {
		to, toSize := lexCell(text[size+1:])
		if toSize > 0 && (from.row < 0) == (to.row < 0) && (from.column < 0) == (to.column < 0) && ends(size+1+toSize) {
			if from.row > to.row {
				from.row, to.row = to.row, from.row
				from.isRowFixed, to.isRowFixed = to.isRowFixed, from.isRowFixed
			}
			if from.column > to.column {
				from.column, to.column = to.column, from.column
				from.isColFixed, to.isColFixed = to.isColFixed, from.isColFixed
			}
			return &formulaReference{from: from, to: to, isRange: true}, size + 1 + toSize
		}
	}
	if from.row < 0 || from.column < 0 || !ends(size) {
		return nil, 0
	}
	return &formulaReference{from: from, to: from}, size
}

func referenceLength(text string) int {
	if _, size := lexReference(text); size > 0 {
		return size
	}
	return nameLength(text)
}

// The formula with each reference as change gives it, "" for one that it leaves. All else is as it was written. False for
// a text that can't be read.
func rewriteFormula(text string, change func(reference *formulaReference) string) (string, bool) {
	tokens, ok := lexFormula(text)
	if !ok {
		return "", false
	}
	splices := []splice{}
	for _, token := range tokens {
		if token.kind == tokenReference {
			if written := change(token.reference); written != "" && written != text[token.start:token.end] {
				splices = append(splices, splice{start: token.start, end: token.end, text: written})
			}
		}
	}
	if len(splices) == 0 {
		return text, true
	}
	return string(applySplices([]byte(text), splices)), true
}

// The formula as it stands rows and columns further on: what isn't fixed goes with it.
func movedFormula(text string, rows int, columns int) (string, bool) {
	return rewriteFormula(text, func(reference *formulaReference) string {
		moved := *reference
		for _, cell := range []*formulaCell{&moved.from, &moved.to} {
			if cell.row >= 0 && !cell.isRowFixed {
				if cell.row += rows; cell.row < 0 || cell.row >= gridRowMost {
					return "#REF!"
				}
			}
			if cell.column >= 0 && !cell.isColFixed {
				if cell.column += columns; cell.column < 0 || cell.column >= gridColumnMost {
					return "#REF!"
				}
			}
		}
		return moved.String()
	})
}

// Rows or columns put into a sheet or taken out of it.
type gridShift struct {
	isColumns bool
	// the first new one, or the first that goes
	at    int
	count int
	isOut bool
}

func (self gridShift) most() int {
	if self.isColumns {
		return gridColumnMost
	}
	return gridRowMost
}

// Where a row or a column stands after. False for one that is gone.
func (self gridShift) place(at int) (int, bool) {
	switch {
	case at < self.at:
		return at, true
	case !self.isOut:
		return at + self.count, at+self.count < self.most()
	case at < self.at+self.count:
		return at, false
	}
	return at - self.count, true
}

// Where from up to to, both in it, stand after. False where nothing is left of them.
func (self gridShift) span(from int, to int) (int, int, bool) {
	if self.isOut {
		if from >= self.at && to < self.at+self.count {
			return 0, 0, false
		}
		if from >= self.at {
			from = max(from-self.count, self.at)
		}
		if to >= self.at {
			to = max(to-self.count, self.at-1)
		}
		return from, to, true
	}
	if from >= self.at {
		from += self.count
	}
	if to >= self.at {
		to += self.count
	}
	return from, min(to, self.most()-1), from < self.most()
}

// The reference as it is written after, #REF! for one whose cells are gone.
func (self gridShift) moved(reference *formulaReference) string {
	moved := *reference
	ok := true
	if self.isColumns && moved.from.column >= 0 {
		moved.from.column, moved.to.column, ok = self.span(moved.from.column, moved.to.column)
	} else if !self.isColumns && moved.from.row >= 0 {
		moved.from.row, moved.to.row, ok = self.span(moved.from.row, moved.to.row)
	}
	if !ok {
		return "#REF!"
	}
	return moved.String()
}

// How a sheet's name is written before a reference, with its !.
func sheetPrefix(name string) string {
	first, _ := utf8.DecodeRuneInString(name)
	isPlain := name != "" && nameLength(name) == len(name) && !unicode.IsDigit(first) && !strings.ContainsAny(name, `.\?`)
	// R1C1 and A1 are cells
	if isPlain && !strings.ContainsAny(name, "0123456789") && !strings.EqualFold(name, "r") && !strings.EqualFold(name, "c") {
		return name + "!"
	}
	if isPlain && len(strings.TrimRight(name, "0123456789")) > 3 {
		return name + "!"
	}
	return "'" + strings.ReplaceAll(name, "'", "''") + "'!"
}

type formulaNodeKind byte

const (
	nodeValue formulaNodeKind = iota + 1
	nodeReference
	nodeCall
	nodeMinus
	nodeBinary
	nodePercent
	nodeArray
	// an argument that is left out
	nodeMissing
	// what can't be calculated here
	nodeKept
)

type formulaNode struct {
	kind      formulaNodeKind
	value     cellValue
	reference *formulaReference
	// a sign, or a function's name
	name string
	args []*formulaNode
	// of an array, how many values a row has
	width int
}

type formulaParser struct {
	tokens []formulaToken
	at     int
	depth  int
	names  func(name string) *formulaNode
}

const formulaDepth = 100

// The tree of a formula. names gives the tree of a defined name, nil for none.
func parseFormula(text string, names func(name string) *formulaNode) (*formulaNode, bool) {
	tokens, ok := lexFormula(text)
	if !ok {
		return nil, false
	}
	parser := &formulaParser{names: names}
	for _, token := range tokens {
		if token.kind != tokenSpace {
			parser.tokens = append(parser.tokens, token)
		}
	}
	node := parser.expression(0)
	if node == nil || parser.at < len(parser.tokens) {
		return nil, false
	}
	return node, true
}

func (self *formulaParser) sign() string {
	if self.at < len(self.tokens) && self.tokens[self.at].kind == tokenSign {
		return self.tokens[self.at].text
	}
	return ""
}

func binaryStrength(sign string) int {
	switch sign {
	case "=", "<>", "<", ">", "<=", ">=":
		return 1
	case "&":
		return 2
	case "+", "-":
		return 3
	case "*", "/":
		return 4
	case "^":
		return 5
	}
	return 0
}

func (self *formulaParser) expression(least int) *formulaNode {
	if self.depth += 1; self.depth > formulaDepth {
		return nil
	}
	defer func() { self.depth -= 1 }()
	left := self.unary()
	for left != nil {
		sign := self.sign()
		strength := binaryStrength(sign)
		if strength == 0 || strength <= least {
			break
		}
		self.at += 1
		right := self.expression(strength)
		if right == nil {
			return nil
		}
		left = &formulaNode{kind: nodeBinary, name: sign, args: []*formulaNode{left, right}}
	}
	return left
}

// -2^2 is 4 in a workbook: the sign binds closer.
func (self *formulaParser) unary() *formulaNode {
	if sign := self.sign(); sign == "-" || sign == "+" || sign == "@" {
		if self.depth += 1; self.depth > formulaDepth {
			return nil
		}
		defer func() { self.depth -= 1 }()
		self.at += 1
		held := self.unary()
		if held == nil || sign != "-" {
			return held
		}
		return &formulaNode{kind: nodeMinus, args: []*formulaNode{held}}
	}
	held := self.atom()
	for held != nil && self.sign() == "%" {
		self.at += 1
		held = &formulaNode{kind: nodePercent, args: []*formulaNode{held}}
	}
	for held != nil && self.at < len(self.tokens) {
		if self.tokens[self.at].kind == tokenKept {
			// A1#, what a formula spills
			self.at += 1
			held = &formulaNode{kind: nodeKept}
		} else if self.sign() == ":" {
			// a range between two results
			self.at += 1
			if self.atom() == nil {
				return nil
			}
			held = &formulaNode{kind: nodeKept}
		} else {
			break
		}
	}
	return held
}

func (self *formulaParser) atom() *formulaNode {
	if self.at >= len(self.tokens) {
		return nil
	}
	token := self.tokens[self.at]
	self.at += 1
	switch token.kind {
	case tokenNumber:
		return &formulaNode{kind: nodeValue, value: numberValue(token.number)}
	case tokenText:
		return &formulaNode{kind: nodeValue, value: textValue(token.text)}
	case tokenError:
		return &formulaNode{kind: nodeValue, value: errorValue(token.text)}
	case tokenReference:
		return &formulaNode{kind: nodeReference, reference: token.reference}
	case tokenKept:
		return &formulaNode{kind: nodeKept}
	case tokenName:
		if self.sign() == "(" {
			self.at += 1
			return self.call(token.text)
		}
		if token.text == "TRUE" || token.text == "FALSE" {
			return &formulaNode{kind: nodeValue, value: boolValue(token.text == "TRUE")}
		}
		if self.names != nil {
			if held := self.names(token.text); held != nil {
				return held
			}
		}
		return &formulaNode{kind: nodeValue, value: errorValue("#NAME?")}
	}
	switch token.text {
	case "(":
		held := self.expression(0)
		if held == nil {
			return nil
		}
		if self.sign() == "," {
			// several ranges as one
			for self.sign() == "," {
				self.at += 1
				if self.expression(0) == nil {
					return nil
				}
			}
			held = &formulaNode{kind: nodeKept}
		}
		if self.sign() != ")" {
			return nil
		}
		self.at += 1
		return held
	case "{":
		return self.array()
	}
	return nil
}

func (self *formulaParser) call(name string) *formulaNode {
	node := &formulaNode{kind: nodeCall, name: name}
	if self.sign() == ")" {
		self.at += 1
		return node
	}
	for {
		if sign := self.sign(); sign == "," || sign == ")" {
			node.args = append(node.args, &formulaNode{kind: nodeMissing})
		} else {
			held := self.expression(0)
			if held == nil {
				return nil
			}
			node.args = append(node.args, held)
		}
		sign := self.sign()
		self.at += 1
		if sign == ")" {
			return node
		}
		if sign != "," || len(node.args) > 255 {
			return nil
		}
	}
}

func (self *formulaParser) array() *formulaNode {
	node := &formulaNode{kind: nodeArray}
	width := 0
	for {
		held := self.unary()
		if held != nil && held.kind == nodeMinus && held.args[0].kind == nodeValue && held.args[0].value.kind == valueNumber {
			held = &formulaNode{kind: nodeValue, value: numberValue(-held.args[0].value.number)}
		}
		if held == nil || held.kind != nodeValue {
			return nil
		}
		node.args = append(node.args, held)
		width += 1
		sign := self.sign()
		self.at += 1
		if sign == "," {
			continue
		}
		if node.width == 0 {
			node.width = width
		}
		if width != node.width || sign != ";" && sign != "}" {
			return nil
		}
		width = 0
		if sign == "}" {
			return node
		}
	}
}

// Gives each the ranges that the tree reads.
func (self *formulaNode) references(each func(reference *formulaReference)) {
	if self.kind == nodeReference {
		each(self.reference)
	}
	for _, one := range self.args {
		one.references(each)
	}
}

// How many pieces the tree has.
func (self *formulaNode) count() int {
	count := 1
	for _, one := range self.args {
		count += one.count()
	}
	return count
}

// Whether the tree has a part that can't be calculated here.
func (self *formulaNode) isKept() bool {
	if self.kind == nodeKept || self.kind == nodeCall && !isFormulaFunction(self.name) {
		return true
	}
	for _, one := range self.args {
		if one.isKept() {
			return true
		}
	}
	return false
}
