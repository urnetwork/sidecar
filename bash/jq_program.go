package bash

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/itchyny/gojq"
)

// A jq program on its way to gojq. gojq keeps an object's names in order of the alphabet and has words of its own for
// what goes wrong, so each step that asks for either goes through a function of ours, which stand before the program.
type jqProgram struct {
	source string
	tokens []jqToken
	// How far the tokens are read, as the tree is walked in their order.
	at int
	// Functions, each as name/count, and variables that are known where the walk is.
	functions, variables []string
	mistakes             []string
	// Numbers that are written otherwise than gojq would write them again, by the names of variables that hold them.
	numbers map[string]json.Number
}

type jqToken struct {
	kind, text string
	from, to   int
}

// Cuts a program into its parts, as far as a message needs them.
func jqTokens(text string) []jqToken {
	tokens := []jqToken{}
	// what each open string's inside waits for: the bracket that ends it
	depths := []int{}
	inString, depth := false, 0
	isName := func(c byte, first bool) bool { return isAwkName(c, first) }
	add := func(kind string, from int, to int) int {
		tokens = append(tokens, jqToken{kind: kind, text: text[from:to], from: from, to: to})
		return to
	}
	for at := 0; at < len(text); {
		c, start := text[at], at
		if inString {
			switch {
			case c == '"':
				inString = false
				at = add("QQSTRING_END", at, at+1)
			case strings.HasPrefix(text[at:], `\(`):
				inString = false
				depths = append(depths, depth)
				depth += 1
				at = add("QQSTRING_INTERP_START", at, at+2)
			default:
				for at < len(text) && text[at] != '"' && !strings.HasPrefix(text[at:], `\(`) {
					if text[at] == '\\' {
						at += 1
					}
					at += 1
				}
				at = add("QQSTRING_TEXT", start, min(at, len(text)))
			}
			continue
		}
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			for at < len(text) && strings.IndexByte(" \t\n\r", text[at]) >= 0 {
				at += 1
			}
			add("", start, at)
		case c == '#':
			for at < len(text) && text[at] != '\n' {
				at += 1
			}
			add("", start, at)
		case c == '"':
			inString = true
			at = add("QQSTRING_START", at, at+1)
		case c == '.' && at+1 < len(text) && isName(text[at+1], true):
			for at += 1; at < len(text) && isName(text[at], false); at++ {
			}
			add("FIELD", start, at)
		case '0' <= c && c <= '9' || c == '.' && at+1 < len(text) && '0' <= text[at+1] && text[at+1] <= '9':
			at = add("LITERAL", at, at+awkNumberSize(text[at:]))
		case c == '$' && at+1 < len(text) && isName(text[at+1], true), c == '@' && at+1 < len(text) && isName(text[at+1], false), isName(c, true):
			for at += 1; at < len(text) && (isName(text[at], false) || strings.HasPrefix(text[at:], "::") && at+2 < len(text) && isName(text[at+2], true)); at++ {
				if text[at] == ':' {
					at += 1
				}
			}
			kind := "IDENT"
			switch {
			case c == '$':
				kind = "BINDING"
			case c == '@':
				kind = "FORMAT"
			case slices.Contains(jqKeywords, text[start:at]):
				kind = text[start:at]
			}
			add(kind, start, at)
		default:
			size := 1
			for _, sign := range []string{"?//=", "?//", "//=", "..", "//", "==", "!=", "<=", ">=", "|=", "+=", "-=", "*=", "/=", "%="} {
				if strings.HasPrefix(text[at:], sign) {
					size = len(sign)
					break
				}
			}
			kind := "'" + text[at:at+size] + "'"
			switch {
			case strings.IndexByte("([{", c) >= 0:
				depth += 1
			case strings.IndexByte(")]}", c) >= 0:
				if depth -= 1; depth < 0 {
					kind, depth = "INVALID_CHARACTER", 0
				} else if last := len(depths) - 1; c == ')' && 0 <= last && depths[last] == depth {
					depths, inString = depths[:last], true
				}
			case size == 1 && strings.IndexByte(".|,;:=<>+-*/%$?", c) < 0:
				_, width := utf8.DecodeRuneInString(text[at:])
				kind, size = "INVALID_CHARACTER", width
			}
			at = add(kind, at, at+size)
		}
	}
	return tokens
}

var jqKeywords = []string{"def", "as", "if", "then", "elif", "else", "end", "reduce", "foreach", "try", "catch", "label", "import", "include", "and", "or", "__loc__", "break"}

// Where a place of the program is, as jq says it under a message: the line, up to the place in blanks.
func (self *jqProgram) where(at int) string {
	start := strings.LastIndexByte(self.source[:at], '\n') + 1
	line, _, _ := strings.Cut(self.source[start:], "\n")
	return fmt.Sprintf("at <top-level>, line %d:\n%s%s", strings.Count(self.source[:start], "\n")+1, line, strings.Repeat(" ", at-start))
}

func (self *jqProgram) mistake(at int, format string, values ...any) {
	self.mistakes = append(self.mistakes, "jq: error: "+fmt.Sprintf(format, values...)+" "+self.where(at)+"\n")
}

// What jq says of a program that can't be read.
func (self *jqProgram) syntax(err error) {
	parse := (*gojq.ParseError)(nil)
	parts := slices.DeleteFunc(slices.Clone(self.tokens), func(token jqToken) bool { return token.kind == "" })
	if escape := (*jsonMistake)(nil); errors.As(err, &parse) && strings.HasPrefix(parse.Error(), "invalid escape sequence") {
		for _, part := range parts {
			quoted := `"` + part.text + `"`
			if part.kind != "QQSTRING_TEXT" {
				continue
			}
			if _, escapeErr := newJsonOrder().parse(quoted, int64(len(quoted)+1)); errors.As(escapeErr, &escape) {
				self.mistake(part.from, "%s", escapeErr)
				return
			}
		}
	}
	// the part that is wrong, or none at the end of the program
	wrong := len(parts)
	if errors.As(err, &parse) && parse.Token != "" && parse.Error() != "unterminated string literal" {
		for i, part := range parts {
			if parse.Offset-len(parse.Token) <= part.from {
				wrong = i
				break
			}
		}
	}
	if last := len(parts) - 1; wrong == last && parts[last].kind == "'$'" {
		wrong = len(parts)
	}
	for i, part := range parts {
		if part.kind == "INVALID_CHARACTER" && i < wrong {
			wrong = i
			break
		}
	}
	unexpected, at := "end of file", 0
	if wrong < len(parts) {
		unexpected, at = parts[wrong].kind, parts[wrong].from
	} else if 0 < len(self.tokens) {
		at = self.tokens[len(self.tokens)-1].from
	}
	kind := func(back int) string {
		if back <= wrong {
			return parts[wrong-back].kind
		}
		return ""
	}
	open := []string{}
	for _, part := range parts[:wrong] {
		switch part.kind {
		case "'('", "'['", "'{'", "if", "QQSTRING_INTERP_START":
			open = append(open, part.kind)
		case "')'", "']'", "'}'", "end":
			if 0 < len(open) {
				open = open[:len(open)-1]
			}
		}
	}
	inner := ""
	if 0 < len(open) {
		inner = open[len(open)-1]
	}
	// what stands before is whole by itself
	isWhole := wrong == 0 || slices.Contains([]string{"IDENT", "FIELD", "LITERAL", "BINDING", "FORMAT", "QQSTRING_END", "')'", "']'", "'}'", "'.'", "'..'", "'?'", "end"}, kind(1))
	expected := ""
	switch {
	case kind(1) == "QQSTRING_START", kind(1) == "QQSTRING_TEXT":
		expected = "QQSTRING_TEXT or QQSTRING_INTERP_START or QQSTRING_END"
	case kind(1) == "'.'" && wrong == len(parts) && 1 < wrong && slices.Contains([]string{"IDENT", "FIELD", "LITERAL", "BINDING", "QQSTRING_END", "')'", "']'", "'}'", "'?'", "'.'", "'..'"}, kind(2)):
		expected = "FORMAT or QQSTRING_START or '['"
	case kind(1) == "as":
		expected = "BINDING or '[' or '{'"
	case wrong == len(parts) && kind(1) == "'$'":
		expected = "'$'"
	case kind(1) == "break":
		expected = "BINDING"
	case kind(1) == "IDENT" && kind(2) == "def":
		expected = "'(' or ':'"
	case kind(1) == "BINDING" && kind(2) == "label":
		expected = "'|'"
	case kind(1) == "BINDING" && kind(2) == "as":
		if expected = "'|'"; slices.ContainsFunc(parts[:wrong], func(part jqToken) bool { return part.kind == "reduce" || part.kind == "foreach" }) {
			expected = "'('"
		}
	case inner == "'['" && kind(1) == "BINDING" && slices.ContainsFunc(parts[:wrong], func(part jqToken) bool { return part.kind == "as" }):
		expected = "',' or ']'"
	case inner == "'{'" && isWhole:
		expected = "'}'"
	case wrong < len(parts) && inner == "" && isWhole:
		expected = "end of file"
	}
	if expected != "" {
		expected = ", expecting " + expected
	}
	self.mistake(at, "syntax error, unexpected %s%s (Unix shell quoting issues?)", unexpected, expected)
	if wrong == len(parts) && slices.Contains(open, "if") && slices.ContainsFunc(parts, func(part jqToken) bool { return part.kind == "then" }) && isWhole {
		for _, part := range parts {
			if part.kind == "if" {
				self.mistake(part.from, "Possibly unterminated 'if' statement")
				break
			}
		}
	}
	if kind(1) == "break" {
		self.mistake(parts[wrong-1].from, "break requires a label to break to")
	}
}

// Passes on to the next part of a kind with a text, and answers where that is.
func (self *jqProgram) find(kind string, text string) int {
	for i := self.at; i < len(self.tokens); i++ {
		if self.tokens[i].kind == kind && self.tokens[i].text == text {
			self.at = i + 1
			return self.tokens[i].from
		}
	}
	return 0
}

// The functions that gojq has, and those that stand before every program.
var jqBuiltins = sync.OnceValue(func() []string {
	names := []string{"empty/0", "error/0", "error/1", "not/0", "path/1", "input/0", "inputs/0", "input_filename/0", "input_line_number/0", "debug/0", "debug/1", "stderr/0", "env/0", "halt/0", "halt_error/0",
		"halt_error/1", "builtins/0", "modulemeta/0", "keys_unsorted/0", "get_search_list/0"}
	query, _ := gojq.Parse("builtins[]")
	for results := query.Run(nil); ; {
		value, ok := results.Next()
		if !ok {
			break
		}
		if name, isText := value.(string); isText {
			names = append(names, name)
		}
	}
	functions, _ := gojq.Parse(jqFunctions + jqMathFunctions() + ".")
	for _, one := range functions.FuncDefs {
		names = append(names, fmt.Sprintf("%s/%d", one.Name, len(one.Args)))
	}
	return names
})

// A step of the program that is written as text again. Each is in brackets of its own.
func (self *jqProgram) query(query *gojq.Query) string {
	if query == nil {
		return "."
	}
	out := strings.Builder{}
	functions, variables := len(self.functions), len(self.variables)
	defer func() { self.functions, self.variables = self.functions[:functions], self.variables[:variables] }()
	out.WriteByte('(')
	for _, one := range query.FuncDefs {
		self.function(&out, one)
	}
	switch {
	case query.Term != nil:
		out.WriteString(self.term(query.Term))
	case 0 < len(query.Patterns):
		out.WriteString(self.query(query.Left) + " as " + self.patterns(query.Patterns) + " | " + self.query(query.Right))
	default:
		out.WriteString(self.operation(query))
	}
	out.WriteByte(')')
	return out.String()
}

func (self *jqProgram) function(out *strings.Builder, one *gojq.FuncDef) {
	self.functions = append(self.functions, fmt.Sprintf("%s/%d", one.Name, len(one.Args)))
	functions, variables := len(self.functions), len(self.variables)
	for _, arg := range one.Args {
		if name, ok := strings.CutPrefix(arg, "$"); ok {
			self.variables = append(self.variables, arg)
			arg = name
		}
		self.functions = append(self.functions, arg+"/0")
	}
	out.WriteString("def " + one.Name)
	if 0 < len(one.Args) {
		out.WriteString("(" + strings.Join(one.Args, "; ") + ")")
	}
	self.find("IDENT", one.Name)
	out.WriteString(": " + self.query(one.Body) + "; ")
	self.functions, self.variables = self.functions[:functions], self.variables[:variables]
}

// The names that patterns give values, as they are written.
func (self *jqProgram) patterns(patterns []*gojq.Pattern) string {
	texts := []string{}
	for _, one := range patterns {
		texts = append(texts, self.pattern(one))
	}
	return strings.Join(texts, " ?// ")
}

func (self *jqProgram) pattern(one *gojq.Pattern) string {
	switch {
	case one.Name != "":
		self.variables = append(self.variables, one.Name)
		self.find("BINDING", one.Name)
		return one.Name
	case one.Array != nil:
		texts := []string{}
		for _, inner := range one.Array {
			texts = append(texts, self.pattern(inner))
		}
		return "[" + strings.Join(texts, ", ") + "]"
	}
	texts := []string{}
	for _, inner := range one.Object {
		text := inner.Key
		switch {
		case inner.KeyString != nil:
			text = self.text(inner.KeyString)
		case inner.KeyQuery != nil:
			text = "(" + self.query(inner.KeyQuery) + ")"
		case strings.HasPrefix(text, "$"):
			self.variables = append(self.variables, text)
			self.find("BINDING", text)
		}
		if inner.Val != nil {
			text += ": " + self.pattern(inner.Val)
		}
		texts = append(texts, text)
	}
	return "{" + strings.Join(texts, ", ") + "}"
}

// A number of the program, which prints as it is written.
func (self *jqProgram) number(text string) string {
	value, err := strconv.ParseFloat(text, 64)
	isMinusZero := value == 0 && strings.HasPrefix(text, "-")
	if err == nil && doubleText(value) == canonicalNumber(text) && !isMinusZero || !json.Valid([]byte(text)) {
		return "(" + text + ")"
	}
	name := fmt.Sprintf("$__n%d", len(self.numbers))
	if self.numbers == nil {
		self.numbers = map[string]json.Number{}
	}
	self.numbers[name] = json.Number(text)
	return name
}

// Whether a step leads to one place alone, as .a.b[0] does.
func isJqPlace(query *gojq.Query) bool {
	term := query.Term
	if term == nil || len(query.FuncDefs) != 0 {
		return false
	}
	switch term.Type {
	case gojq.TermTypeIdentity:
	case gojq.TermTypeIndex:
		if term.Index.IsSlice {
			return false
		}
	case gojq.TermTypeQuery:
		if !isJqPlace(term.Query) {
			return false
		}
	default:
		return false
	}
	return !slices.ContainsFunc(term.SuffixList, func(step *gojq.Suffix) bool {
		return step.Iter || step.Optional || step.Index != nil && step.Index.IsSlice
	})
}

func (self *jqProgram) operation(query *gojq.Query) string {
	left := self.query(query.Left)
	right := self.query(query.Right)
	if isJqPlace(query.Left) {
		// one place is set by a function of ours, which keeps the order of names
		switch query.Op {
		case gojq.OpAssign:
			return right + " as $__y | path(" + left + ") as $__p | __put($__p; $__y)"
		case gojq.OpModify:
			return "path(" + left + ") as $__p | [label $__f | getpath($__p) | " + right + " | ., break $__f] as $__y | if $__y == [] then delpaths([$__p]) else __put($__p; $__y[0]) end"
		case gojq.OpUpdateAlt:
			return right + " as $__y | path(" + left + ") as $__p | __put($__p; getpath($__p) // $__y)"
		}
	}
	names := map[gojq.Operator]string{gojq.OpAdd: "__plus", gojq.OpSub: "__minus", gojq.OpMul: "__times", gojq.OpDiv: "__over", gojq.OpMod: "__rest",
		gojq.OpUpdateAdd: "__plus", gojq.OpUpdateSub: "__minus", gojq.OpUpdateMul: "__times", gojq.OpUpdateDiv: "__over", gojq.OpUpdateMod: "__rest"}
	switch query.Op {
	case gojq.OpAdd, gojq.OpSub, gojq.OpMul, gojq.OpDiv, gojq.OpMod:
		// the right side goes round first
		return right + " as $__y | " + left + " as $__x | " + names[query.Op] + "($__x; $__y)"
	case gojq.OpUpdateAdd, gojq.OpUpdateSub, gojq.OpUpdateMul, gojq.OpUpdateDiv, gojq.OpUpdateMod:
		if isJqPlace(query.Left) {
			return right + " as $__y | path(" + left + ") as $__p | getpath($__p) as $__x | __put($__p; " + names[query.Op] + "($__x; $__y))"
		}
		return right + " as $__y | " + left + " |= (. as $__x | " + names[query.Op] + "($__x; $__y))"
	}
	return left + " " + query.Op.String() + " " + right
}

// Whether a step is a plain value, which is the same wherever it stands.
func isJqConstant(query *gojq.Query) bool {
	return query.Term != nil && len(query.FuncDefs) == 0 && len(query.Term.SuffixList) == 0 &&
		(query.Term.Type == gojq.TermTypeNumber || query.Term.Type == gojq.TermTypeString && query.Term.Str.Queries == nil && query.Term.Str.Format == "")
}

func (self *jqProgram) term(term *gojq.Term) string {
	out, steps := "", term.SuffixList
	switch term.Type {
	case gojq.TermTypeIdentity:
		out = "."
	case gojq.TermTypeRecurse:
		out = "recurse"
	case gojq.TermTypeNull:
		out = "null"
	case gojq.TermTypeTrue:
		out = "true"
	case gojq.TermTypeFalse:
		out = "false"
	case gojq.TermTypeIndex:
		out, steps = ".", append([]*gojq.Suffix{{Index: term.Index}}, steps...)
	case gojq.TermTypeFunc:
		out = self.call(term.Func)
	case gojq.TermTypeObject:
		out = self.object(term.Object)
	case gojq.TermTypeArray:
		if out = "[]"; term.Array.Query != nil {
			out = "[" + self.query(term.Array.Query) + "]"
		}
	case gojq.TermTypeNumber:
		out = self.number(term.Number)
	case gojq.TermTypeUnary:
		if out = self.term(term.Unary.Term); term.Unary.Op == gojq.OpSub {
			if term.Unary.Term.Type == gojq.TermTypeNumber && len(term.Unary.Term.SuffixList) == 0 {
				out = self.number("-" + term.Unary.Term.Number)
			} else {
				out = "(" + out + " | __negated)"
			}
		}
	case gojq.TermTypeFormat:
		out = "__format(" + strconv.Quote(strings.TrimPrefix(term.Format, "@")) + ")"
	case gojq.TermTypeString:
		out = self.text(term.Str)
	case gojq.TermTypeIf:
		out = "if " + self.query(term.If.Cond) + " then " + self.query(term.If.Then)
		for _, one := range term.If.Elif {
			out += " elif " + self.query(one.Cond) + " then " + self.query(one.Then)
		}
		if term.If.Else != nil {
			out += " else " + self.query(term.If.Else)
		}
		out += " end"
	case gojq.TermTypeTry:
		out = "(try " + self.query(term.Try.Body)
		if term.Try.Catch != nil {
			out += " catch " + self.query(term.Try.Catch)
		}
		out += ")"
	case gojq.TermTypeReduce:
		variables := len(self.variables)
		out = "reduce " + self.query(term.Reduce.Query) + " as " + self.patterns(term.Reduce.Patterns)
		out += " (" + self.query(term.Reduce.Start) + "; " + self.query(term.Reduce.Update) + ")"
		self.variables = self.variables[:variables]
	case gojq.TermTypeForeach:
		variables := len(self.variables)
		out = "foreach " + self.query(term.Foreach.Query) + " as " + self.patterns(term.Foreach.Patterns)
		out += " (" + self.query(term.Foreach.Start) + "; " + self.query(term.Foreach.Update)
		if term.Foreach.Extract != nil {
			out += "; " + self.query(term.Foreach.Extract)
		}
		out += ")"
		self.variables = self.variables[:variables]
	case gojq.TermTypeLabel:
		self.variables = append(self.variables, "*"+term.Label.Ident)
		self.find("BINDING", term.Label.Ident)
		out = "(label " + term.Label.Ident + " | " + self.query(term.Label.Body) + ")"
		self.variables = self.variables[:len(self.variables)-1]
	case gojq.TermTypeBreak:
		at := self.find("break", "break")
		if !slices.Contains(self.variables, "*"+term.Break) {
			self.mistake(at, "$*label-%s is not defined", strings.TrimPrefix(term.Break, "$"))
		}
		out = "break " + term.Break
	case gojq.TermTypeQuery:
		out = self.query(term.Query)
	}
	for i, step := range steps {
		if step.Optional {
			// it holds for the step before it alone
			continue
		}
		text := self.step(step)
		if i+1 < len(steps) && steps[i+1].Optional {
			text = "(try " + text + ")"
		}
		if step.Index != nil && usesOuter(step.Index) {
			out = "(. as $__o | " + out + " | " + text + ")"
		} else {
			out = "(" + out + " | " + text + ")"
		}
	}
	if 0 < len(steps) && steps[0].Optional {
		out = "(try " + out + ")"
	}
	return out
}

// Whether an index is made by a step of its own, which begins from the value that all began from.
func usesOuter(index *gojq.Index) bool {
	return index.Str != nil && index.Str.Queries != nil || index.Start != nil && !isJqConstant(index.Start) || index.End != nil && !isJqConstant(index.End)
}

func (self *jqProgram) step(step *gojq.Suffix) string {
	if step.Iter {
		return "__each"
	}
	index := step.Index
	value := func(query *gojq.Query) string {
		switch {
		case query == nil:
			return "null"
		case isJqConstant(query):
			return self.query(query)
		}
		return "($__o | " + self.query(query) + ")"
	}
	switch {
	case index.IsSlice:
		return "__slice(" + value(index.Start) + "; " + value(index.End) + ")"
	case index.Str != nil && index.Str.Queries != nil:
		return "__get($__o | " + self.text(index.Str) + ")"
	case index.Str != nil:
		return "__get(" + self.text(index.Str) + ")"
	case index.Name != "":
		return "__get(" + strconv.Quote(index.Name) + ")"
	}
	return "__get(" + value(index.Start) + ")"
}

func (self *jqProgram) call(one *gojq.Func) string {
	if name, ok := strings.CutPrefix(one.Name, "$"); ok {
		at := self.find("BINDING", one.Name)
		switch {
		case name == "__loc__":
			return fmt.Sprintf(`__object(["file", "<top-level>", "line", %d])`, strings.Count(self.source[:at], "\n")+1)
		case name == "ENV" || name == "__prog_args" || slices.Contains(self.variables, one.Name):
			return one.Name
		}
		self.mistake(at, "%s is not defined", one.Name)
		return "null"
	}
	full := fmt.Sprintf("%s/%d", one.Name, len(one.Args))
	at := self.find("IDENT", one.Name)
	if !slices.Contains(self.functions, full) && !slices.Contains(jqBuiltins(), full) || strings.HasPrefix(one.Name, "__") {
		self.mistake(at, "%s is not defined", full)
		return "null"
	}
	texts := []string{}
	for _, arg := range one.Args {
		texts = append(texts, self.query(arg))
	}
	if len(texts) == 0 {
		return one.Name
	}
	return one.Name + "(" + strings.Join(texts, "; ") + ")"
}

// A text of the program, with the steps in it.
func (self *jqProgram) text(text *gojq.String) string {
	format := `__format("text")`
	if text.Format != "" {
		format = "__format(" + strconv.Quote(strings.TrimPrefix(text.Format, "@")) + ")"
	}
	if text.Queries == nil {
		return jqQuoted(text.Str)
	}
	out := strings.Builder{}
	out.WriteByte('"')
	for _, one := range text.Queries {
		if one.Term != nil && one.Term.Type == gojq.TermTypeString && one.Term.Str.Queries == nil && one.Term.Str.Format == "" && len(one.Term.SuffixList) == 0 && len(one.FuncDefs) == 0 {
			quoted := jqQuoted(one.Term.Str.Str)
			out.WriteString(quoted[1 : len(quoted)-1])
			continue
		}
		out.WriteString(`\(` + self.query(one) + " | " + format + ")")
	}
	out.WriteByte('"')
	return out.String()
}

func jqQuoted(text string) string {
	encoded, _ := json.Marshal(text)
	return string(encoded)
}

// An object of the program, whose names stay in the order that it has them.
func (self *jqProgram) object(object *gojq.Object) string {
	if len(object.KeyVals) == 0 {
		return "{}"
	}
	binds, parts := []string{}, []string{}
	bind := func(text string) string {
		name := fmt.Sprintf("$__%d", len(binds))
		binds = append(binds, text+" as "+name+" | ")
		return name
	}
	for _, one := range object.KeyVals {
		key, value := "", ""
		switch {
		case strings.HasPrefix(one.Key, "$"):
			key, value = strconv.Quote(one.Key[1:]), self.call(&gojq.Func{Name: one.Key})
			if one.Key == "$__loc__" {
				value = bind(value)
			}
		case one.KeyQuery != nil:
			at := self.find("'('", "(")
			if isJqConstant(one.KeyQuery) && one.KeyQuery.Term.Type == gojq.TermTypeNumber {
				self.mistake(at, "Cannot use number (%s) as object key", one.KeyQuery.Term.Number)
			}
			key = bind(self.query(one.KeyQuery))
		case one.KeyString != nil && one.KeyString.Queries != nil:
			key = bind(self.text(one.KeyString))
		case one.KeyString != nil:
			key = self.text(one.KeyString)
		default:
			key = strconv.Quote(one.Key)
		}
		switch {
		case one.Val != nil && isJqConstant(one.Val):
			value = self.query(one.Val)
		case one.Val != nil:
			value = bind(self.query(one.Val))
		case value == "":
			value = bind("__get(" + key + ")")
		}
		parts = append(parts, key, value)
	}
	return "(" + strings.Join(binds, "") + "__object([" + strings.Join(parts, ", ") + "]))"
}

// Functions that stand before every program. Those that begin with __ are of ours, and __b_ is what gojq has.
const jqFunctions = `
def __b_add: add; def __b_length: length; def __b_keys: keys; def __b_contains($x): contains($x); def __b_ltrimstr($x): ltrimstr($x); def __b_rtrimstr($x): rtrimstr($x);
def __b_startswith($x): startswith($x); def __b_endswith($x): endswith($x); def __b_split($x): split($x); def __b_split($x; $y): split($x; $y); def __b_test($x; $y): test($x; $y);
def __b_match($x; $y): match($x; $y); def __b_capture($x; $y): capture($x; $y); def __b_scan($x; $y): scan($x; $y); def __b_splits($x; $y): splits($x; $y);
def __b_sub($x; f; $y): sub($x; f; $y); def __b_sort: sort; def __b_sort_by(f): sort_by(f); def __b_group_by(f): group_by(f); def __b_unique: unique; def __b_unique_by(f): unique_by(f);
def __b_min: min; def __b_max: max; def __b_min_by(f): min_by(f); def __b_max_by(f): max_by(f); def __b_flatten($x): flatten($x); def __b_implode: implode; def __b_explode: explode;
def __b_ascii_downcase: ascii_downcase; def __b_ascii_upcase: ascii_upcase; def __b_utf8bytelength: utf8bytelength; def __b_transpose: transpose; def __b_mktime: mktime; def __b_gmtime: gmtime;
def __b_strftime($x): strftime($x); def __b_strptime($x): strptime($x); def __b_range($x; $y; $z): range($x; $y; $z); def __b_delpaths($x): delpaths($x);
def __b_fromdate: fromdateiso8601; def __b_reverse: reverse; def __b_indices($x): indices($x); def __b_getpath($p): getpath($p); def __b_setpath($p; $v): setpath($p; $v); def __b_bsearch($x): bsearch($x);
def __b_abs: abs; def __b_lgamma: lgamma; def __b_halt_error($n): halt_error($n);
def __put($p; $x): if __is_plain($p) then __set($p; $x) else setpath($p; $x) end;
def __said(f): try f catch error(__words);
def __get($k): if __can($k) then .[$k] else __cannot($k) end;
def __slice($a; $b): if __can({}) then __said(.[$a:$b]) else __cannot({}) end;
def __each: if type == "object" then .[__names[]] elif type == "array" then .[] else __need("iterate") end;
def __each_try: if type == "object" then .[__names[]] elif type == "array" then .[] else empty end;
def __plus($x; $y): if __fits("+"; $x; $y) then $x + $y else __merged($x; $y; false) end;
def __minus($x; $y): if __fits("-"; $x; $y) then $x - $y else empty end;
def __times($x; $y): if __fits("*"; $x; $y) then $x * $y else __merged($x; $y; true) end;
def __over($x; $y): if __fits("/"; $x; $y) then $x / $y else empty end;
def __rest($x; $y): if __fits("%"; $x; $y) then $x % $y else empty end;
def __negated: __need("negate") | -(.);
def tojson: __format("json");
def tostring: __format("text");
def format($f): __format($f);
def fromjson: __need("parse") | __parsed;
def tonumber: __need("tonumber") | __number;
def keys_unsorted: __need("keys") | [__names[]];
def keys: __need("keys") | __b_keys;
def length: __need("length") | __b_length;
def utf8bytelength: __need("utf8bytelength") | __b_utf8bytelength;
def to_entries: __need("keys") | [__names[] as $k | __object(["key", $k, "value", .[$k]])];
def from_entries: [__each] | __entries;
def with_entries(f): to_entries | map(f) | from_entries;
def map(f): [__each | f];
def map_values(f): __need("iterate") | .[] |= f;
def recurse: def r: ., (__each_try | r); r;
def paths: path(recurse) | select(0 < __b_length);
def paths(f): . as $v | paths | select(. as $p | $v | getpath($p) | f);
def tostream: path(def r: (__each_try | r), .; r) as $p | getpath($p) | reduce path(__each_try) as $q ([$p, .]; [$p + $q]);
def add: __need("iterate") | if __objects then __all_merged else __said([__each] | __b_add) end;
def add(f): [f] | add;
def any: __need("iterate") | any(__each; .);
def all: __need("iterate") | all(__each; .);
def any(f): __need("iterate") | any(__each; f);
def all(f): __need("iterate") | all(__each; f);
def flatten($x): if $x < 0 then error("flatten depth must not be negative") else __need("iterate") | [__each] | __b_flatten($x) end;
def flatten: __need("iterate") | [__each] | __b_flatten(1e9);
def join($x): __need("iterate") | [__each] | __joined($x);
def sort: __need("sort") | __b_sort;
def sort_by(f): __need("iterate") | __said(__b_sort_by(f));
def group_by(f): __need("iterate") | __said(__b_group_by(f));
def unique: __need("iterate") | __said(__b_unique);
def unique_by(f): __need("iterate") | __said(__b_unique_by(f));
def min_by(f): __need("iterate") | __said(__b_min_by(f));
def max_by(f): __need("iterate") | __said(__b_max_by(f));
def min: __need("extreme") | __b_min;
def max: __need("extreme") | __b_max;
def transpose: __need("iterate") | __said(__b_transpose);
def implode: __need("implode") | __b_implode;
def explode: __need("explode") | __b_explode;
def ascii_downcase: __need("explode") | __b_ascii_downcase;
def ascii_upcase: __need("explode") | __b_ascii_upcase;
def startswith($x): if __texts($x) then __b_startswith($x) else error("startswith() requires string inputs") end;
def endswith($x): if __texts($x) then __b_endswith($x) else error("endswith() requires string inputs") end;
def ltrimstr($x): if __texts($x) then __b_ltrimstr($x) else . end;
def rtrimstr($x): if __texts($x) then __b_rtrimstr($x) else . end;
def split($x): if __texts($x) then __b_split($x) else error("split input and separator must be strings") end;
def has($k): __has($k);
def in(f): . as $k | f | has($k);
def contains($x): __contained($x) | __b_contains($x);
def inside(f): . as $x | f | contains($x);
def test($x; $y): __matched($x) | __said(__b_test($x; $y));
def test($x): if ($x | type) == "array" then test($x[0]; $x[1]) elif ($x | type) == "string" then test($x; null) else error("\($x | type) not a string or array") end;
def match($x; $y): __matched($x) | __said(__b_match($x; $y));
def match($x): if ($x | type) == "array" then match($x[0]; $x[1]) elif ($x | type) == "string" then match($x; null) else error("\($x | type) not a string or array") end;
def capture($x; $y): __matched($x) | __said(__b_match($x; $y)) | [.captures[] | select(.name != null) | [.name, .string]] | __paired;
def capture($x): if ($x | type) == "array" then capture($x[0]; $x[1]) else capture($x; null) end;
def scan($x; $y): __matched($x) | __said(__b_scan($x; $y));
def scan($x): scan($x; null);
def splits($x; $y): __matched($x) | __said(__b_splits($x; $y));
def splits($x): splits($x; null);
def split($x; $y): __matched($x) | __said(__b_split($x; $y));
def sub($x; f; $y): __matched($x) | __said(__b_sub($x; f; $y));
def sub($x; f): sub($x; f; "");
def gsub($x; f; $y): sub($x; f; $y + "g");
def gsub($x; f): sub($x; f; "g");
def range($x; $y; $z): if ([$x, $y, $z] | __numbers) then __b_range($x; $y; $z) else error("Range bounds must be numeric") end;
def range($x; $y): range($x; $y; 1);
def range($x): range(0; $x; 1);
def limit($n; f): if $n > 0 then label $__out | foreach f as $x (0; . + 1; $x, if $n <= . then break $__out else empty end) elif $n == 0 then empty else f end;
def nth($n): __get($n);
def nth($n; f): if $n < 0 then error("Out of bounds negative array index") else last(limit($n + 1; f)) end;
def first: __get(0);
def last: __get(-1);
def reverse: if type == "array" then __b_reverse elif length == 0 then [] else __get(0) end;
def indices($x): if type == "array" or __texts($x) then __b_indices($x) elif . == null then null else __cannot($x) end;
def index($x): indices($x) | .[0];
def rindex($x): indices($x) | .[-1:][0];
def bsearch($x): if . == null then -1 elif type == "array" then __b_bsearch($x) else __need("length") | __get(0) end;
def abs: if type == "null" or type == "boolean" then __need("negate") else __b_abs end;
def gamma: __need("number") | __b_lgamma;
def getpath($p): if ($p | type) != "array" then error("Path must be specified as an array") else . as $v | try __b_getpath($p) catch ($v | __lost($p)) end;
def setpath($p; $x): if ($p | type) != "array" then error("Path must be specified as an array") else . as $v | try __b_setpath($p; $x) catch ($v | __lost($p)) end;
def delpaths($p): . as $v | try __b_delpaths($p) catch ($v | __undeleted($p));
def del(f): delpaths([path(f)]);
def mktime: __need("mktime") | __said(__b_mktime);
def gmtime: __need("gmtime") | __b_gmtime;
def strftime($x): __need("strftime") | __b_strftime($x);
def strptime($x): __need("strptime") | . as $v | try __b_strptime($x) catch error("date \($v | tojson) does not match format \($x | tojson)");
def todateiso8601: strftime("%Y-%m-%dT%H:%M:%SZ");
def todate: todateiso8601;
def fromdateiso8601: __need("strptime") | . as $v | try __b_fromdate catch error("date \($v | tojson) does not match format \"%Y-%m-%dT%H:%M:%SZ\"");
def fromdate: fromdateiso8601;
def debug(f): (f | debug | empty), .;
def INDEX(f; g): reduce f as $x ({}; __set([$x | g | tostring]; $x));
def halt_error($n): if ($n | type) == "number" then __b_halt_error($n) else __need("status") end;
def INDEX(f): INDEX(__each; f);
def get_search_list: [];
def get_jq_origin: null;
def get_prog_origin: null;
def pow10: exp10;
def lgamma_r: __need("number") | __lgamma_r;
`

// jq's functions of one number, each of which says what isn't one in the same words.
func jqMathFunctions() string {
	out := strings.Builder{}
	for _, name := range strings.Fields("acos acosh asin asinh atan atanh cbrt ceil cos cosh exp exp10 exp2 expm1 fabs floor frexp j0 j1 lgamma log log10 log1p log2 logb modf nearbyint rint round significand sin sinh sqrt tan tanh tgamma trunc y0 y1") {
		fmt.Fprintf(&out, "def __b_%[1]s: %[1]s; def %[1]s: __need(\"number\") | __b_%[1]s;\n", name)
	}
	for _, name := range strings.Fields("atan2 copysign drem fdim fmax fmin fmod hypot ldexp nextafter nexttoward pow remainder scalb scalbln") {
		fmt.Fprintf(&out, "def __b_%[1]s($x; $y): %[1]s($x; $y); def %[1]s($x; $y): ($x, $y | __need(\"number\") | empty), __b_%[1]s($x; $y);\n", name)
	}
	return out.String()
}

// A value with its kind, as a message shows it: no more than its first bytes.
func (self *jsonOrder) shown(value any) string {
	const most = 14
	text := self.text(value)
	if most < len(text) {
		text = text[:most-3]
		for !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
		text += "..."
	}
	return jqKind(value) + " (" + text + ")"
}

func jqKind(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "number"
}

// The functions of ours that gojq calls.
func (self *jsonOrder) functions(call *Call) []gojq.CompilerOption {
	options := []gojq.CompilerOption{}
	add := func(name string, count int, run func(value any, args []any) any) {
		options = append(options, gojq.WithFunction(name, count, count, run))
	}
	fail := func(format string, values ...any) any { return errors.New(fmt.Sprintf(format, values...)) }
	// where a path leaves what it is asked of
	lost := func(value any, path any) (any, any, bool) {
		keys, _ := path.([]any)
		for _, key := range keys {
			switch held := value.(type) {
			case nil:
			case map[string]any:
				name, ok := key.(string)
				if !ok {
					return value, key, true
				}
				value = held[name]
			case []any:
				number, ok := gojq.ToInt(key)
				if !ok {
					return value, key, true
				}
				if number < 0 {
					number += len(held)
				}
				if value = nil; 0 <= number && number < len(held) {
					value = held[number]
				}
			default:
				return value, key, true
			}
		}
		return nil, nil, false
	}
	cannot := func(value any, key any) any {
		if name, ok := key.(string); ok {
			return fail("Cannot index %s with string \"%s\"", jqKind(value), name)
		}
		return fail("Cannot index %s with %s", jqKind(value), jqKind(key))
	}
	add("__names", 0, func(value any, _ []any) any {
		names := []any{}
		switch value := value.(type) {
		case map[string]any:
			for _, name := range self.of(value) {
				names = append(names, name)
			}
		case []any:
			for i := range value {
				names = append(names, i)
			}
		}
		return names
	})
	add("__can", 1, func(value any, args []any) any {
		kind, key := jqKind(value), jqKind(args[0])
		switch kind {
		case "null":
			return key == "string" || key == "number" || key == "object" || key == "null"
		case "object":
			return key == "string"
		case "array":
			return key == "number" || key == "object" || key == "array"
		case "string":
			return key == "object"
		}
		return false
	})
	add("__cannot", 1, func(value any, args []any) any { return cannot(value, args[0]) })
	add("__need", 1, func(value any, args []any) any {
		kind := jqKind(value)
		holds := kind == "array" || kind == "object"
		switch what := args[0].(string); what {
		case "keys":
			if !holds {
				return fail("%s has no keys", self.shown(value))
			}
		case "iterate":
			if !holds {
				return fail("Cannot iterate over %s", self.shown(value))
			}
		case "length":
			if kind == "boolean" {
				return fail("%s has no length", self.shown(value))
			}
		case "utf8bytelength":
			if kind != "string" {
				return fail("%s only strings have UTF-8 byte length", self.shown(value))
			}
		case "parse":
			if kind != "string" {
				return fail("%s only strings can be parsed", self.shown(value))
			}
		case "tonumber":
			if kind != "string" && kind != "number" {
				return fail("%s cannot be parsed as a number", self.shown(value))
			}
		case "sort":
			if kind != "array" {
				return fail("%s cannot be sorted, as it is not an array", self.shown(value))
			}
		case "extreme":
			if kind != "array" {
				return fail("%s and %s cannot be iterated over", self.shown(value), self.shown(value))
			}
		case "implode":
			all, ok := value.([]any)
			if !ok {
				return fail("implode input must be an array")
			}
			for _, one := range all {
				if jqKind(one) != "number" {
					return fail("%s can't be imploded, unicode codepoint needs to be numeric", self.shown(one))
				}
			}
		case "explode":
			if kind != "string" {
				return fail("explode input must be a string")
			}
		case "number":
			if kind != "number" {
				return fail("%s number required", self.shown(value))
			}
		case "negate":
			if kind != "number" {
				return fail("%s cannot be negated", self.shown(value))
			}
		case "mktime":
			all, ok := value.([]any)
			if !ok {
				return fail("mktime requires array inputs")
			}
			if len(all) < 6 || slices.ContainsFunc(all, func(one any) bool { return jqKind(one) != "number" }) {
				return fail("mktime requires parsed datetime inputs")
			}
		case "gmtime":
			if kind != "number" {
				return fail("gmtime() requires numeric inputs")
			}
		case "strftime":
			all, ok := value.([]any)
			if kind != "number" && (!ok || len(all) < 6 || slices.ContainsFunc(all, func(one any) bool { return jqKind(one) != "number" })) {
				return fail("strftime/1 requires parsed datetime inputs")
			}
		case "status":
			return fail("%s halt_error/1: number required", self.shown(value))
		case "strptime":
			if kind != "string" {
				return fail("strptime/1 requires string inputs and arguments")
			}
		}
		return value
	})
	add("__lost", 1, func(value any, args []any) any {
		if value, key, ok := lost(value, args[0]); ok {
			return cannot(value, key)
		}
		return fail("Out of bounds negative array index")
	})
	add("__undeleted", 1, func(value any, args []any) any {
		paths, ok := args[0].([]any)
		if !ok {
			return fail("Paths must be specified as an array")
		}
		for _, path := range paths {
			keys, ok := path.([]any)
			if !ok {
				return fail("Path must be specified as an array")
			}
			if value, key, ok := lost(value, path); ok {
				if at := len(keys) - 1; 0 <= at && gojq.Compare(keys[at], key) == 0 {
					if kind := jqKind(value); kind == "array" || kind == "object" {
						return fail("Cannot delete %s element of %s", jqKind(key), kind)
					}
					return fail("Cannot delete fields from %s", jqKind(value))
				}
				return cannot(value, key)
			}
		}
		return fail("Cannot delete paths")
	})
	add("__words", 0, func(value any, _ []any) any {
		if text, ok := value.(string); ok {
			return self.words(text)
		}
		return value
	})
	add("__fits", 3, func(_ any, args []any) any {
		x, y := jqKind(args[1]), jqKind(args[2])
		bothNumbers := x == "number" && y == "number"
		said := ""
		isZero := func(value any) bool {
			switch value := value.(type) {
			case int:
				return value == 0
			case float64:
				return value == 0
			case json.Number:
				number, _ := value.Float64()
				return number == 0
			}
			return false
		}
		switch args[0].(string) {
		case "+":
			if x == "object" && y == "object" {
				return false
			}
			if x == "null" || y == "null" || bothNumbers || x == y && (x == "string" || x == "array") {
				return true
			}
			said = "cannot be added"
		case "-":
			if bothNumbers || x == "array" && y == "array" {
				return true
			}
			said = "cannot be subtracted"
		case "*":
			if x == "object" && y == "object" {
				return false
			}
			if bothNumbers || x == "string" && y == "number" || x == "number" && y == "string" {
				return true
			}
			said = "cannot be multiplied"
		case "/":
			switch {
			case bothNumbers && isZero(args[2]):
				said = "cannot be divided because the divisor is zero"
			case bothNumbers || x == "string" && y == "string":
				return true
			default:
				said = "cannot be divided"
			}
		case "%":
			switch {
			case bothNumbers && isZero(args[2]):
				said = "cannot be divided (remainder) because the divisor is zero"
			case bothNumbers:
				return true
			default:
				said = "cannot be divided (remainder)"
			}
		}
		return fail("%s and %s %s", self.shown(args[1]), self.shown(args[2]), said)
	})
	var deep func(x any, y any) any
	deep = func(x any, y any) any {
		one, isOne := x.(map[string]any)
		two, isTwo := y.(map[string]any)
		if isOne && isTwo {
			return self.merged(one, two, deep)
		}
		return y
	}
	last := func(_ any, y any) any { return y }
	add("__merged", 3, func(_ any, args []any) any {
		if args[2] == true {
			return deep(args[0], args[1])
		}
		return self.merged(args[0].(map[string]any), args[1].(map[string]any), last)
	})
	parts := func(value any) []any {
		switch value := value.(type) {
		case []any:
			return value
		case map[string]any:
			all := []any{}
			for _, name := range self.of(value) {
				all = append(all, value[name])
			}
			return all
		}
		return nil
	}
	add("__objects", 0, func(value any, _ []any) any {
		all := parts(value)
		return 0 < len(all) && !slices.ContainsFunc(all, func(one any) bool { return jqKind(one) != "object" })
	})
	add("__all_merged", 0, func(value any, _ []any) any {
		out, names := map[string]any{}, []string{}
		for _, one := range parts(value) {
			object := one.(map[string]any)
			for _, name := range self.of(object) {
				if _, ok := out[name]; !ok {
					names = append(names, name)
				}
				out[name] = object[name]
			}
		}
		self.keep(out, names)
		return out
	})
	add("__is_plain", 1, func(_ any, args []any) any {
		return !slices.ContainsFunc(args[0].([]any), func(key any) bool { return jqKind(key) != "string" && jqKind(key) != "number" })
	})
	var set func(value any, path []any, held any) any
	set = func(value any, path []any, held any) any {
		if len(path) == 0 {
			return held
		}
		inner := func(old any) any { return set(old, path[1:], held) }
		if name, ok := path[0].(string); ok {
			object, ok := value.(map[string]any)
			if !ok && value != nil {
				return cannot(value, name)
			}
			changed := inner(object[name])
			if err, ok := changed.(error); ok {
				return err
			}
			names := self.of(object)
			if _, ok := object[name]; !ok {
				names = append(slices.Clip(names), name)
			}
			copied := make(map[string]any, len(object)+1)
			maps.Copy(copied, object)
			copied[name] = changed
			self.keep(copied, names)
			return copied
		}
		number, _ := gojq.ToInt(path[0])
		all, ok := value.([]any)
		if !ok && value != nil {
			return cannot(value, path[0])
		}
		if number < 0 {
			if number += len(all); number < 0 {
				return fail("Out of bounds negative array index")
			}
		}
		const valueByteCount = 16
		if call.Settings.HoldByteCount/valueByteCount < int64(number) {
			return fail("Array index too large")
		}
		old := any(nil)
		if number < len(all) {
			old = all[number]
		}
		changed := inner(old)
		if err, ok := changed.(error); ok {
			return err
		}
		copied := make([]any, max(len(all), number+1))
		copy(copied, all)
		copied[number] = changed
		return copied
	}
	add("__set", 2, func(value any, args []any) any { return set(value, args[0].([]any), args[1]) })
	add("__object", 1, func(_ any, args []any) any {
		all := args[0].([]any)
		out, names := make(map[string]any, len(all)/2), make([]string, 0, len(all)/2)
		for i := 0; i < len(all); i += 2 {
			name, ok := all[i].(string)
			if !ok {
				return fail("Cannot use %s as object key", self.shown(all[i]))
			}
			if _, ok := out[name]; !ok {
				names = append(names, name)
			}
			out[name] = all[i+1]
		}
		self.keep(out, names)
		return out
	})
	add("__paired", 0, func(value any, _ []any) any {
		out, names := map[string]any{}, []string{}
		for _, one := range value.([]any) {
			pair := one.([]any)
			name := pair[0].(string)
			if _, ok := out[name]; !ok {
				names = append(names, name)
			}
			out[name] = pair[1]
		}
		self.keep(out, names)
		return out
	})
	add("__entries", 0, func(value any, _ []any) any {
		out, names := map[string]any{}, []string{}
		for _, one := range value.([]any) {
			entry, ok := one.(map[string]any)
			if !ok && one != nil {
				return fail("Cannot index %s with string \"key\"", jqKind(one))
			}
			key, isSet := entry["key"]
			for _, other := range []string{"k", "name", "Name", "K", "Key"} {
				if !isSet || key == nil {
					if found := entry[other]; found != nil && found != false {
						key, isSet = found, true
					}
				}
			}
			name, ok := key.(string)
			if !ok {
				return fail("Cannot use %s as object key", self.shown(key))
			}
			held, isSet := entry["value"]
			for _, other := range []string{"v", "Value", "V"} {
				if !isSet {
					held, isSet = entry[other]
				}
			}
			if _, ok := out[name]; !ok {
				names = append(names, name)
			}
			out[name] = held
		}
		self.keep(out, names)
		return out
	})
	add("__joined", 1, func(value any, args []any) any {
		out := strings.Builder{}
		for i, one := range value.([]any) {
			if 0 < i {
				separator, ok := args[0].(string)
				if !ok {
					return fail("%s and %s cannot be added", self.shown(out.String()), self.shown(args[0]))
				}
				out.WriteString(separator)
			}
			switch jqKind(one) {
			case "null":
			case "string":
				out.WriteString(one.(string))
			case "number", "boolean":
				out.WriteString(self.text(one))
			default:
				return fail("%s and %s cannot be added", self.shown(out.String()), self.shown(one))
			}
		}
		return out.String()
	})
	add("__texts", 1, func(value any, args []any) any { return jqKind(value) == "string" && jqKind(args[0]) == "string" })
	add("__numbers", 0, func(value any, _ []any) any {
		return !slices.ContainsFunc(value.([]any), func(one any) bool { return jqKind(one) != "number" })
	})
	add("__has", 1, func(value any, args []any) any {
		switch value := value.(type) {
		case nil:
			return false
		case map[string]any:
			if name, ok := args[0].(string); ok {
				_, has := value[name]
				return has
			}
		case []any:
			if number, ok := gojq.ToFloat64(args[0]); ok {
				return 0 <= number && number < float64(len(value))
			}
		}
		return fail("Cannot check whether %s has a %s key", jqKind(value), jqKind(args[0]))
	})
	add("__contained", 1, func(value any, args []any) any {
		if jqKind(value) != jqKind(args[0]) {
			return fail("%s and %s cannot have their containment checked", self.shown(value), self.shown(args[0]))
		}
		return value
	})
	add("__matched", 1, func(value any, args []any) any {
		if jqKind(value) != "string" {
			return fail("%s cannot be matched, as it is not a string", self.shown(value))
		}
		if jqKind(args[0]) != "string" {
			return fail("%s is not a string", self.shown(args[0]))
		}
		return value
	})
	add("__parsed", 0, func(value any, _ []any) any {
		parsed, err := self.parse(value.(string), call.Settings.HoldByteCount)
		if err != nil {
			return err
		}
		return parsed
	})
	add("__number", 0, func(value any, _ []any) any {
		text, ok := value.(string)
		if !ok {
			return value
		}
		parsed, err := self.parse(text, call.Settings.HoldByteCount)
		if err == nil && jqKind(parsed) != "number" {
			err = fmt.Errorf("%s cannot be parsed as a number", self.shown(value))
		}
		if err != nil {
			return err
		}
		return parsed
	})
	add("__format", 1, func(value any, args []any) any {
		name, _ := args[0].(string)
		return self.format(name, value)
	})
	add("__lgamma_r", 0, func(value any, _ []any) any {
		number, _ := gojq.ToFloat64(value)
		log, sign := math.Lgamma(number)
		return []any{log, sign}
	})
	debug := func(text string) { fmt.Fprint(call.Stderr, text) }
	add("debug", 0, func(value any, _ []any) any {
		debug(`["DEBUG:",` + self.text(value) + "]\n")
		return value
	})
	add("stderr", 0, func(value any, _ []any) any {
		if text, ok := value.(string); ok {
			debug(text)
		} else {
			debug(self.text(value))
		}
		return value
	})
	return options
}

// A value as text by one of jq's formats.
func (self *jsonOrder) format(name string, value any) any {
	text, isText := value.(string)
	if !isText {
		text = self.text(value)
	}
	fail := func(format string, values ...any) any { return errors.New(fmt.Sprintf(format, values...)) }
	switch name {
	case "text":
		return text
	case "json":
		return self.text(value)
	case "html":
		return strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;", "'", "&#39;", `"`, "&quot;").Replace(text)
	case "uri":
		out := strings.Builder{}
		for _, c := range []byte(text) {
			if isAwkName(c, false) || strings.IndexByte("-.~", c) >= 0 {
				out.WriteByte(c)
			} else {
				fmt.Fprintf(&out, "%%%02X", c)
			}
		}
		return out.String()
	case "csv", "tsv":
		all, ok := value.([]any)
		if !ok {
			return fail("%s cannot be %s-formatted, only array", self.shown(value), name)
		}
		fields := []string{}
		for _, one := range all {
			switch jqKind(one) {
			case "null":
				fields = append(fields, "")
			case "string":
				if name == "csv" {
					fields = append(fields, `"`+strings.ReplaceAll(one.(string), `"`, `""`)+`"`)
				} else {
					fields = append(fields, strings.NewReplacer("\t", `\t`, "\n", `\n`, "\r", `\r`, `\`, `\\`).Replace(one.(string)))
				}
			case "number", "boolean":
				fields = append(fields, self.text(one))
			default:
				return fail("%s is not valid in a csv row", self.shown(one))
			}
		}
		return strings.Join(fields, map[string]string{"csv": ",", "tsv": "\t"}[name])
	case "sh":
		all, ok := value.([]any)
		if !ok {
			all = []any{value}
		}
		words := []string{}
		for _, one := range all {
			switch jqKind(one) {
			case "string":
				words = append(words, "'"+strings.ReplaceAll(one.(string), "'", `'\''`)+"'")
			case "object", "array":
				return fail("%s can not be escaped for shell", self.shown(one))
			default:
				words = append(words, self.text(one))
			}
		}
		return strings.Join(words, " ")
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(text))
	case "base64d":
		plain := strings.TrimRight(text, "=")
		if len(plain)%4 == 1 && strings.Trim(plain, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") == "" {
			return fail("%s trailing base64 byte found", self.shown(text))
		}
		decoded, err := base64.RawStdEncoding.DecodeString(plain)
		if err != nil {
			return fail("%s is not valid base64 data", self.shown(text))
		}
		return strings.ToValidUTF8(string(decoded), "\ufffd")
	}
	return fail("%s is not a valid format", name)
}

// What gojq says, in jq's words, where the value is told in them.
func (self *jsonOrder) words(text string) string {
	for _, one := range []struct{ begins, says string }{{"cannot add: ", " cannot be added"}, {"cannot subtract: ", " cannot be subtracted"}, {"cannot multiply: ", " cannot be multiplied"},
		{"cannot divide: ", " cannot be divided"}, {"cannot modulo: ", " cannot be divided (remainder)"}} {
		if rest, ok := strings.CutPrefix(text, one.begins); ok {
			return rest + one.says
		}
	}
	if rest, ok := strings.CutPrefix(text, "invalid regular expression "); ok {
		_, why, _ := strings.Cut(rest, "error parsing regexp: ")
		for _, one := range [][2]string{{"missing closing )", "end pattern with unmatched parenthesis"}, {"unexpected )", "unmatched close parenthesis"}, {"missing closing ]", "premature end of char-class"},
			{"missing argument to repetition operator", "target of repeat operator is not specified"}, {"trailing backslash", "end pattern at escape"}} {
			if strings.HasPrefix(why, one[0]) {
				return "Regex failure: " + one[1]
			}
		}
		return "Regex failure: " + cmp.Or(why, rest)
	}
	for _, one := range [][2]string{{"expected an array but got: ", "number"}, {"expected an object but got: ", "string"}} {
		if rest, ok := strings.CutPrefix(text, one[0]); ok {
			kind, _, _ := strings.Cut(rest, " ")
			return "Cannot index " + kind + " with " + one[1]
		}
	}
	if name, rest, ok := strings.Cut(text, " cannot be applied to: "); ok {
		switch name {
		case "length":
			return rest + " has no length"
		case "trim", "ltrim", "rtrim":
			return name + " input must be a string"
		}
	}
	if rest, ok := strings.CutPrefix(text, "expected a string for object key but got: "); ok {
		return "Cannot use " + rest + " as object key"
	}
	if rest, ok := strings.CutPrefix(text, "cannot iterate over: "); ok {
		return "Cannot iterate over " + rest
	}
	return text
}
