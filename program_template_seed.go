//go:build !ios_extension && !sidecar_http

// Faults put into the code on purpose, to see whether a test notices (DESIGN-COMPUTE §41.16, §41.17). A mutant's is the
// one its tool made, put back from the tool's own report. A property's is one of a few plain slips in the code it calls.
// Each is one short replacement in one file, and the tree it goes into is always made here, from the run's own base and
// finished work: no caller, agent or worker brings a tree of its own.
package sidecar

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

// What a mutation tool's report says it wrote, and over what. The forms differ by tool; "" is a report that doesn't say.
type templateMutantEdit struct {
	Form string
	// From one, as the report counts them, the end not in it.
	Line, Column, EndLine, EndColumn int
	// What stands there instead, or for a "diff" the whole change.
	Text string
}

const (
	// An operator at a place, by what its mutator makes of each.
	templateEditOperator = "operator"
	// A replacement of a range, counted in characters or in UTF-16 units.
	templateEditRange = "range"
	templateEditUtf16 = "utf16"
	templateEditDiff  = "diff"
)

// One fault: text in place of what stands between two bytes of one file.
type templateSeed struct {
	file       string
	start, end int
	text       string
}

// What each of Gremlins' mutators makes of an operator. One that isn't here can't be put back, and its finding is left.
var templateGremlinsOperators = map[string]map[string]string{
	"ARITHMETIC_BASE":       {"+": "-", "-": "+", "*": "/", "/": "*", "%": "*"},
	"CONDITIONALS_BOUNDARY": {">": ">=", ">=": ">", "<": "<=", "<=": "<"},
	"CONDITIONALS_NEGATION": {"==": "!=", "!=": "==", "<=": ">", ">": "<=", "<": ">=", ">=": "<"},
	"INCREMENT_DECREMENT":   {"++": "--", "--": "++"},
	"INVERT_LOGICAL":        {"&&": "||", "||": "&&"},
	"INVERT_NEGATIVES":      {"-": "+"},
}

// Go's operators of more than one sign, the longest first.
var templateGoOperators = []string{"<<=", ">>=", "&^=", "...", "&&", "||", "<-", "++", "--", "==", "!=", "<=", ">=", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "&^"}

// The whole operator that starts at a byte of text.
func templateGoOperator(text string, at int) string {
	for _, operator := range templateGoOperators {
		if strings.HasPrefix(text[at:], operator) {
			return operator
		}
	}
	return text[at : at+1]
}

// Where a line of text begins and ends, its newline not in it.
func templateLineBounds(text string, line int) (int, int, bool) {
	start := 0
	for ; 1 < line; line-- {
		next := strings.IndexByte(text[start:], '\n')
		if next < 0 {
			return 0, 0, false
		}
		start += next + 1
	}
	end := strings.IndexByte(text[start:], '\n')
	if end < 0 {
		return start, len(text), line == 1
	}
	return start, start + end, line == 1
}

// The byte at a line and column, both from one, by the units a tool counts columns in.
func templatePlace(text string, line, column int, form string) (int, bool) {
	start, end, ok := templateLineBounds(text, line)
	if !ok || column < 1 {
		return 0, false
	}
	at, left := start, column-1
	for 0 < left && at < end {
		letter, size := utf8.DecodeRuneInString(text[at:end])
		if left--; form == templateEditUtf16 && utf16.RuneLen(letter) == 2 {
			left--
		}
		at += size
	}
	return at, left == 0
}

// The mutant as a fault in the file its tool read. False where the report doesn't say what was changed, or says it of
// another text than this one.
func (self templateMutant) seed(text string) (templateSeed, bool) {
	seed, edit, ok := templateSeed{file: self.File}, self.Edit, false
	switch edit.Form {
	case templateEditOperator:
		start, end, stands := templateLineBounds(text, edit.Line)
		if !stands {
			return seed, false
		}
		kinds, operators := templateCodeKinds(templateGo, text), templateGremlinsOperators[self.Id]
		var places []int
		for at := start; at < end; {
			operator := templateGoOperator(text, at)
			if kinds[at] == templateCodePlain && operators[operator] != "" {
				if at == start+edit.Column-1 {
					places = []int{at}
					break
				}
				places = append(places, at)
			}
			at += len(operator)
		}
		// the report's own column, or the line's one such operator
		if len(places) != 1 {
			return seed, false
		}
		operator := templateGoOperator(text, places[0])
		seed.start, seed.end, seed.text = places[0], places[0]+len(operator), operators[operator]
		ok = true
	case templateEditRange, templateEditUtf16:
		start, first := templatePlace(text, edit.Line, edit.Column, edit.Form)
		end, last := templatePlace(text, edit.EndLine, edit.EndColumn, edit.Form)
		seed.start, seed.end, seed.text = start, end, edit.Text
		ok = first && last && start < end
	case templateEditDiff:
		var after string
		if after, ok = templatePatched(text, edit.Text); ok {
			seed = templateChange(self.File, text, after)
		}
	}
	return seed, ok && seed.changes(text)
}

// Whether the fault leaves another text behind.
func (self templateSeed) changes(text string) bool {
	return 0 <= self.start && self.start <= self.end && self.end <= len(text) && text[self.start:self.end] != self.text
}

// text with the fault in it.
func (self templateSeed) apply(text string) string {
	return text[:self.start] + self.text + text[self.end:]
}

// The one replacement that makes after of before.
func templateChange(file, before, after string) templateSeed {
	start, same := 0, min(len(before), len(after))
	for start < same && before[start] == after[start] {
		start++
	}
	left, right := len(before), len(after)
	for start < left && start < right && before[left-1] == after[right-1] {
		left--
		right--
	}
	return templateSeed{file: file, start: start, end: left, text: after[start:right]}
}

// A unified diff's hunk: the line it starts at and how many lines it holds.
var templateHunk = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@`)
})

// text with one unified diff applied, every line of whose context and removals must stand where the diff has it.
func templatePatched(text, diff string) (string, bool) {
	lines := strings.Split(text, "\n")
	var after []string
	at, left, hunks := 0, 0, 0
	for _, line := range strings.Split(diff, "\n") {
		if hunk := templateHunk().FindStringSubmatch(line); hunk != nil && left == 0 {
			first, err := strconv.Atoi(hunk[1])
			count := 1
			if err == nil && hunk[2] != "" {
				count, err = strconv.Atoi(hunk[2])
			}
			if count == 0 {
				first++
			}
			if err != nil || first-1 < at || len(lines) < first-1+count {
				return "", false
			}
			after = append(after, lines[at:first-1]...)
			at, left = first-1, count
			hunks++
			continue
		}
		if hunks == 0 {
			// the two names, and what a tool says before them
			continue
		}
		switch {
		case strings.HasPrefix(line, "+"):
			after = append(after, line[1:])
		case strings.HasPrefix(line, "-"), strings.HasPrefix(line, " "), line == "" && 0 < left:
			if left == 0 || line != "" && lines[at] != line[1:] || line == "" && lines[at] != "" {
				return "", false
			}
			if !strings.HasPrefix(line, "-") {
				after = append(after, lines[at])
			}
			at++
			left--
		case line == "" || strings.HasPrefix(line, `\`):
		default:
			return "", false
		}
	}
	if hunks == 0 || left != 0 {
		return "", false
	}
	return strings.Join(append(after, lines[at:]...), "\n"), true
}

// Whether the fault is one a reader would call none: the same code but for its spaces and comments.
func (self templateSeed) equivalent(language, text string) bool {
	return templateCodeText(language, text) == templateCodeText(language, self.apply(text))
}

// What one piece of a run's evidence is measured on: the finished work whole, or the base's code under the finished
// work's tests, each with at most one fault in its code.
type templateProof struct {
	finished bool
	seed     *templateSeed
}

// The tree of a proof. A file that holds both code and tests counts as tests alone where its code is the base's own,
// which only Rust's form of them lets anyone tell. A fault goes into code, never into a test.
func templateProofTree(base, candidate map[string]string, proof templateProof) (map[string]string, error) {
	tree := maps.Clone(candidate)
	if !proof.finished {
		tree = maps.Clone(base)
		for name, text := range candidate {
			before, stood := base[name]
			switch {
			case stood && before == text:
			case templateTestFile(name), stood && path.Ext(name) == ".rs" && templateRustSame(before, text):
				tree[name] = text
			}
		}
	}
	seed := proof.seed
	if seed == nil {
		return tree, nil
	}
	text, stands := tree[seed.file]
	if !stands || templateTestFile(seed.file) || templateLanguageOf(seed.file) == "" || !seed.changes(text) {
		return nil, ErrProgramStandingNotCovered
	}
	tree[seed.file] = seed.apply(text)
	if path.Ext(seed.file) == ".rs" && templateRustSame(text, tree[seed.file]) {
		return nil, ErrProgramStandingNotCovered
	}
	return tree, nil
}

// The same fault in a later version of its file, whose code is the same and whose tests may not be.
func (self templateSeed) moved(before, after string) (templateSeed, bool) {
	if before == after {
		return self, true
	}
	if path.Ext(self.file) != ".rs" || !templateRustSame(before, after) || self.start == self.end {
		return self, false
	}
	left, right := templateRustCode(before), templateRustCode(after)
	first, stands := slices.BinarySearch(left, self.start)
	last, ends := slices.BinarySearch(left, self.end-1)
	if !stands || !ends {
		return self, false
	}
	self.start, self.end = right[first], right[last]+1
	return self, true
}

// The slips a property has to notice, each kind by what it looks like in code with a space on either side.
var templateSlips = [][2]string{
	{" == ", " != "}, {" != ", " == "}, {" === ", " !== "}, {" !== ", " === "}, {" <= ", " > "}, {" >= ", " < "}, {" < ", " >= "}, {" > ", " <= "},
	{" && ", " || "}, {" || ", " && "}, {" and ", " or "}, {" or ", " and "}, {" + ", " - "}, {" - ", " + "},
}

var templateLiteral = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\b(?:true|false|True|False|0|[1-9][0-9]*)\b`)
})

// One fault in each of a few places of the code a property names, at most limit. names are the words of its own text;
// what counts is a function the repository's code declares by one of them. The functions take turns, so that a round
// trip's encoder doesn't use up its decoder's.
func templateSlipSeeds(language string, tree map[string]string, names map[string]bool, limit int) []templateSeed {
	var each [][]templateSeed
	for _, file := range slices.Sorted(maps.Keys(tree)) {
		if templateLanguageOf(file) != language || templateVendored(file) || templatePropertyFile(file) {
			continue
		}
		text := tree[file]
		kinds := templateCodeKinds(language, text)
		for _, match := range templateDeclaredName().FindAllStringSubmatchIndex(text, -1) {
			if !names[text[match[2]:match[3]]] || kinds[match[2]] != templateCodePlain {
				continue
			}
			start, end := templateFunctionBody(language, text, kinds, match[0], match[3])
			if seeds := templateBodySlips(language, file, text, kinds, start, end); len(seeds) != 0 {
				each = append(each, seeds)
			}
		}
	}
	var seeds []templateSeed
	for turn := 0; len(seeds) < limit; turn++ {
		added := false
		for _, own := range each {
			if turn < len(own) && len(seeds) < limit && !slices.Contains(seeds, own[turn]) {
				seeds, added = append(seeds, own[turn]), true
			}
		}
		if !added && !slices.ContainsFunc(each, func(own []templateSeed) bool { return turn+1 < len(own) }) {
			break
		}
	}
	return seeds
}

// Where a declared function's body is, an empty range for what has none.
func templateFunctionBody(language, text string, kinds []templateCodeKind, declared, named int) (int, int) {
	if language == templatePython {
		if !strings.HasPrefix(text[declared:], "def") {
			return 0, 0
		}
		_, signature, ok := templateBlock(text, kinds, named, '(', ')')
		if !ok {
			return 0, 0
		}
		line := strings.IndexByte(text[signature:], '\n')
		if line < 0 {
			return signature, len(text)
		}
		margin := strings.LastIndexByte(text[:declared], '\n') + 1
		indent := len(text[margin:declared]) - len(strings.TrimLeft(text[margin:declared], " \t"))
		return signature, templateIndented(text, kinds, signature+line+1, indent)
	}
	start, end, ok := templateBlock(text, kinds, named, '{', '}')
	if !ok || strings.Contains(text[named:start], ";") {
		return 0, 0
	}
	return start, end
}

// Every slip of a body, a kind at a time: a comparison or an operator turned round, a string with one more sign in it,
// and a number or a truth changed.
func templateBodySlips(language, file, text string, kinds []templateCodeKind, start, end int) []templateSeed {
	var turned, words, values []templateSeed
	quotes := "\"`"
	if language == templatePython || language == templateJavascript {
		// elsewhere it holds one character
		quotes += "'"
	}
	for at := start; at < end; at++ {
		if kinds[at] == templateCodeString {
			size := 1
			for at+size < end && kinds[at+size] == templateCodeString {
				size++
			}
			literal := text[at : at+size]
			// one that is a statement of its own is a description
			line := strings.LastIndexByte(text[:at], '\n') + 1
			if quote := literal[len(literal)-1]; 2 < size && strings.IndexByte(quotes, quote) >= 0 && !strings.Contains(literal, "\n") && literal[:1] != literal[1:2] && strings.TrimSpace(text[line:at]) != "" {
				words = append(words, templateSeed{file: file, start: at + size - 1, end: at + size, text: "~" + string(quote)})
			}
			at += size - 1
			continue
		}
		if kinds[at] != templateCodePlain {
			continue
		}
		for _, slip := range templateSlips {
			if strings.HasPrefix(text[at:end], slip[0]) {
				turned = append(turned, templateSeed{file: file, start: at, end: at + len(slip[0]), text: slip[1]})
				break
			}
		}
	}
	plain := []byte(text[start:end])
	for i := range plain {
		if kinds[start+i] != templateCodePlain {
			plain[i] = ' '
		}
	}
	turn := map[string]string{"true": "false", "false": "true", "True": "False", "False": "True"}
	for _, match := range templateLiteral().FindAllIndex(plain, -1) {
		value := string(plain[match[0]:match[1]])
		next := turn[value]
		if next == "" {
			number, err := strconv.Atoi(value)
			if err != nil || match[0] != 0 && plain[match[0]-1] == '.' || match[1] < len(plain) && plain[match[1]] == '.' {
				continue
			}
			next = strconv.Itoa(number + 1)
		}
		values = append(values, templateSeed{file: file, start: start + match[0], end: start + match[1], text: next})
	}
	return slices.Concat(words, turned, values)
}
