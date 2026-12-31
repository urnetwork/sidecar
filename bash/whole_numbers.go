package bash

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// An agent that has "Pier 6" replaced never means the 6 of "Pier 63". In its own commands (Args.Left) s of sed therefore takes
// a number at an end of its pattern for a whole one, wherever it reads a file and not a pipe: a place with one more digit beside it,
// or with a point and a digit, stays as it is, and Left hears of it. A pattern that says itself what may stand there is taken
// as it is written: one that ends in \b, [0-9], a group, a dot or a repeat, or that has a choice in it. So is every pattern in
// a script file and a sed file, and what a script has bash read from its input, since those were written for the real sed.
//
// grep and rg show every line that fits, and InNumbers hears how many have the number only as part of a longer one.

// A place that a replacement of an agent's command left as it was.
type LeftNumber struct {
	// The file by its whole name, and the line as sed had it.
	Name   string
	Number int
	Line   []byte
	// The place that the pattern fits, and what sed would have made of the line there.
	Start, End int
	Instead    []byte
	// The command that takes the place too, for its file to stand behind, "" where the script does more than replace.
	Command string
}

// The lines of a search by an agent's command, some of which have its number only as part of a longer one.
type NumberLines struct {
	Count     int
	LineCount int
	// The same call with -w, which leaves those out.
	Command string
}

// Whether s keeps to whole numbers in this call.
func (self *Call) hasWholeNumbers() bool {
	return self.shell != nil && self.shell.left != nil && self.fromCaller && (self.script == nil || !self.script.hasSourced.Load())
}

// The pattern with nothing of a number beside the digit that it begins or ends in, nil where it has none there. text is the
// pattern as it was read.
func (self regexArgs) wholeNumbers(text string, pattern *regex) (*regex, error) {
	first, last := pattern.node, pattern.node
	if nodes := pattern.node.nodes; pattern.node.operation == regexOpSequence && 0 < len(nodes) {
		first, last = nodes[0], nodes[len(nodes)-1]
	}
	before, _ := utf8.DecodeRuneInString(text)
	after, _ := utf8.DecodeLastRuneInString(text)
	self.numberBefore = first.operation == regexOpSet && unicode.IsDigit(before)
	self.numberAfter = last.operation == regexOpSet && unicode.IsDigit(after)
	if !self.numberBefore && !self.numberAfter {
		return nil, nil
	}
	return self.compile(text)
}

// node with nothing of a number beside it, on the sides that ask for it.
func (self regexArgs) besideNumbers(node *regexNode) *regexNode {
	digit, point := regexSetNode(regexTables(`\p{Nd}`, unicode.Nd)), regexSetNode(regexCharacter('.'))
	isnt := func(behind bool, nodes ...*regexNode) *regexNode {
		return &regexNode{operation: regexOpLook, negative: true, behind: behind, least: len(nodes), most: len(nodes), nodes: []*regexNode{regexSequence(nodes...)}}
	}
	nodes := []*regexNode{node}
	if self.numberBefore {
		nodes = append([]*regexNode{isnt(true, digit), isnt(true, digit, point)}, nodes...)
	}
	if self.numberAfter {
		nodes = append(nodes, isnt(false, digit), isnt(false, point, digit))
	}
	return regexSequence(nodes...)
}

// The places of a line that s takes, with those that it leaves and that the real one would have taken.
func (self *sedRun) numberPlaces(pattern *regex, most int) (places [][]int, left [][]int) {
	places = pattern.FindAllSubmatchIndex(self.pattern.text, most)
	if pattern.whole == nil || !self.inPlace && self.name == "-" {
		return places, nil
	}
	for _, place := range places {
		if !self.isWhole(pattern.whole, place) {
			left = append(left, place)
		}
	}
	if len(left) == 0 {
		return places, nil
	}
	return pattern.whole.FindAllSubmatchIndex(self.pattern.text, most), left
}

// Whether nothing of a number stands beside a place, where the pattern asks for that.
func (self *sedRun) isWhole(pattern *regex, place []int) bool {
	text := self.pattern.text
	before, after := text[:place[0]], text[place[1]:]
	if pattern.numberBefore {
		one, size := utf8.DecodeLastRune(before)
		further, _ := utf8.DecodeLastRune(before[:len(before)-size])
		if unicode.IsDigit(one) || one == '.' && unicode.IsDigit(further) {
			return false
		}
	}
	if pattern.numberAfter {
		one, size := utf8.DecodeRune(after)
		further, _ := utf8.DecodeRune(after[size:])
		if unicode.IsDigit(one) || one == '.' && unicode.IsDigit(further) {
			return false
		}
	}
	return true
}

// Tells of the places that command leaves in the line at hand.
func (self *sedRun) tellLeft(command *sedCommand, pattern *regex, left [][]int) {
	for _, place := range left {
		text := self.pattern.text
		instead := command.put(slices.Clone(text[:place[0]]), text, place, self.call.unicode())
		self.call.shell.left(&LeftNumber{Name: self.call.Path(self.name), Number: self.number, Line: text, Start: place[0], End: place[1],
			Instead: append(instead, text[place[1]:]...), Command: self.asWritten(command, pattern.whole)})
	}
}

// The call of sed that makes a replacement as its pattern is written: its digits at the ends stand in brackets.
func (self *sedRun) asWritten(command *sedCommand, pattern *regex) string {
	source := command.source
	if source == "" || command.occurrence != 0 || slices.ContainsFunc(self.commands, func(command *sedCommand) bool { return command.name != 's' || command.from != nil }) {
		return ""
	}
	if after, size := utf8.DecodeLastRuneInString(source); pattern.numberAfter {
		if strings.Contains(source[max(0, len(source)-4):], `\`) {
			// the digit may be a character's number
			return ""
		}
		source = source[:len(source)-size] + "[" + string(after) + "]"
	}
	if before, size := utf8.DecodeRuneInString(source); pattern.numberBefore && unicode.IsDigit(before) {
		source = "[" + string(before) + "]" + source[size:]
	}
	flags, options := "", "-i"
	if command.folds {
		flags += "I"
	}
	if command.global {
		flags += "g"
	}
	if self.extended {
		options += " -E"
	}
	mark := command.delimiter
	return "sed " + options + " " + self.call.quoteName(strings.Join([]string{"s", source, command.sourceTo, flags}, mark))
}

// Counts what a search finds. Nil counts nothing.
type numberSearch struct {
	call  *Call
	whole *regex
	lines NumberLines
}

// The count of a search for one pattern in files, nil for a search that has none.
func (self *Call) numberSearch(how regexArgs, patterns []string, places []string) *numberSearch {
	if !self.hasWholeNumbers() || self.shell.inNumbers == nil || how.words || how.whole || len(patterns) != 1 || slices.Equal(places, []string{"-"}) || len(places) == 0 && self.HasInput() {
		return nil
	}
	pattern, err := how.compile(patterns[0])
	if err != nil {
		return nil
	}
	whole, err := how.wholeNumbers(patterns[0], pattern)
	if err != nil || whole == nil {
		return nil
	}
	return &numberSearch{call: self, whole: whole}
}

func (self *numberSearch) found(line []byte) {
	if self == nil {
		return
	}
	if self.lines.LineCount += 1; !self.whole.Match(line) {
		self.lines.Count += 1
	}
}

// Tells of a search that found the number both ways.
func (self *numberSearch) end() {
	if self == nil || self.lines.Count == 0 || self.lines.Count == self.lines.LineCount {
		return
	}
	words := []string{self.call.Name, "-w"}
	for _, word := range self.call.Args {
		words = append(words, self.call.quoteName(word))
	}
	self.lines.Command = strings.Join(words, " ")
	self.call.shell.inNumbers(&self.lines)
}
