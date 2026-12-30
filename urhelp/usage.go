package urhelp

import (
	"slices"
	"strings"
)

// How a command begins as a person types it.
const usageProgram = "ur "

// One command of ur or one below it, with its usage lines taken apart.
type Command struct {
	// The words that select it: mail, or mail and list.
	Path []string
	// One line of the command's own registration, for a command that has no text yet. "" below a command.
	Summary string
	// The usage lines that these words alone select, in the usage's order. None where only commands below it run.
	Forms []*Form
	// The commands below it, in the usage's order.
	Commands []*Command
}

// One usage line taken apart.
type Form struct {
	// The line as it prints, "ur mail list [--unread] [--json]".
	Text string
	// Its options, each once.
	Options []*Option
	// Its fixed words past the command's, as the on and off of "(on | off)". A lone [list] is none, since it changes nothing.
	Words []string
	// Its arguments, as "<id>", each once. An option's value is none.
	Arguments []string

	parts *usagePart
}

// One option of a usage line.
type Option struct {
	// With its dashes: --network, -m.
	Name string
	// The form of its value, "" for none: <net>.
	Value string
	// The value may be left out, as in --enclave[=<name>].
	Bare bool
}

// The command name with the usage lines of its registration, each two spaces in. Any other line is prose, and left out.
func NewCommand(name string, usage string, summary string) *Command {
	command := &Command{Path: []string{name}, Summary: summary}
	command.AddUsage(usage)
	return command
}

// Adds usage lines, each to the command its words select, which is made where it isn't there yet.
func (self *Command) AddUsage(usage string) {
	for line := range strings.SplitSeq(usage, "\n") {
		words, ok := strings.CutPrefix(line, entryIndent+usageProgram)
		if !ok {
			continue
		}
		line = strings.TrimSpace(line)
		parts := parseUsage(words)
		path := parts.path()
		if len(path) == 0 || path[0] != self.Path[0] {
			continue
		}
		self.make(path).addForm(line, parts, len(path))
	}
}

func (self *Command) addForm(line string, parts *usagePart, wordCount int) {
	if slices.ContainsFunc(self.Forms, func(form *Form) bool { return form.Text == line }) {
		return
	}
	self.Forms = append(self.Forms, newForm(line, &usagePart{kind: parts.kind, parts: parts.parts[wordCount:]}))
}

func newForm(text string, parts *usagePart) *Form {
	form := &Form{Text: text, parts: parts}
	parts.walk(func(part *usagePart) {
		switch part.kind {
		case usageOption:
			option := &Option{Name: part.text, Value: part.value, Bare: part.bare}
			if !slices.ContainsFunc(form.Options, func(other *Option) bool { return *option == *other }) {
				form.Options = append(form.Options, option)
			}
		case usageArgument:
			for _, name := range placeholders(part.text) {
				if !slices.Contains(form.Arguments, name) {
					form.Arguments = append(form.Arguments, name)
				}
			}
		case usageWord:
			if !slices.Contains(form.Words, part.text) {
				form.Words = append(form.Words, part.text)
			}
		}
	})
	for _, part := range parts.parts {
		if alone := part.only(); part.kind == usageOptional && alone != nil && (alone.text == "list" || alone.text == "ls") {
			form.Words = slices.DeleteFunc(form.Words, func(word string) bool { return word == alone.text })
		}
	}
	return form
}

// Each <name> of an argument, as the two of ur://<net>/id:<repo>.
func placeholders(text string) []string {
	names := []string{}
	for {
		start := strings.IndexByte(text, '<')
		if start < 0 {
			return names
		}
		length := strings.IndexByte(text[start:], '>') + 1
		if length < 1 {
			return names
		}
		names, text = append(names, text[start:start+length]), text[start+length:]
	}
}

// Whether the line has an option of this name.
func (self *Form) has(name string) bool {
	return slices.ContainsFunc(self.Options, func(option *Option) bool { return option.Name == name })
}

// The command at path, which begins with self's own, made with those on the way.
func (self *Command) make(path []string) *Command {
	current := self
	for at := len(self.Path); at < len(path); at += 1 {
		next := current.below(path[at])
		if next == nil {
			next = &Command{Path: slices.Clone(path[:at+1])}
			current.Commands = append(current.Commands, next)
		}
		current = next
	}
	return current
}

func (self *Command) below(word string) *Command {
	at := slices.IndexFunc(self.Commands, func(command *Command) bool { return command.Path[len(command.Path)-1] == word })
	if at < 0 {
		return nil
	}
	return self.Commands[at]
}

// As a person types it: "ur mail list".
func (self *Command) Name() string {
	return usageProgram + strings.Join(self.Path, " ")
}

// It and every command below it.
func (self *Command) All() []*Command {
	commands := []*Command{self}
	for _, command := range self.Commands {
		commands = append(commands, command.All()...)
	}
	return commands
}

// The command that args, the words past ur, are for: as far down as they name one. rest is the words after its own, with
// no option among them and none of an option's values. Both end at a lone --.
func (self *Command) Match(args []string) (command *Command, rest []string) {
	forms := []*Form{}
	for _, command := range self.All() {
		forms = append(forms, command.Forms...)
	}
	words, _ := splitWords(args, forms)
	command, count := self, min(1, len(words))
	for count < len(words) {
		next := command.below(words[count])
		if next == nil {
			break
		}
		command, count = next, count+1
	}
	// an option of one name may take a value in one command alone
	words, _ = splitWords(args, slices.Concat(command.Forms, forms))
	return command, words[min(count, len(words)):]
}

// An option as it was given.
type givenOption struct {
	name     string
	value    string
	hasValue bool
}

// args as words and options, up to a lone --. An option that takes a value in the first of forms to have it takes the next
// word as it, where none is joined to it.
func splitWords(args []string, forms []*Form) (words []string, options []*givenOption) {
	for at := 0; at < len(args); at += 1 {
		word := args[at]
		if word == "--" {
			break
		}
		if !strings.HasPrefix(word, "-") || word == "-" {
			words = append(words, word)
			continue
		}
		if isHelpWord(word) {
			continue
		}
		option := &givenOption{}
		option.name, option.value, option.hasValue = strings.Cut(word, "=")
		if !option.hasValue && takesNext(option.name, forms) && at+1 < len(args) && !strings.HasPrefix(args[at+1], "-") {
			at += 1
			option.value, option.hasValue = args[at], true
		}
		options = append(options, option)
	}
	return words, options
}

// Whether the first of forms with the option gives it a value that can't be left out.
func takesNext(name string, forms []*Form) bool {
	for _, form := range forms {
		for _, option := range form.Options {
			if option.Name == name {
				return option.Value != "" && !option.Bare
			}
		}
	}
	return false
}

type usageKind int

const (
	usageAll usageKind = iota
	usageOptional
	usageChoice
	usageWord
	usageArgument
	usageOption
)

// A part of a usage line: all of its parts, any of them or none, one of them, or a word, an argument or an option.
type usagePart struct {
	kind  usageKind
	parts []*usagePart
	text  string
	// An option's.
	value   string
	bare    bool
	repeats bool
}

func (self *usagePart) walk(visit func(part *usagePart)) {
	visit(self)
	for _, part := range self.parts {
		part.walk(visit)
	}
}

// The one word that is all of it, nil for more or for another kind.
func (self *usagePart) only() *usagePart {
	if self.kind == usageWord {
		return self
	}
	if len(self.parts) == 1 {
		return self.parts[0].only()
	}
	return nil
}

// The fixed words it begins with.
func (self *usagePart) path() []string {
	path := []string{}
	for _, part := range self.parts {
		if part.kind != usageWord {
			break
		}
		path = append(path, part.text)
	}
	return path
}

// The fewest and the most words that stand for it, the most below 0 for no end.
func (self *usagePart) wordCounts() (fewest int, most int) {
	switch self.kind {
	case usageWord, usageArgument:
		fewest, most = 1, 1
	case usageChoice:
		for at, part := range self.parts {
			partFewest, partMost := part.wordCounts()
			if fewest = min(fewest, partFewest); at == 0 {
				fewest = partFewest
			}
			if most = max(most, partMost); partMost < 0 {
				most = -1
				break
			}
		}
	case usageAll, usageOptional:
		for _, part := range self.parts {
			partFewest, partMost := part.wordCounts()
			fewest += partFewest
			if partMost < 0 || most < 0 {
				most = -1
			} else {
				most += partMost
			}
		}
		if self.kind == usageOptional {
			fewest = 0
		}
	}
	if self.repeats && most != 0 {
		most = -1
	}
	return fewest, most
}

// Takes a usage line's text past "ur " apart.
func parseUsage(text string) *usagePart {
	reader := &usageReader{text: text}
	return reader.read(0)
}

type usageReader struct {
	text string
	at   int
}

// Reads up to end, the closing bracket, or the text's end for 0.
func (self *usageReader) read(end byte) *usagePart {
	choices := []*usagePart{{kind: usageAll}}
	for self.at < len(self.text) {
		current := choices[len(choices)-1]
		c := self.text[self.at]
		switch {
		case c == end:
			self.at += 1
			return joinChoices(choices)
		case c == ' ':
			self.at += 1
		case c == '|':
			self.at += 1
			choices = append(choices, &usagePart{kind: usageAll})
		case strings.HasPrefix(self.text[self.at:], "..."):
			self.at += len("...")
			if 0 < len(current.parts) {
				current.parts[len(current.parts)-1].repeats = true
			}
		case c == '[':
			self.at += 1
			current.parts = append(current.parts, &usagePart{kind: usageOptional, parts: []*usagePart{self.read(']')}})
		case c == '(':
			self.at += 1
			current.parts = append(current.parts, self.read(')'))
		case c == '<' && strings.HasPrefix(self.text[self.at:], "< "):
			// a file on standard input
			self.at = len(self.text)
		default:
			self.word(current)
		}
	}
	return joinChoices(choices)
}

func joinChoices(choices []*usagePart) *usagePart {
	if len(choices) == 1 {
		return choices[0]
	}
	return &usagePart{kind: usageChoice, parts: choices}
}

// Reads one word, argument or option. A bracket after an option's name is the form of its value: --enclave[=<name>].
func (self *usageReader) word(current *usagePart) {
	start, depth, isOption := self.at, 0, self.text[self.at] == '-'
	for ; self.at < len(self.text); self.at += 1 {
		c := self.text[self.at]
		switch {
		case c == '<' || c == '[' && isOption && strings.HasPrefix(self.text[self.at:], "[="):
			depth += 1
		case (c == '>' || c == ']' && isOption) && 0 < depth:
			depth -= 1
			continue
		}
		if depth == 0 && (strings.IndexByte(" []()|", c) >= 0 || strings.HasPrefix(self.text[self.at:], "...")) {
			break
		}
	}
	word := self.text[start:self.at]
	switch {
	case word == "-" || word == "--":
		current.parts = append(current.parts, &usagePart{kind: usageAll})
	case isOption:
		current.parts = append(current.parts, self.option(word))
	case strings.Contains(word, "<"):
		current.parts = append(current.parts, &usagePart{kind: usageArgument, text: word})
	default:
		current.parts = append(current.parts, &usagePart{kind: usageWord, text: word})
	}
}

// word as an option: --name, --name=<value>, --name[=<value>], -U<n>, or one whose value is the next word.
func (self *usageReader) option(word string) *usagePart {
	option := &usagePart{kind: usageOption, text: word}
	if at := strings.IndexAny(word, "=[<"); 1 < at {
		option.text, option.value = word[:at], strings.Trim(strings.TrimPrefix(word[at:], "["), "=")
		if word[at] == '[' {
			option.value, option.bare = strings.TrimSuffix(option.value, "]"), true
		}
		return option
	}
	if rest := self.text[self.at:]; strings.HasPrefix(rest, " <") && !strings.HasPrefix(rest, " < ") {
		if end := strings.IndexByte(rest, '>'); 0 < end {
			option.value = rest[1 : end+1]
			self.at += end + 1
		}
	}
	return option
}
