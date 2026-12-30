// Package urhelptest says what ur's help texts lack and have wrong, held to the program's own usage lines. The command's
// tests use it, and so does the check that a writer runs, which reads the usage lines from a file.
package urhelptest

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/urhelp"
)

// What kind of thing a finding is.
const (
	// A command has no text.
	KindNoText = "no text"
	// A text lacks something that it has to have.
	KindMissing = "missing"
	// A text names what ur doesn't have.
	KindUnknown = "unknown"
	// A line of the page is wider than the page.
	KindTooWide = "too wide"
	// An example, or the file itself, doesn't read.
	KindNotParsed = "not parsed"
	// The text is not as the others are.
	KindForm = "form"
)

// One thing that a text lacks or has wrong.
type Finding struct {
	File string
	// 0 for the whole file.
	Line    int
	Kind    string
	Problem string
}

func (self *Finding) String() string {
	place := self.File
	if 0 < self.Line {
		place = fmt.Sprintf("%s:%d", place, self.Line)
	}
	return fmt.Sprintf("%s: %s: %s", place, self.Kind, self.Problem)
}

// A command as ur registers it, with every usage line there is for it.
type Usage struct {
	Name    string `json:"name"`
	Usage   string `json:"usage"`
	Summary string `json:"summary"`
	// Its words go to another program or to a parser of their own, and not to the usage lines'.
	Raw bool `json:"raw,omitempty"`
}

// The commands of usages, by name.
func Commands(usages []*Usage) map[string]*urhelp.Command {
	commands := map[string]*urhelp.Command{}
	for _, usage := range usages {
		commands[usage.Name] = urhelp.NewCommand(usage.Name, usage.Usage, usage.Summary)
	}
	return commands
}

type Args struct {
	Book *urhelp.Book
	// What reading the book said.
	ReadErr  error
	Commands map[string]*urhelp.Command
	// Reads words, those past ur, as the command itself does, and says why it can't take them.
	Parse func(words []string) error
}

const (
	leastExampleCount, mostExampleCount = 2, 5
	mostAlsoCount                       = 3
	mostBodyLineCount                   = 14
)

type checker struct {
	*Args
	findings []*Finding
}

// Every finding, by file and line.
func Check(args *Args) []*Finding {
	self := &checker{Args: args}
	self.readErrors()
	known := map[string]bool{}
	for _, name := range slices.Sorted(keys(args.Commands)) {
		root := args.Commands[name]
		for _, command := range root.All() {
			known[strings.Join(command.Path, " ")] = true
			self.command(root, command)
		}
	}
	for key := range args.Book.Texts {
		if !known[key] {
			self.add(urhelp.FileName(strings.Fields(key)), 0, KindUnknown, "there is no command ur %s", key)
		}
	}
	self.groups()
	slices.SortStableFunc(self.findings, func(a *Finding, b *Finding) int {
		if order := strings.Compare(a.File, b.File); order != 0 {
			return order
		}
		return a.Line - b.Line
	})
	return self.findings
}

func keys(commands map[string]*urhelp.Command) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for name := range commands {
			if !yield(name) {
				return
			}
		}
	}
}

func (self *checker) add(file string, line int, kind string, format string, values ...any) {
	self.findings = append(self.findings, &Finding{File: file, Line: line, Kind: kind, Problem: fmt.Sprintf(format, values...)})
}

func (self *checker) readErrors() {
	joined, ok := self.ReadErr.(interface{ Unwrap() []error })
	switch {
	case self.ReadErr == nil:
	case ok:
		for _, err := range joined.Unwrap() {
			inner := &checker{Args: &Args{ReadErr: err}}
			if _, more := err.(interface{ Unwrap() []error }); more {
				inner.readErrors()
				self.findings = append(self.findings, inner.findings...)
			} else {
				self.readError(err)
			}
		}
	default:
		self.readError(self.ReadErr)
	}
}

func (self *checker) readError(err error) {
	if problem, ok := err.(*urhelp.TextError); ok {
		self.add(problem.File, problem.Line, KindNotParsed, "%s", problem.Problem)
		return
	}
	self.add("", 0, KindNotParsed, "%s", err)
}

func (self *checker) command(root *urhelp.Command, command *urhelp.Command) {
	file, text := urhelp.FileName(command.Path), self.Book.Text(command.Path)
	if text == nil {
		self.add(file, 0, KindNoText, "%s", command.Name())
		return
	}
	self.summary(file, root, command, text)
	if strings.TrimSpace(text.Body) == "" {
		self.add(file, 0, KindMissing, "sentences between the first line and the lists: what it does, what it acts on, what a person has to allow")
	}
	if count := strings.Count(text.Body, "\n") + 1; mostBodyLineCount < count {
		self.add(file, 0, KindForm, "%d lines of sentences: at most %d", count, mostBodyLineCount)
	}
	self.options(file, root, command, text)
	self.examples(file, root, command, text)
	if mostAlsoCount < len(text.SeeAlso) {
		self.add(file, 0, KindForm, "%d commands under See also: at most %d", len(text.SeeAlso), mostAlsoCount)
	}
	for _, also := range text.SeeAlso {
		if self.find(also) == nil {
			self.add(file, 0, KindUnknown, "See also names ur %s, which isn't there", strings.Join(also, " "))
		} else if slices.Equal(also, command.Path) {
			self.add(file, 0, KindForm, "See also names the command itself")
		}
	}
	for line := range strings.SplitSeq(self.Book.Page(root, command), "\n") {
		if urhelp.PageWidth < utf8.RuneCountInString(line) {
			self.add(file, 0, KindTooWide, "%d columns, at most %d: %q", utf8.RuneCountInString(line), urhelp.PageWidth, line)
		}
	}
	self.wording(file, command, text)
}

// The command of these words, nil for none.
func (self *checker) find(words []string) *urhelp.Command {
	if len(words) == 0 || self.Commands[words[0]] == nil {
		return nil
	}
	command, rest := self.Commands[words[0]].Match(words)
	if 0 < len(rest) {
		return nil
	}
	return command
}

func (self *checker) summary(file string, root *urhelp.Command, command *urhelp.Command, text *urhelp.Text) {
	if strings.HasSuffix(text.Summary, ".") {
		self.add(file, 1, KindForm, "the first line has no full stop at its end")
	}
	// it is one line of the list that it stands in
	width := 0
	siblings := []string{}
	if len(command.Path) == 1 {
		for name := range self.Commands {
			siblings = append(siblings, name)
		}
	} else {
		above, _ := root.Match(command.Path[:len(command.Path)-1])
		for _, below := range above.Commands {
			siblings = append(siblings, below.Path[len(below.Path)-1])
		}
	}
	for _, name := range siblings {
		width = max(width, len(name))
	}
	name := command.Name() + ": "
	most := min(urhelp.PageWidth-width-4, urhelp.PageWidth-len(name))
	if length := utf8.RuneCountInString(text.Summary); most < length {
		self.add(file, 1, KindTooWide, "%d characters after %q: at most %d, so that it is one line in the lists too", length, strings.TrimSpace(name), most)
	}
}

// Whether what an option or argument is of a command that hands its words on, as ur rg does.
func passes(form *urhelp.Form) bool {
	return slices.ContainsFunc(form.Arguments, func(name string) bool { return name == "<option>" || strings.HasSuffix(name, "-argument>") })
}

func (self *checker) options(file string, root *urhelp.Command, command *urhelp.Command, text *urhelp.Text) {
	explained := map[string]bool{}
	for _, entry := range slices.Concat(text.Commands, text.Options) {
		form := entry.Form()
		if entry.Text == "" {
			self.add(file, entry.Line, KindMissing, "%q has no text: two spaces after it, or on the next line further in", entry.Term)
		}
		names := append(slices.Clone(form.Words), form.Arguments...)
		for _, option := range form.Options {
			names = append(names, option.Name)
			used := uses(command, option.Name)
			if used == nil {
				self.add(file, entry.Line, KindUnknown, "%s has no option %s", command.Name(), option.Name)
			} else if used.Value != "" && option.Value == "" && !used.Bare {
				self.add(file, entry.Line, KindMissing, "%s without the form of its value: %s", option.Name, used.Term())
			} else if used.Value == "" && option.Value != "" {
				self.add(file, entry.Line, KindUnknown, "%s takes no value", option.Name)
			}
		}
		for _, name := range names {
			if explained[name] && strings.HasPrefix(name, "-") {
				self.add(file, entry.Line, KindForm, "%s is there twice", name)
			}
			explained[name] = true
		}
		for _, word := range form.Words {
			if !slices.ContainsFunc(command.Forms, func(form *urhelp.Form) bool { return slices.Contains(form.Words, word) }) {
				self.add(file, entry.Line, KindUnknown, "%q is no word of %s's usage", word, command.Name())
			}
		}
	}
	lacks := func(name string, what string) {
		if !explained[name] {
			explained[name] = true
			self.add(file, 0, KindMissing, "%s: %s", what, name)
		}
	}
	for _, form := range command.Forms {
		for _, option := range form.Options {
			if self.Book.Inherited(command, option.Name) == nil {
				lacks(option.Name, "an option without its entry under Options")
			}
		}
		for _, word := range form.Words {
			lacks(word, "a word of the usage without its entry under Commands or Options")
		}
		for _, argument := range form.Arguments {
			if !strings.Contains(text.Body, argument) && !passes(form) && self.Book.Inherited(command, argument) == nil {
				lacks(argument, "an argument without its entry under Options, or its name in the sentences")
			}
		}
	}
}

// The option of this name in command's usage lines, or in those of a command below it.
func uses(command *urhelp.Command, name string) *urhelp.Option {
	for _, command := range command.All() {
		for _, form := range command.Forms {
			for _, option := range form.Options {
				if option.Name == name {
					return option
				}
			}
		}
	}
	return nil
}

func (self *checker) examples(file string, root *urhelp.Command, command *urhelp.Command, text *urhelp.Text) {
	least := leastExampleCount
	if len(command.Forms) == 1 && !self.varies(command, command.Forms[0]) {
		least = 1
	}
	if count := len(text.Examples); count < least {
		self.add(file, 0, KindMissing, "%d examples: at least %d", count, least)
	} else if mostExampleCount < count {
		self.add(file, 0, KindForm, "%d examples: at most %d", count, mostExampleCount)
	}
	for _, example := range text.Examples {
		if example.Text == "" {
			self.add(file, example.Line, KindMissing, "what the example does, on the line below it and further in")
		}
		if strings.ContainsAny(example.Term, "<>") && placeholder(example.Term) {
			self.add(file, example.Line, KindForm, "an example works as it stands, with a made-up value for each <name>")
		}
		if width := utf8.RuneCountInString(example.Term) + 2; urhelp.PageWidth < width {
			self.add(file, example.Line, KindTooWide, "the example is %d columns wide: at most %d", width, urhelp.PageWidth)
		}
		commands, err := splitLine(example.Term)
		if err != nil {
			self.add(file, example.Line, KindNotParsed, "%s", err)
			continue
		}
		isAbout := false
		for _, words := range commands {
			if len(words) == 0 || words[0] != "ur" {
				continue
			}
			words = words[1:]
			if len(words) == 0 || self.Commands[words[0]] == nil {
				self.add(file, example.Line, KindUnknown, "there is no command ur %s", strings.Join(words, " "))
				continue
			}
			other := self.Commands[words[0]]
			for _, below := range command.All() {
				match, _ := other.Match(words)
				isAbout = isAbout || match != nil && slices.Equal(match.Path, below.Path)
			}
			if err := self.Parse(words); err != nil {
				self.add(file, example.Line, KindNotParsed, "%s", err)
			}
		}
		if !isAbout {
			self.add(file, example.Line, KindForm, "the example has no %s", command.Name())
		}
	}
}

// Why root's words, which command is for, have an option that none of its usage lines has. It is what a check without the
// program can say of a command that reads its own words.
func CheckOptions(root *urhelp.Command, command *urhelp.Command, words []string) error {
	apart := []string{}
	for _, word := range words {
		if own := uses(&urhelp.Command{Path: root.Path, Forms: root.Forms}, word); own == nil {
			// git's own options, before the command's, are for each
			apart = append(apart, shortOptions(command, word)...)
		}
	}
	if problem := urhelp.OptionProblem(root, command, apart); problem != "" {
		return errors.New(problem)
	}
	return nil
}

// word with each short option in it on its own, as git takes -am, -U3 and -5.
func shortOptions(command *urhelp.Command, word string) []string {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' || uses(command, word) != nil {
		return []string{word}
	}
	if strings.Trim(word[1:], "0123456789") == "" && uses(command, "-<count>") != nil {
		return []string{"-<count>"}
	}
	apart := []string{}
	for at := 1; at < len(word); at += 1 {
		option := uses(command, "-"+word[at:at+1])
		if option == nil {
			return []string{word}
		}
		if apart = append(apart, option.Name); option.Value != "" {
			if at+1 < len(word) {
				apart = append(apart, word[at+1:])
			}
			break
		}
	}
	return apart
}

// Whether a usage line has anything to choose but what every command has.
func (self *checker) varies(command *urhelp.Command, form *urhelp.Form) bool {
	return 0 < len(form.Arguments)+len(form.Words) || slices.ContainsFunc(form.Options, func(option *urhelp.Option) bool {
		return !slices.ContainsFunc(self.Book.Options, func(entry *urhelp.Entry) bool {
			return uses(command, option.Name) != nil && entryHas(entry, option.Name)
		})
	})
}

func entryHas(entry *urhelp.Entry, name string) bool {
	return slices.ContainsFunc(entry.Form().Options, func(option *urhelp.Option) bool { return option.Name == name })
}

// Whether text has a <name> in it.
func placeholder(text string) bool {
	_, rest, _ := strings.Cut(text, "<")
	name, _, closed := strings.Cut(rest, ">")
	return closed && name != "" && !strings.ContainsAny(name, " ") && strings.IndexFunc(name, func(c rune) bool { return !unicode.IsLetter(c) && c != '_' && c != '-' }) < 0
}

// Commands whose text may speak of the daemon, which ur stands for elsewhere.
var daemonCommands = []string{"daemon", "app-daemon", "install-daemon", "uninstall-daemon"}

func (self *checker) wording(file string, command *urhelp.Command, text *urhelp.Text) {
	said := []*urhelp.Entry{{Text: text.Summary, Line: 1}, {Text: text.Body}}
	for _, entry := range slices.Concat(text.Commands, text.Options, text.Examples) {
		said = append(said, entry)
	}
	for _, entry := range said {
		whole := entry.Term + " " + entry.Text
		if at := strings.IndexFunc(whole, func(c rune) bool { return unicode.MaxASCII < c }); 0 <= at {
			c, _ := utf8.DecodeRuneInString(whole[at:])
			self.add(file, entry.Line, KindForm, "the character %q: plain ASCII alone", c)
		}
		bare := whole
		for _, name := range daemonCommands {
			bare = strings.ReplaceAll(bare, "ur "+name, "")
		}
		if strings.Contains(strings.ToLower(bare), "daemon") && !slices.Contains(daemonCommands, command.Path[0]) {
			self.add(file, entry.Line, KindForm, "says daemon, where ur will do")
		}
	}
}

// Every command in one group of ur -h.
func (self *checker) groups() {
	const file = "_ur.txt"
	seen := map[string]bool{}
	for _, group := range self.Book.Groups {
		for _, name := range group.Names {
			if self.Commands[name] == nil {
				self.add(file, 0, KindUnknown, "%q names ur %s, which isn't there", group.Title, name)
			}
			if seen[name] {
				self.add(file, 0, KindForm, "ur %s is there twice", name)
			}
			seen[name] = true
		}
	}
	for name := range self.Commands {
		if !seen[name] {
			self.add(file, 0, KindMissing, "no group has ur %s", name)
		}
	}
}

// The commands of one line of a shell, each as its words. What a redirection names is no word of one.
func splitLine(line string) ([][]string, error) {
	commands, words := [][]string{}, []string{}
	word, isWord, quote, isFile := strings.Builder{}, false, rune(0), false
	endWord := func() {
		if isWord && !isFile {
			words = append(words, word.String())
		}
		if isWord {
			isFile = false
		}
		word.Reset()
		isWord = false
	}
	escaped := false
	for _, c := range line {
		switch {
		case escaped:
			word.WriteRune(c)
			escaped = false
		case c == '\\' && quote != '\'':
			escaped, isWord = true, true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote, isWord = c, true
		case c == ' ':
			endWord()
		case c == '|' || c == ';' || c == '&':
			endWord()
			commands, words, isFile = append(commands, words), []string{}, false
		case c == '<' || c == '>':
			if isWord && strings.Trim(word.String(), "0123456789") == "" {
				// the number of a stream
				word.Reset()
				isWord = false
			}
			endWord()
			isFile = true
		default:
			word.WriteRune(c)
			isWord = true
		}
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("a quote of the example doesn't end")
	}
	endWord()
	return append(commands, words), nil
}
