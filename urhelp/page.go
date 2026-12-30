package urhelp

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// The widest a column of terms gets. The text of a longer term begins on the next line.
	termWidth = 26
	// How far in the text below an example is.
	exampleIndent = "      "
	// How far in a usage line goes on.
	usageIndent = "      "
)

// What ur prints of command, which is root or below it: its text, or while it has none its usage lines alone.
func (self *Book) Page(root *Command, command *Command) string {
	page := &pageWriter{}
	text := self.Text(command.Path)
	if text == nil {
		text = &Text{Command: command.Path, Summary: command.Summary}
	}
	title := command.Name()
	if text.Summary != "" {
		title += ": " + text.Summary
	}
	page.paragraph(title)
	page.heading("Usage:")
	page.usage(command)
	if text.Body != "" {
		page.line("")
		page.line(text.Body)
	}
	page.entries(headingCommands, self.commandEntries(command, text))
	page.entries(headingOptions, self.optionEntries(command))
	page.examples(text.Examples)
	page.entries(headingSeeAlso, self.alsoEntries(text))
	if 0 < len(command.Commands) {
		page.line("")
		page.paragraph(command.Name() + " <command> -h tells about one of them.")
	}
	return page.String()
}

// command's page where its usage line is another one, as an agent's in a run is: with the options and the examples that fit
// this line alone.
func (self *Book) PageForUsage(root *Command, command *Command) string {
	text := *self.Text(command.Path)
	book := *self
	book.Texts = maps.Clone(self.Texts)
	book.Texts[strings.Join(command.Path, " ")] = &text
	text.Examples = slices.DeleteFunc(slices.Clone(text.Examples), func(example *Entry) bool {
		_, options := splitWords(strings.Fields(example.Term), nil)
		return slices.ContainsFunc(options, func(option *givenOption) bool { return !command.has(option.name) })
	})
	text.Options = slices.DeleteFunc(slices.Clone(text.Options), func(entry *Entry) bool {
		options := entry.Form().Options
		return 0 < len(options) && !slices.ContainsFunc(options, func(option *Option) bool { return command.has(option.Name) })
	})
	return book.Page(root, command)
}

// The command's own usage lines, each in lines of a page's width, or the form of the commands below it.
func (self *Command) Usage() string {
	page := &pageWriter{}
	page.usage(self)
	return page.String()
}

// What each command below command is for, in its own words, after the ones the text names itself.
func (self *Book) commandEntries(command *Command, text *Text) []*Entry {
	entries := slices.Clone(text.Commands)
	for _, below := range command.Commands {
		entries = append(entries, &Entry{Term: below.Path[len(below.Path)-1], Text: self.Summary(below)})
	}
	return entries
}

// What command is for, in one line, "" where nothing says it yet.
func (self *Book) Summary(command *Command) string {
	if text := self.Text(command.Path); text != nil {
		return text.Summary
	}
	return command.Summary
}

// What command's text has under Options, and what only a text above it or the shared ones have for the arguments and
// options of its usage lines. A command that runs by itself shows no option that only the commands below it take.
func (self *Book) optionEntries(command *Command) []*Entry {
	entries := []*Entry{}
	explained := map[string]bool{}
	add := func(entry *Entry) {
		if !slices.Contains(entries, entry) {
			entries = append(entries, entry)
		}
		for _, name := range entry.Form().names() {
			explained[name] = true
		}
	}
	said := ""
	if text := self.Text(command.Path); text != nil {
		said = text.Body
		for _, entry := range text.Options {
			options := entry.Form().Options
			if len(options) == 0 || len(command.Forms) == 0 || slices.ContainsFunc(options, func(option *Option) bool { return command.has(option.Name) }) {
				add(entry)
			}
		}
	}
	for _, form := range command.Forms {
		for _, argument := range form.Arguments {
			if entry := self.Inherited(command, argument); entry != nil && !explained[argument] && !strings.Contains(said, argument) {
				add(entry)
			}
		}
	}
	for _, form := range command.Forms {
		for _, option := range form.Options {
			if explained[option.Name] {
				continue
			}
			entry := self.Inherited(command, option.Name)
			if entry != nil && len(entry.Form().Options) == 1 {
				// the value under the name that the line gives it
				entry = &Entry{Term: option.Term(), Text: entry.Text}
			}
			if entry != nil {
				add(entry)
			}
		}
	}
	return entries
}

// The names of its options and its arguments.
func (self *Form) names() []string {
	names := slices.Clone(self.Arguments)
	for _, option := range self.Options {
		names = append(names, option.Name)
	}
	return names
}

// As a list has it: --network=<net>, -m <message>.
func (self *Option) Term() string {
	switch {
	case self.Value == "":
		return self.Name
	case self.Bare:
		return self.Name + "[=" + self.Value + "]"
	case strings.HasPrefix(self.Name, "--"):
		return self.Name + "=" + self.Value
	}
	return self.Name + " " + self.Value
}

// Whether one of command's own usage lines has the option.
func (self *Command) has(name string) bool {
	return slices.ContainsFunc(self.Forms, func(form *Form) bool { return form.has(name) })
}

// The entry for an option or an argument of command that stands in the text of a command above it, or among the shared
// ones. nil for none.
func (self *Book) Inherited(command *Command, name string) *Entry {
	lists := [][]*Entry{}
	for count := len(command.Path) - 1; 0 < count; count -= 1 {
		if text := self.Text(command.Path[:count]); text != nil {
			lists = append(lists, text.Options)
		}
	}
	for _, entries := range append(lists, self.Options) {
		for _, entry := range entries {
			if slices.Contains(entry.Form().names(), name) {
				return entry
			}
		}
	}
	return nil
}

func (self *Book) alsoEntries(text *Text) []*Entry {
	entries := []*Entry{}
	for _, also := range text.SeeAlso {
		entry := &Entry{Term: usageProgram + strings.Join(also, " ")}
		if text := self.Text(also); text != nil {
			entry.Text = text.Summary
		}
		entries = append(entries, entry)
	}
	return entries
}

// What ur -h prints: every command of commands under its group, with notice, "" for none, before the sentences. A command
// that no group has is under the last heading.
func (self *Book) ProgramPage(commands map[string]*Command, notice string) string {
	page := &pageWriter{}
	page.paragraph("ur: " + self.Program.Summary)
	page.heading("Usage:")
	page.line("  ur [--instance=<name>] <command> [<argument>...]")
	if notice != "" {
		page.line("")
		page.paragraph(notice)
	}
	if self.Program.Body != "" {
		page.line("")
		page.line(self.Program.Body)
	}
	left := map[string]bool{}
	width := 0
	for name := range commands {
		left[name], width = true, max(width, len(name))
	}
	group := func(title string, names []string) {
		entries := []*Entry{}
		for _, name := range names {
			if left[name] {
				delete(left, name)
				entries = append(entries, &Entry{Term: name, Text: self.Summary(commands[name])})
			}
		}
		page.columns(title+":", entries, width)
	}
	for _, held := range self.Groups {
		group(held.Title, held.Names)
	}
	others := []string{}
	for name := range left {
		others = append(others, name)
	}
	slices.Sort(others)
	group("Others", others)
	page.entries(headingOptions, self.Program.Options)
	page.line("")
	page.paragraph("ur <command> -h tells about a command, and ur <command> <subcommand> -h about one part of it.")
	return page.String()
}

// The lines of a page.
type pageWriter struct {
	strings.Builder
}

func (self *pageWriter) line(text string) {
	self.WriteString(text)
	self.WriteByte('\n')
}

func (self *pageWriter) paragraph(text string) {
	for _, line := range Wrap(text, PageWidth) {
		self.line(line)
	}
}

func (self *pageWriter) heading(heading string) {
	self.line("")
	self.line(heading)
}

// The command's own usage lines, or the form of those below it.
func (self *pageWriter) usage(command *Command) {
	if len(command.Forms) == 0 {
		self.line(entryIndent + command.Name() + " <command>")
	}
	for _, form := range command.Forms {
		for _, line := range wrapUsage(form.Text) {
			self.line(line)
		}
	}
}

func (self *pageWriter) entries(heading string, entries []*Entry) {
	width := 0
	for _, entry := range entries {
		if length := textWidth(entry.Term); length <= termWidth || heading == headingCommands {
			width = max(width, length)
		}
	}
	self.columns(heading, entries, width)
}

// The entries with their texts one below the other, width characters and two spaces in.
func (self *pageWriter) columns(heading string, entries []*Entry, width int) {
	if len(entries) == 0 {
		return
	}
	self.heading(heading)
	for _, entry := range entries {
		line, length := entryIndent+entry.Term, textWidth(entry.Term)
		if entry.Text == "" {
			self.line(line)
			continue
		}
		if width < length {
			self.line(line)
			line, length = entryIndent, 0
		}
		for _, said := range Wrap(entry.Text, max(PageWidth-width-2*len(entryIndent), PageWidth/4)) {
			self.line(line + strings.Repeat(" ", width-length) + entryIndent + said)
			line, length = entryIndent, 0
		}
	}
}

// The examples, each with its text beside it where all of them fit so, and below it otherwise.
func (self *pageWriter) examples(examples []*Entry) {
	width, said := 0, 0
	for _, example := range examples {
		width, said = max(width, textWidth(example.Term)), max(said, textWidth(example.Text))
	}
	if width+said+2*len(entryIndent) <= PageWidth {
		self.columns(headingExamples, examples, width)
		return
	}
	self.heading(headingExamples)
	for _, example := range examples {
		self.line(entryIndent + example.Term)
		for _, line := range Wrap(example.Text, PageWidth-len(exampleIndent)) {
			self.line(exampleIndent + line)
		}
	}
}

func textWidth(text string) int {
	return utf8.RuneCountInString(text)
}

// text in lines of at most width, cut between words. A word that is longer has a line of its own.
func Wrap(text string, width int) []string {
	lines, line := []string{}, ""
	for word := range strings.FieldsSeq(text) {
		if line != "" && width < textWidth(line)+1+textWidth(word) {
			lines, line = append(lines, line), ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// A usage line in lines of at most a page's width, cut where no bracket is open as far as that goes.
func wrapUsage(text string) []string {
	pieces, depth, start := []string{}, 0, 0
	for at, c := range text {
		switch c {
		case '[', '(', '<':
			depth += 1
		case ']', ')', '>':
			depth -= 1
		case ' ':
			if depth == 0 {
				pieces, start = append(pieces, text[start:at]), at+1
			}
		}
	}
	lines, line := []string{}, entryIndent
	for _, piece := range append(pieces, text[start:]) {
		for _, part := range usagePieces(piece) {
			if strings.TrimSpace(line) != "" && PageWidth < textWidth(line)+1+textWidth(part) {
				lines, line = append(lines, line), usageIndent
			}
			if strings.TrimSpace(line) != "" {
				line += " "
			}
			line += part
		}
	}
	return append(lines, line)
}

// piece whole, or cut at its spaces where it is wider than a line.
func usagePieces(piece string) []string {
	if textWidth(usageIndent)+textWidth(piece) <= PageWidth {
		return []string{piece}
	}
	return strings.Fields(piece)
}
