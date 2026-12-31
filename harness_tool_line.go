//go:build !ios_extension && !sidecar_http

// A whole command line where a tool takes its words one by one (CO-249, CO-252): in one text in place of the list, or in the
// list's first word, as in ["-C /evs/boat add ."]. It is taken apart by the shell's rules for quotation marks. A list whose
// words are single stays as it is, so a message with spaces is never one.

package sidecar

import (
	"slices"
	"strings"
)

// What reading a command line found: its words, and where each begins. Where it stopped before the end, stop is the mark that
// is never closed, or the sign with which a shell would go on to another command, a file or a value; at is its place, and
// begin that of the word it is in.
type harnessLine struct {
	words     []string
	starts    []int
	stop      string
	at, begin int
}

// Reads line as a shell reads its words, for a program that no shell stands before: names with a * in them stay as they are,
// as does a $ between double marks. A backslash guards the character after it, and between double marks only one that means
// something there.
func harnessLineOf(line string) *harnessLine {
	read := &harnessLine{}
	word, isOpen := strings.Builder{}, false
	open := func(at int) {
		if !isOpen {
			isOpen, read.begin = true, at
		}
	}
	finish := func() {
		if isOpen {
			read.words, read.starts = append(read.words, word.String()), append(read.starts, read.begin)
			word.Reset()
			isOpen = false
		}
	}
	quote, quoteAt := byte(0), 0
	for at := 0; at < len(line); at += 1 {
		c, next := line[at], ""
		if at+1 < len(line) {
			next = line[at+1 : at+2]
		}
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == '"' && c == '$' && next == "(":
			read.stop, read.at = "$(", at
			return read
		case c == '\\' && next != "" && (quote == 0 || quote == '"' && strings.Contains("$`\"\\\n", next)):
			if at += 1; next != "\n" {
				open(at - 1)
				word.WriteString(next)
			}
		case quote != 0:
			word.WriteByte(c)
		case c == '"' || c == '\'':
			open(at)
			quote, quoteAt = c, at
		case c == ' ' || c == '\t':
			finish()
		case strings.IndexByte("|&;<>$`\n", c) >= 0:
			if read.stop, read.at = string(c), at; next == string(c) && c != '$' && c != '\n' {
				read.stop += next
			}
			finish()
			return read
		default:
			open(at)
			word.WriteByte(c)
		}
	}
	if quote != 0 {
		read.stop, read.at = string(quote), quoteAt
		return read
	}
	finish()
	return read
}

// The words that the line would be taken as, for a refusal that shows the call: up to the sign that no shell is here for, or
// with the mark closed at the end. A message runs to the end then, and a mark inside a word is an apostrophe.
func (self *harnessLine) meant(line string) []string {
	if self.stop != `"` && self.stop != "'" {
		return self.words
	}
	words, begin := self.words, self.begin
	if at := slices.IndexFunc(words, func(word string) bool { return word == "-m" || word == "--message" }); 0 <= at && at+1 < len(words) {
		words, begin = words[:at+1], self.starts[at+1]
	}
	last := line[begin:]
	if self.stop == `"` || self.at == begin || line[self.at-1] == '=' {
		last = line[begin:self.at] + line[self.at+1:]
	}
	return append(slices.Clone(words), strings.TrimSpace(last))
}

// Takes the line that stands at a place of the list of args apart, with the list as it is then. Nil and a refusal, which shows
// the call as it would be taken, for one that can't be read by itself.
func (self *harnessToolReader) lineWords(list []any, at int, line string) []any {
	line = strings.TrimSpace(line)
	read := harnessLineOf(line)
	words := read.words
	if read.stop != "" {
		words = read.meant(line)
	}
	if at == 0 && 1 < len(words) && words[0] == "ur" && words[1] == self.tool.name {
		words = words[1:]
	}
	taken := slices.Clone(list[:at])
	for _, word := range words {
		taken = append(taken, word)
	}
	if read.stop == "" {
		self.note(`"args" as the words of its line`)
		return slices.Concat(taken, list[at+1:])
	}
	said, call := "", taken
	switch read.stop {
	case `"`, "'":
		said, call = "whose quotation mark "+read.stop+" is never closed.", slices.Concat(taken, list[at+1:])
	case "$", "$(", "`":
		said, call = "with "+read.stop+" in it, and there is no shell here to put a value in: write the value itself.", nil
	case "\n":
		said = "that goes on in a second line, and one call is one command."
	default:
		said = "with " + read.stop + " in it, and there is no shell for that here: one call is one command."
	}
	if 1 < len(call) && call[0] == self.tool.name {
		call = call[1:]
	}
	text := `"args" has a whole command line in one text, ` + said
	if 0 < len(call) {
		if example, err := harnessToolReadingJson(map[string]any{"args": call}); err == nil {
			text += " Give each word by itself: " + string(example)
		}
	}
	self.refuse(text)
	return nil
}

// git, jj and ur: a line in one text, or in the list where the program's options and its command stand. No command of theirs
// has a space in its name, and an option there that has one is the option with what comes after it. A value after = may have
// one, or a folder right behind its option, unless nothing would be left for a command.
func harnessCommandLine(reader *harnessToolReader, object map[string]any) {
	if reader.tool.schema.properties["args"] == nil {
		return
	}
	if line, isText := object["args"].(string); isText {
		if _, isJson := harnessToolJsonText(line); isJson || harnessHasStandIn(line) || strings.TrimSpace(line) == "" {
			return
		}
		if list := reader.lineWords([]any{line}, 0, line); list != nil {
			object["args"] = list
		}
	}
	list, _ := object["args"].([]any)
	for at := 0; at < len(list); {
		word, isText := list[at].(string)
		if !isText {
			return
		}
		words := strings.Fields(word)
		if len(words) == 0 {
			return
		}
		first, isLine := words[0], 1 < len(words)
		isOption := strings.HasPrefix(first, "-")
		switch {
		case !isLine:
		case isOption:
			hasValue := strings.Contains(first, "=") || 2 < len(first) && first[1] != '-'
			isLine = !hasValue || at+1 == len(list)
		case at == 0 && first == reader.tool.name:
		case at == 0 && first == "ur":
			isLine = words[1] == reader.tool.name
		default:
			isLine = harnessIsCommandWord(reader.tool.name, first)
		}
		if isLine {
			if harnessHasStandIn(word) {
				return
			}
			taken := reader.lineWords(list, at, word)
			if taken == nil {
				return
			}
			object["args"], list = taken, taken
			if first == "ur" {
				first = reader.tool.name
			}
		}
		switch {
		case slices.Contains([]string{"-C", "-R", "-c", "--repository", "--git-dir", "--work-tree", "--namespace"}, first):
			at += 2
		case isOption || at == 0 && first == reader.tool.name:
			at += 1
		default:
			return
		}
	}
}

// Whether git, jj or ur has a command that begins with word.
func harnessIsCommandWord(tool string, word string) bool {
	switch tool {
	case HarnessToolGit:
		return gitArgsCommands[word] != nil || gitArgsHints[word] != ""
	case HarnessToolJj:
		return slices.Contains(jjArgsGroups, word) || jjArgsCommands[word] != nil || jjArgsAliases[word] != "" || jjArgsHints[word] != ""
	}
	return slices.ContainsFunc(harnessUrCommands(), func(command harnessUrCommand) bool {
		name, _, _ := strings.Cut(command.name, " ")
		return name == word
	})
}

// Stand-ins for what only the person types stay with the tools that take them.
func harnessHasStandIn(text string) bool { return strings.ContainsAny(text, "⟦⟧") }

// rg and grep: a line that begins with an option, in one text or in the list's first word. Any other text may be a pattern
// with a space in it, and so may one with a backslash, which a pattern and a shell each have their own meaning for. In a list
// it is a line only where the program could not read it as one word and can read it as many.
func harnessLineForms(reader *harnessToolReader, object map[string]any) {
	line, isText := object["args"].(string)
	list, _ := object["args"].([]any)
	if isText {
		list = []any{line}
	} else if 0 < len(list) {
		line, _ = list[0].(string)
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "-") || !isText && !strings.ContainsAny(line, " \t\n") || strings.Contains(line, "\\") || harnessHasStandIn(line) {
		return
	}
	read := harnessLineOf(line)
	if read.stop != "" {
		return
	}
	if !isText {
		words := []string{}
		for _, word := range list[1:] {
			text, ok := word.(string)
			if !ok {
				return
			}
			words = append(words, text)
		}
		if harnessSearchReads(reader.tool.name, append([]string{line}, words...)) || !harnessSearchReads(reader.tool.name, slices.Concat(read.words, words)) {
			return
		}
	}
	object["args"] = reader.lineWords(list, 0, line)
}

// Whether rg, or grep, can read these words.
func harnessSearchReads(tool string, words []string) bool {
	var err error
	if limits := defaultRgArgsSettings(); tool == "grep" {
		_, err = rgParseGnuArgs(words, limits)
	} else {
		_, _, err = rgParseOperandArgs(words, limits, true)
	}
	return err == nil
}
