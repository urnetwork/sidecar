package urhelp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The headings of a text, in the order they come in.
const (
	headingCommands = "Commands:"
	headingOptions  = "Options:"
	headingExamples = "Examples:"
	headingSeeAlso  = "See also:"
)

var headings = []string{headingCommands, headingOptions, headingExamples, headingSeeAlso}

// How far in an entry begins.
const entryIndent = "  "

// One command's text, as its file has it.
type Text struct {
	// The command's words.
	Command []string
	// What follows its name on the first line, which the lists show too.
	Summary string
	// The sentences, with the line breaks of the file.
	Body     string
	Commands []*Entry
	Options  []*Entry
	Examples []*Entry
	// Commands, each as its words past ur.
	SeeAlso [][]string
}

// A line of a list: a term and what it is.
type Entry struct {
	Term string
	Text string
	// Its line in the file.
	Line int
}

// What an entry of Options or Commands is for, read as a usage line's: the options, words and arguments of its term, as
// --read and --unread of "--read | --unread".
func (self *Entry) Form() *Form {
	return newForm(self.Term, parseUsage(strings.ReplaceAll(self.Term, ", ", " | ")))
}

// Something in a file that isn't as it has to be.
type TextError struct {
	File string
	// 0 for the whole file.
	Line    int
	Problem string
}

func (self *TextError) Error() string {
	if self.Line == 0 {
		return self.File + ": " + self.Problem
	}
	return fmt.Sprintf("%s:%d: %s", self.File, self.Line, self.Problem)
}

type readErrors struct {
	errs []error
}

func (self *readErrors) add(err error) {
	if err != nil {
		self.errs = append(self.errs, err)
	}
}

func (self *readErrors) joined() error {
	return errors.Join(self.errs...)
}

// Reads one file. command is nil for the shared options, which have no first line. The text has what did read, beside an
// error of one line for each problem.
func readText(file string, command []string, content string) (*Text, error) {
	text, problems := &Text{Command: command}, &readErrors{}
	problem := func(line int, format string, values ...any) {
		problems.add(&TextError{File: file, Line: line, Problem: fmt.Sprintf(format, values...)})
	}
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	at := 0
	if command != nil {
		start := usageProgram + strings.Join(command, " ") + ": "
		summary, ok := strings.CutPrefix(lines[0], start)
		if text.Summary = strings.TrimSpace(summary); !ok || text.Summary == "" {
			text.Summary = ""
			problem(1, "the first line has to be %q and what it is for", strings.TrimSpace(start))
		}
		at = 1
	}
	body, heading := []string{}, -1
	var entry *Entry
	for ; at < len(lines); at += 1 {
		line := lines[at]
		if strings.ContainsRune(line, '\t') {
			problem(at+1, "a tab: use spaces")
			line = strings.ReplaceAll(line, "\t", "    ")
		}
		if line = strings.TrimRight(line, " "); line == "" {
			if heading < 0 {
				body = append(body, "")
			}
			entry = nil
			continue
		}
		if line[0] != ' ' && strings.HasSuffix(line, ":") && (heading >= 0 || isHeading(line) || line == "Usage:") {
			next := headingIndex(line)
			switch {
			case line == "Usage:":
				problem(at+1, "no Usage: ur puts its own in")
			case next < 0:
				problem(at+1, "no heading %q: a text has %s", line, strings.Join(headings, " "))
			case next <= heading:
				problem(at+1, "%q comes twice or too late: the order is %s", line, strings.Join(headings, " "))
			}
			heading, entry = max(heading, next, 0), nil
			continue
		}
		if heading < 0 {
			body = append(body, line)
			continue
		}
		inner, ok := strings.CutPrefix(line, entryIndent)
		switch {
		case !ok || inner[0] == ' ' && entry == nil:
			problem(at+1, "a line of a list begins two spaces in, and what goes on with it further in")
		case inner[0] == ' ':
			entry.Text = strings.TrimSpace(entry.Text + " " + strings.TrimSpace(inner))
		default:
			term, said, _ := strings.Cut(inner, entryIndent)
			entry = &Entry{Term: term, Text: strings.TrimSpace(said), Line: at + 1}
			switch headings[heading] {
			case headingCommands:
				text.Commands = append(text.Commands, entry)
			case headingOptions:
				text.Options = append(text.Options, entry)
			case headingExamples:
				text.Examples = append(text.Examples, entry)
			case headingSeeAlso:
				also := strings.Fields(strings.TrimPrefix(inner, usageProgram))
				if !strings.HasPrefix(inner, usageProgram) || entry.Text != "" {
					problem(at+1, "See also has commands alone, each as \"ur mail read\"")
				}
				text.SeeAlso = append(text.SeeAlso, also)
			}
		}
	}
	text.Body = strings.Trim(strings.Join(body, "\n"), "\n")
	return text, problems.joined()
}

func isHeading(line string) bool {
	return 0 <= headingIndex(line)
}

func headingIndex(line string) int {
	for at, heading := range headings {
		if line == heading {
			return at
		}
	}
	return -1
}

// Reads _ur.txt: the first line and the sentences as any text's, then groups, each a heading and its commands' names, and
// last the options that go with every command.
func readProgram(file string, content string) (*Text, []*Group, error) {
	text, groups, problems := &Text{}, []*Group{}, &readErrors{}
	body := []string{}
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	if at := slices.Index(lines, headingOptions); 0 <= at {
		// empty lines before them, so that a problem has its line in the file
		options, err := readText(file, nil, strings.Repeat("\n", at)+strings.Join(lines[at:], "\n"))
		problems.add(err)
		text.Options, lines = options.Options, lines[:at]
	}
	for at, line := range lines {
		title, isTitle := strings.CutSuffix(line, ":")
		switch {
		case at == 0:
			summary, ok := strings.CutPrefix(line, strings.TrimSpace(usageProgram)+": ")
			if text.Summary = summary; !ok {
				problems.add(&TextError{File: file, Line: 1, Problem: "the first line has to be \"ur:\" and what it is for"})
			}
		case isTitle && !strings.HasPrefix(line, " "):
			groups = append(groups, &Group{Title: title})
		case len(groups) == 0:
			body = append(body, line)
		case strings.HasPrefix(line, entryIndent):
			group := groups[len(groups)-1]
			group.Names = append(group.Names, strings.Fields(line)...)
		case line != "":
			problems.add(&TextError{File: file, Line: at + 1, Problem: "a group is a heading and names, two spaces in"})
		}
	}
	text.Body = strings.Trim(strings.Join(body, "\n"), "\n")
	return text, groups, problems.joined()
}
