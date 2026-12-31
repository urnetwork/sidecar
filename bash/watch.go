package bash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"

	"github.com/urnetwork/sidecar/ownline"
)

// A search that a command of a script begins: grep, rg or find by a name.
type Search struct {
	// As they were given: patterns, or the globs of find's -name.
	Patterns []string
	// They are looked for as they are.
	Fixed bool
	// They are globs, and the names of files are looked at.
	Names bool
	// A | in a pattern stands for itself, since grep has no -E.
	PlainBars bool
	// What is searched, by whole names, "-" for standard input. None for a search that was given none.
	Places []string
}

// Hears what a search reads that doesn't fit, in the order it is read.
type SearchWatch interface {
	// A file whose name or lines are looked at next, by its whole name, "-" for standard input. A folder's ends with /.
	File(name string)
	// A line that doesn't fit, valid until the call returns.
	Line(number int, line []byte)
	// The search is over, and whether it found anything.
	End(found bool)
}

// Hears what a script's commands look for and move, for a caller that says more of it than they do: they print what they
// always print. Safe for concurrent use.
type Watch interface {
	// Nil for a search that needn't be heard.
	Search(search *Search) SearchWatch
	// A file or a folder that mv moved, by its whole names.
	Moved(from string, to string)
	// A place of a line, valid until the call returns, that sed -i replaced in a file.
	Replaced(name string, number int, line []byte, start int, end int)
	// A file that sed -i left as it was. commands are its replacements and its deletions by a pattern as they were given, ""
	// where it did more than that, and patterns all that it looked for.
	Unchanged(name string, commands string, patterns []string)
	// Commands that didn't run, since one before them in their && failed: how many ran, and how many the script has. Only
	// of a script that does nothing but list commands.
	Skipped(ranCount int, count int)
	// Nothing of the script ran, since the quote or bracket on a line of it is never closed. text is what follows it there.
	Unclosed(mark string, line int, text string)
	// What a command that changes files couldn't do, and why, in the words that it printed: names are whole ones, that of
	// the file and then where it should have gone. command is "" for a redirection. A file that isn't there is no such one.
	Failed(command string, names []string, reason string)
	// A command that is there to change files begins, by its name.
	Changing(command string)
	// What a command asked of its files, and what came of it.
	Asked(change *Change)
	// A file, by its whole name, that a command left as it is where it was called to change it, and why: "isn't there".
	Kept(name string, reason string)
	// What the script's words are there to change, whether it ran or not: its commands' names, and "> a.md" for a
	// redirection. The script is over then.
	Changes(commands []string)
	// Folders that the script made and left empty, by their whole names.
	Empty(names []string)
}

// The commands that change files and say so where they can't, each with its file between quotes.
var watchedChanges = map[string]bool{"cp": true, "install": true, "ln": true, "mkdir": true, "mv": true, "rm": true, "rmdir": true, "sed": true, "touch": true, "truncate": true}

// "cannot move 'a.md' to 'old/': Not a directory", "target 'old/': No such file or directory"
var failedChange = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(?:cannot ([a-z -]+)|target(?: directory)?|couldn't [a-z ]+) '?([^']+)'?(?: to '([^']+)')?: (.+)$`)
})

// Tells of a command's message, where it says that a file wasn't changed.
func (self *Call) watchFailed(text string) {
	if self.shell == nil || self.shell.watch == nil || !watchedChanges[self.Name] {
		return
	}
	found := failedChange().FindStringSubmatch(text)
	if found == nil || found[1] == "stat" || found[1] == "access" {
		return
	}
	names := []string{self.Path(found[2])}
	if found[3] != "" {
		names = append(names, self.Path(found[3]))
	}
	self.shell.watch.Failed(self.Name, names, found[4])
}

// A name as a line of ours shows it: as it is typed in bash, so that one with a line break or an escape in it stays on its
// line and says nothing by itself.
func ShownName(name string) string { return ownline.Word(name) }

// Says of a command what its own words leave out, to the caller alone.
func (self *Call) say(format string, values ...any) {
	if self.shell != nil && self.shell.say != nil {
		self.shell.say(fmt.Sprintf(format, values...))
	}
}

// A watch that also hears what a command that ran took its words for, where a writer hardly meant that. The command prints
// what it always prints, so a terminal isn't told.
type HintWatch interface {
	Watch
	Hint(text string)
}

// A watch that is asked before mv moves a file, and says itself why one stays where it is.
type MoveWatch interface {
	Watch
	// Whether a file may be moved, by its whole names.
	MayMove(ctx context.Context, from string, to string) bool
}

func (self *Call) hint(format string, values ...any) {
	if self.shell == nil {
		return
	}
	if watch, ok := self.shell.watch.(HintWatch); ok {
		watch.Hint(fmt.Sprintf(format, values...))
	}
}

// Whether a pattern has \d where that is the letter d.
func hasDigitLetter(pattern string) bool {
	for i := 0; i+1 < len(pattern); i++ {
		if pattern[i] != '\\' {
			continue
		}
		if i += 1; pattern[i] == 'd' {
			return true
		}
	}
	return false
}

// A count in braces that a basic pattern has without its backslashes, and that looks for the braces then.
var plainCount = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`[^\\]\{\d+(?:,\d*)?\}`) })

// Says which file isn't there, where a command of two names says only that one isn't: its source, or the folder that the
// target goes into.
func (self *Call) sayAbsent(ctx context.Context, err error, source string, target string) {
	if self.shell == nil || self.shell.say == nil || !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrNotDirectory) {
		return
	}
	folder := path.Dir(self.Path(target))
	info, err := self.look(ctx, source, true)
	if errors.Is(err, fs.ErrNotExist) {
		self.say("%s isn't there", ShownName(self.Path(source)))
	} else if err == nil && !info.IsDir() && strings.HasSuffix(target, "/") {
		folder = self.Path(target)
	}
	if _, err := self.look(ctx, folder, true); errors.Is(err, fs.ErrNotExist) {
		self.say("the folder %s isn't there", ShownName(folder))
	}
}

// How many commands a script lists, 0 for one that does more than list them: a loop, a condition, ||, a function, a command
// within another.
func listedCount(text string) int {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return 0
	}
	count := 0
	for _, statement := range file.Stmts {
		listed := listedCountOf(statement)
		if listed == 0 {
			return 0
		}
		count += listed
	}
	return count
}

func listedCountOf(statement *syntax.Stmt) int {
	if statement.Negated || statement.Background || statement.Coprocess {
		return 0
	}
	switch command := statement.Cmd.(type) {
	case *syntax.CallExpr:
		isPlain := 0 < len(command.Args)
		syntax.Walk(statement, func(node syntax.Node) bool {
			switch node.(type) {
			case *syntax.CmdSubst, *syntax.ProcSubst:
				isPlain = false
			}
			return isPlain
		})
		if isPlain {
			return 1
		}
	case *syntax.BinaryCmd:
		if command.Op == syntax.AndStmt || command.Op == syntax.Pipe {
			if left, right := listedCountOf(command.X), listedCountOf(command.Y); 0 < left && 0 < right {
				return left + right
			}
		}
	}
	return 0
}

// Says of a script's end what its own output doesn't.
func (self *script) watchEnd(text string, lineCount int, mistake *syntaxMistake) {
	watch := self.shell.watch
	switch {
	case watch == nil || self.depth != 0:
	case mistake != nil && lineCount == 0 && mistake.mark != 0:
		after, _, _ := strings.Cut(text[min(mistake.markAt+1, len(text)):], "\n")
		watch.Unclosed(string(mistake.mark), 1+strings.Count(text[:min(mistake.markAt, len(text))], "\n"), after)
	case mistake == nil:
		if count, ran := listedCount(text), int(self.named.Load()); ran < count {
			watch.Skipped(ran, count)
		}
		if commands := changesOf(text); len(commands) != 0 {
			watch.Changes(commands)
		}
	}
}

// The watch of one search of a command, which hears nothing once the search has found something.
type watchedSearch struct {
	call  *Call
	watch SearchWatch
}

// Begins to watch a search, nil where nobody does.
func (self *Call) watchSearch(search *Search) *watchedSearch {
	if self.shell == nil || self.shell.watch == nil {
		return nil
	}
	// the command keeps its own names for them
	places := []string{}
	for _, place := range search.Places {
		if place != "-" {
			place = self.Path(place)
		}
		places = append(places, place)
	}
	search.Places = places
	watch := self.shell.watch.Search(search)
	if watch == nil {
		return nil
	}
	return &watchedSearch{call: self, watch: watch}
}

func (self *watchedSearch) file(name string) {
	if self == nil || self.watch == nil {
		return
	}
	if name != "-" {
		name = self.call.Path(name)
	}
	self.watch.File(name)
}

// file, for a name of a walk.
func (self *watchedSearch) entry(name string, info fs.FileInfo) {
	if self == nil || self.watch == nil {
		return
	}
	if name = self.call.Path(name); info != nil && info.IsDir() {
		name = strings.TrimSuffix(name, "/") + "/"
	}
	self.watch.File(name)
}

func (self *watchedSearch) line(number int, line []byte) {
	if self != nil && self.watch != nil {
		self.watch.Line(number, line)
	}
}

// Something was found, or the search is over without.
func (self *watchedSearch) end(found bool) {
	if self != nil && self.watch != nil {
		self.watch.End(found)
		self.watch = nil
	}
}
