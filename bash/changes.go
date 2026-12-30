package bash

import (
	"context"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// What a script asks of its files and which of its commands are there to change some (DESIGN-COMPUTE §31.5, CO-280), for a
// caller that says after each script what it changed, or that it changed nothing. What was asked is heard where all of a
// script's calls for files pass (files_device.go), whichever command made them. Of a command that never got that far, such as
// one behind a find that met no file, its words alone tell what it was there for.

type ChangeKind string

const (
	// A file is opened to be written.
	ChangeWrite ChangeKind = "write"
	// A folder is made.
	ChangeFolder ChangeKind = "folder"
	ChangeRemove ChangeKind = "remove"
	ChangeMove   ChangeKind = "move"
	// A link, or one more name of a file.
	ChangeLink ChangeKind = "link"
	ChangeMode ChangeKind = "mode"
	ChangeTime ChangeKind = "time"
)

// A change that a command asked its files for.
type Change struct {
	Kind ChangeKind
	// By its whole name.
	Name string
	// Where a moved file is now, or what a link leads to.
	To string
	// The mode that it was given.
	Mode fs.FileMode
	// What stood at the name before a removal, a move or a new mode, nil where that isn't known.
	Stood fs.FileInfo
	// Why it wasn't made, nil for one that was.
	Err error
}

const changeFlags = os.O_WRONLY | os.O_RDWR | os.O_CREATE | os.O_TRUNC | os.O_APPEND

// Asks the files for a change, and tells whoever watches what came of it.
func (self *deviceFiles) ask(ctx context.Context, change *Change, act func() error) error {
	if self.watch == nil {
		return act()
	}
	switch change.Kind {
	case ChangeRemove, ChangeMove, ChangeMode:
		change.Stood, _ = self.Files.Lstat(ctx, change.Name)
	}
	change.Err = act()
	self.watch.Asked(change)
	return change.Err
}

// Tells of a file that a command leaves as it is where another would have changed it.
func (self *Call) kept(name string, reason string) {
	if self.shell != nil && self.shell.watch != nil {
		self.shell.watch.Kept(self.Path(name), reason)
	}
}

// Tells of a command that is about to run, where it is there to change files.
func (self *Call) watchChanging() {
	if self.shell != nil && self.shell.watch != nil && changesFiles(commandName(self.Name), self.Args) {
		self.shell.watch.Changing(commandName(self.Name))
	}
}

func anyWords([]string) bool { return true }

// The commands that change files, each with whether it does with these words. One that isn't here is still heard by what it
// asks for, and only one that never came to that isn't told of. The test that goes
// through all commands (scriptevs) knows each of them, and fails for a new one until it says what it changed.
var changingCommands = map[string]func(args []string) bool{
	"cp": anyWords, "mv": anyWords, "rm": anyWords, "mkdir": anyWords, "rmdir": anyWords, "touch": anyWords, "ln": anyWords, "link": anyWords, "unlink": anyWords,
	"truncate": anyWords, "chmod": anyWords, "chown": anyWords, "chgrp": anyWords, "mkfifo": anyWords, "mknod": anyWords, "install": anyWords, "shred": anyWords,
	"split": anyWords, "csplit": anyWords,
	"sed":    func(args []string) bool { return givesOption(args, "i", "efl", "in-place") },
	"mktemp": func(args []string) bool { return !givesOption(args, "u", "p", "dry-run") },
	"patch":  func(args []string) bool { return !givesOption(args, "", "pioBYzrdDFgVx", "dry-run") },
	"gzip":   packsInPlace,
	"gunzip": packsInPlace,
	"tar":    tarChanges,
	"zip": func(args []string) bool {
		return !slices.Contains(args, "-") && !givesOption(args, "", "xinbt", "sf", "show-files")
	},
	"unzip": func(args []string) bool { return !givesOption(args, "ltpvzZ", "dxPO") },
	"tee": func(args []string) bool {
		return slices.ContainsFunc(args, func(arg string) bool { return !strings.HasPrefix(arg, "-") && !isDeviceName(arg) })
	},
	"dd": func(args []string) bool {
		return slices.ContainsFunc(args, func(arg string) bool {
			name, isOutput := strings.CutPrefix(arg, "of=")
			return isOutput && !isDeviceName(name)
		})
	},
	"sort": func(args []string) bool { return givesOption(args, "o", "kStT", "output") },
	"shuf": func(args []string) bool { return givesOption(args, "o", "in", "output") },
	// the network's own, which urbash has
	"evs": evsChanges,
	"ur":  func(args []string) bool { return len(args) != 0 && args[0] == "evs" && evsChanges(args[1:]) },
	"awk": awkChanges, "gawk": awkChanges, "mawk": awkChanges, "nawk": awkChanges,
	"find": func(args []string) bool {
		return slices.ContainsFunc(args, func(arg string) bool { return arg == "-delete" || strings.HasPrefix(arg, "-fprint") || arg == "-fls" })
	},
}

func evsChanges(args []string) bool {
	return len(args) != 0 && (args[0] == "write" || args[0] == "delete" || args[0] == "undo")
}

func isDeviceName(name string) bool { return strings.HasPrefix(name, deviceFolder+"/") }

// What awk prints into a file: a > or >> behind print or printf, outside of parentheses, where it would compare.
var awkPrintsInto = regexp.MustCompile(`\bprintf?\b(\([^()]*\)|"[^"\n]*"|[^;}\n()">])*>`)

func awkChanges(args []string) bool {
	return slices.ContainsFunc(args, func(arg string) bool {
		return slices.ContainsFunc(awkPrintsInto.FindAllStringIndex(arg, -1), func(at []int) bool {
			place := strings.TrimLeft(arg[at[1]:], "> ")
			return !strings.HasPrefix(place, `"`+deviceFolder+"/")
		})
	})
}

func packsInPlace(args []string) bool {
	isNamed := slices.ContainsFunc(args, func(arg string) bool { return arg != "-" && !strings.HasPrefix(arg, "-") })
	return isNamed && !givesOption(args, "clt", "S", "stdout", "to-stdout", "list", "test")
}

func tarChanges(args []string) bool {
	if len(args) == 0 {
		return false
	}
	words := slices.Clone(args)
	if !strings.HasPrefix(words[0], "-") {
		// tar xzf a.tgz
		words[0] = "-" + words[0]
	}
	switch {
	case givesOption(words, "t", "fCTXgIbKNV", "list"):
		return false
	case givesOption(words, "x", "fCTXgIbKNV", "extract", "get"):
		return !givesOption(words, "O", "fCTXgIbKNV", "to-stdout")
	}
	// one that goes to standard output changes nothing
	return givesOption(words, "f", "CTXgIbKNV", "file") && !slices.Contains(words, "-") && !slices.Contains(words, "--file=-")
}

// Whether the words have one of an option's letters, or one of its long names or what one begins with. valued are the letters
// whose value is the rest of their word, or the next one.
func givesOption(args []string, letters string, valued string, longs ...string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		if name, isLong := strings.CutPrefix(arg, "--"); isLong {
			name, _, _ = strings.Cut(name, "=")
			if slices.ContainsFunc(longs, func(long string) bool { return 1 < len(name) && strings.HasPrefix(long, name) }) {
				return true
			}
			continue
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		for at := 1; at < len(arg); at++ {
			if strings.IndexByte(letters, arg[at]) >= 0 {
				return true
			}
			if strings.IndexByte(valued, arg[at]) >= 0 {
				if at == len(arg)-1 {
					i += 1
				}
				break
			}
		}
	}
	return false
}

func changesFiles(name string, args []string) bool {
	changes := changingCommands[name]
	return changes != nil && changes(args) && !slices.Contains(args, "--help") && !slices.Contains(args, "--version")
}

// The commands of a script's text that are there to change files, each name once and in their order, and the redirections
// into a file as "> a.md". nil for a text that doesn't read as a script.
func changesOf(text string) []string {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return nil
	}
	names := []string{}
	add := func(name string) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.Redirect:
			switch node.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
				if name := plainWord(node.Word); name != "" && !isDeviceName(name) {
					add("> " + name)
				}
			}
		case *syntax.CallExpr:
			words := []string{}
			for _, word := range node.Args {
				words = append(words, plainWord(word))
			}
			for _, name := range changesOfWords(words) {
				add(name)
			}
		}
		return true
	})
	return names
}

// The commands that run others: what stands behind them is a command of its own.
var runningCommands = map[string]bool{"xargs": true, "env": true, "timeout": true, "nice": true, "nohup": true, "time": true, "command": true, "exec": true, "setsid": true, "stdbuf": true}

func isShellName(name string) bool { return name == "sh" || name == "bash" || name == "dash" }

func changesOfWords(words []string) []string {
	if len(words) == 0 || words[0] == "" {
		return nil
	}
	name, args, names := commandName(words[0]), words[1:], []string{}
	if changesFiles(name, args) {
		names = append(names, name)
	}
	switch {
	case name == "find":
		for i, arg := range args {
			if slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir"}, arg) {
				inner := args[i+1:]
				if end := slices.IndexFunc(inner, func(arg string) bool { return arg == ";" || arg == "+" }); 0 <= end {
					inner = inner[:end]
				}
				names = append(names, changesOfWords(inner)...)
			}
		}
	case isShellName(name):
		if at := slices.Index(args, "-c"); 0 <= at && at+1 < len(args) {
			names = append(names, changesOf(args[at+1])...)
		}
	case name == "eval":
		names = append(names, changesOf(strings.Join(args, " "))...)
	case runningCommands[name]:
		// past the options of the first, whose values aren't told from a command here
		for i, arg := range args {
			if changingCommands[commandName(arg)] != nil || runningCommands[commandName(arg)] || isShellName(commandName(arg)) {
				names = append(names, changesOfWords(args[i:])...)
				break
			}
		}
	}
	return names
}

// A word as the script has it, without its quotes, "" for one that is only known as the script runs.
func plainWord(word *syntax.Word) string {
	if word == nil {
		return ""
	}
	text := strings.Builder{}
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			text.WriteString(unescaped(part.Value))
		case *syntax.SglQuoted:
			text.WriteString(part.Value)
		case *syntax.DblQuoted:
			for _, inner := range part.Parts {
				literal, ok := inner.(*syntax.Lit)
				if !ok {
					return ""
				}
				text.WriteString(literal.Value)
			}
		default:
			return ""
		}
	}
	return text.String()
}
