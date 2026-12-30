// What the shell of ur bash says of itself: a few lines as it begins, and help, which lists what is there and has a
// command say what it does. Names are taken from the lists that the commands themselves are in.
package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/bash"
)

// Commands of ur that the intro names, those that a person tries first.
var urShellIntroCommands = []string{"mail", "search", "share", "git"}

// What is only here, with what each does.
var urShellOwn = []struct{ name, usage, does string }{
	{name: "buffer", usage: "buffer", does: "Holds your changes under /evs until sync saves them together."},
	{name: "sync", usage: "sync", does: "Saves what buffer has held. Without buffer, all is saved already."},
	{name: "history", usage: "history [-c]", does: "Shows what you typed. Only this shell keeps it, and -c forgets it."},
	{name: "clear", usage: "clear", does: "Clears the terminal."},
	{name: "help", usage: "help [<command> [<subcommand>]]", does: "Lists what is here, or says what one command does."},
}

func urShellIntro() string {
	commands := slices.DeleteFunc(slices.Clone(urShellIntroCommands), func(name string) bool { return !isUrShellCommand(name) })
	return strings.Join([]string{
		"ur bash is a shell over your network's files, with the Unix commands you know.",
		"  /evs/<name>  your repositories. A change is saved as you make it",
		"  /tmp         this computer's own, to pass files to other programs and back",
		"  " + strings.Join(commands, ", ") + " and the rest of ur's commands work here without ur",
		"  help         what is here, and help <command> what one does. Tab completes",
		"  exit         leaves, as Ctrl-D does. Ctrl-C ends a command",
	}, "\n") + "\n"
}

// Whether a word runs a command of ur here, by its plain name.
func isUrShellCommand(name string) bool {
	return urCommands[name] != nil && !slices.Contains(urScriptLeftOut, name) && !slices.Contains(urScriptUnixNames, name)
}

func (self *urShell) help(ctx context.Context, call *bash.Call) int {
	words := call.Args
	if len(words) == 0 {
		return self.helpOfAll(call)
	}
	isOurs := words[0] == "ur"
	if isOurs {
		if words = words[1:]; len(words) == 0 {
			return call.Run(ctx, "ur", "help")
		}
	}
	name := words[0]
	if !isOurs {
		for _, one := range urShellOwn {
			if one.name == name {
				fmt.Fprintf(call.Stdout, "%s\n    %s\n", one.usage, one.does)
				return urExitOk
			}
		}
	}
	switch {
	case !isOurs && !isUrShellCommand(name) && (bash.IsBuiltin(name) || slices.Contains(bash.CommandNames(), name)):
		return call.Help(ctx, name)
	case urCommands[name] != nil && !slices.Contains(urScriptLeftOut, name):
		return call.Run(ctx, slices.Concat([]string{"ur"}, words, []string{"-h"})...)
	}
	return call.Fail("there is no %s here; help lists what is", name)
}

// Lists the commands in groups, in the terminal's width.
func (self *urShell) helpOfAll(call *bash.Call) int {
	columns, _ := self.editor.columns()
	columns = min(columns, 80)
	own := []string{}
	for _, one := range urShellOwn {
		own = append(own, one.name)
	}
	groups := []*bash.CommandGroup{}
	for _, group := range bash.CommandGroups() {
		names := slices.DeleteFunc(slices.Clone(group.Names), func(name string) bool { return slices.Contains(own, name) })
		groups = append(groups, &bash.CommandGroup{Name: group.Name, Names: names})
	}
	groups = append(groups, &bash.CommandGroup{Name: "only here", Names: own},
		&bash.CommandGroup{Name: "ur", Names: slices.DeleteFunc(slices.Sorted(maps.Keys(urCommands)), func(name string) bool { return !isUrShellCommand(name) })})
	out := &strings.Builder{}
	for _, group := range groups {
		urShellNames(out, group, columns)
	}
	fmt.Fprint(out, "\nhelp <command> says what one does. ur help has a line for each of ur's.\n"+
		"Where a name is both, as "+strings.Join(urScriptUnixNames[:3], ", ")+", ur <name> is ur's.\n\n"+
		"Up and Down bring back what you typed, and Tab completes a word.\n"+
		"Ctrl-A and Ctrl-E go to the start and the end of the line.\n"+
		"Ctrl-W cuts the word before the cursor, Ctrl-U all before it, Ctrl-K all after.\n")
	if _, err := fmt.Fprint(call.Stdout, out.String()); err != nil {
		return urExitFailed
	}
	return urExitOk
}

// A group's name, and beside it the names in as many lines as they take.
func urShellNames(out *strings.Builder, group *bash.CommandGroup, columns int) {
	const indent = 11
	line := fmt.Sprintf("%-*s", indent, group.Name)
	for _, name := range group.Names {
		if columns < len(line)+1+len(name) && indent < len(line) {
			fmt.Fprintln(out, strings.TrimRight(line, " "))
			line = strings.Repeat(" ", indent)
		}
		line += name + " "
	}
	fmt.Fprintln(out, strings.TrimRight(line, " "))
}

// What else than a file may stand after a command's words: the name of a command after ur and help, and after one of ur's
// commands what its usage has there. Nil is a file.
func urShellWords(before []string) []string {
	if before[0] == "help" && len(before) == 1 {
		names := slices.DeleteFunc(slices.Sorted(maps.Keys(urCommands)), func(name string) bool { return slices.Contains(urScriptLeftOut, name) })
		return append(slices.Concat(names, bash.CommandNames()), "ur")
	}
	if before[0] == "ur" || before[0] == "help" {
		if before = before[1:]; len(before) == 0 {
			return slices.DeleteFunc(slices.Sorted(maps.Keys(urCommands)), func(name string) bool { return slices.Contains(urScriptLeftOut, name) })
		}
	} else if !isUrShellCommand(before[0]) {
		return nil
	}
	command := urCommands[before[0]]
	if command == nil {
		return nil
	}
	names := []string{}
	for line := range strings.SplitSeq(command.usage, "\n") {
		words := strings.Fields(line)
		if len(words) <= len(before)+1 || !slices.Equal(words[1:len(before)+1], before) {
			continue
		}
		// a word as it is typed, or one of several: (on|off)
		for word := range strings.SplitSeq(strings.Trim(words[len(before)+1], "()"), "|") {
			if word != "" && !strings.ContainsFunc(word, func(c rune) bool { return c != '-' && (c < 'a' || 'z' < c) }) && word[0] != '-' {
				names = append(names, word)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return names
}
