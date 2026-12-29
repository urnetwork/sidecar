//go:build !ios_extension && !sidecar_http

// What ur git and ur jj tell of themselves without a daemon: the forms that they take, and whether an argv asks for help.

package sidecar

import (
	"errors"
	"maps"
	"slices"
	"strings"
)

// The forms of each command that ur git takes, or ur jj, as "commit -m <message>... [-a]", in the commands' order.
func GitCommandForms(jj bool) []string {
	commands := gitArgsCommands
	if jj {
		commands = jjArgsCommands
	}
	forms := []string{}
	for _, name := range slices.Sorted(maps.Keys(commands)) {
		forms = append(forms, commands[name].usage...)
	}
	return forms
}

// Why ur git, or ur jj, takes none of argv, nil where it does. help is whether argv asks for help, and command the words
// of the command it asks about, none for all of them.
func GitCommandHelp(jj bool, argv []string) (command []string, help bool, err error) {
	_, err = gitParseFront(jj, argv)
	refused, ok := errors.AsType[*GitUnsupportedError](err)
	if !ok {
		return nil, false, err
	}
	// a group of jj's commands goes by its short name
	command = strings.Fields(strings.Replace(refused.Command, "operation", "op", 1))
	return command, harnessAsksHelp(refused.Flag), err
}
