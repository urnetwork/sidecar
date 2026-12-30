// The words of a command line as a person or an agent may have put them, where they can mean one thing alone: what goes
// with every command before the command, and an agent's command with an option inside its name.
package cli

import (
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/urhelp"
)

// args, those past ur, with the command first: ur --json mail list and ur mail --json list are both ur mail list --json.
// Args that name no command that way stay as they are.
func urCommandFirst(args []string) []string {
	if at := urLeadingOptions(args); 0 < at && at < len(args) {
		switch {
		case args[at] == "help" || urhelp.Asked(args[at:at+1]):
			// help is the same with them
			return args[at:]
		case urHelpCommand(args[at]) != nil:
			args = slices.Concat(args[at:at+1], args[:at], args[at+1:])
		}
	}
	if len(args) < 3 || !strings.HasPrefix(args[1], "-") || args[1] == "--" {
		return args
	}
	if registered := urCommands[args[0]]; registered != nil && registered.raw != nil {
		return args
	}
	root := urHelpCommand(args[0])
	if root == nil {
		return args
	}
	command, _ := root.Match(args)
	if usage, _ := sidecar.HarnessCommandUsage(command.Path); usage == "" {
		// docopt takes an option anywhere
		return args
	}
	rest := slices.Clone(args)
	for _, word := range command.Path {
		at := slices.Index(rest, word)
		rest = slices.Delete(rest, at, at+1)
	}
	return slices.Concat(command.Path, rest)
}

// How many of args are options that every command may have, and their values, before anything else.
func urLeadingOptions(args []string) int {
	for at := 0; at < len(args); at += 1 {
		switch {
		case args[at] == "--json" || strings.HasPrefix(args[at], "--network="):
		case args[at] == "--network":
			at += 1
		default:
			return at
		}
	}
	return len(args)
}
