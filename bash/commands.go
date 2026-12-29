package bash

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
)

// The core Unix commands by name (DESIGN-COMPUTE §61.4), each as GNU's does it in the C locale: its options, output,
// messages and status. An option of GNU's that isn't here is refused by name.
var coreCommands = sync.OnceValue(func() map[string]Command {
	nameCommands := map[string]Command{}
	for _, group := range []map[string]Command{streamCommands, textCommands, fileCommands, pathCommands, valueCommands, scriptCommands, grepCommands, findCommands, editCommands, dataCommands, compareCommands, sumCommands, packCommands, layoutCommands, numberCommands, interfaceCommands} {
		maps.Copy(nameCommands, group)
	}
	return nameCommands
})

// Prints and answers 0, or 1 where the reader has gone.
func (self *Call) print(format string, values ...any) int {
	if _, err := fmt.Fprintf(self.Stdout, format, values...); err != nil {
		return 1
	}
	return 0
}

// Commands that take no notice of their words.
func answers(status int) Command {
	return func(context.Context, *Call) int { return status }
}

// The names of this package's own commands, sorted, but for the shell's builtins that have no program.
func CommandNames() []string {
	return slices.Sorted(maps.Keys(coreCommands()))
}
