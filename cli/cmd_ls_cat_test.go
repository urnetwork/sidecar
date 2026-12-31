package cli

import (
	"strings"
	"testing"
)

// A guessed name is answered with the command that does it, and every such answer is a command there is.
func TestAGuessedCommandIsNamed(t *testing.T) {
	for guess, right := range urGuessedCommands {
		words := strings.Fields(right)
		command := urCommands[words[1]]
		if command == nil || 2 < len(words) && !strings.Contains(command.usage, words[2]) {
			t.Errorf("%s leads to %s, which there is none of", guess, right)
		}
		if said := urGuessedCommand(strings.Fields(guess)); !strings.HasSuffix(said, right) {
			t.Errorf("%s: %q", guess, said)
		}
	}
	if said := urGuessedCommand(strings.Fields("find . -name *.go -type f")); !strings.Contains(said, "ur find --pattern='*.go'") {
		t.Errorf("find: %q", said)
	}
	for _, own := range []string{"find *.go", "harness runs", "status", "ls -l /evs", "zebra"} {
		if said := urGuessedCommand(strings.Fields(own)); said != "" {
			t.Errorf("%s: %q", own, said)
		}
	}
}
