package cli

import (
	"strings"
	"testing"
)

func TestUrEvsPathOfAnAddress(t *testing.T) {
	const id = "019a0000-0000-7000-8000-000000000001"
	for _, one := range []struct {
		word, name, network string
		ok                  bool
	}{
		{word: "ur://plum/" + id + "/docs/a.md", name: "/evs/id:" + id + "/docs/a.md", network: "plum", ok: true},
		{word: "ur://plum/" + id, name: "/evs/id:" + id, network: "plum", ok: true},
		{word: "ur://plum", name: "/evs", network: "plum", ok: true}, {word: "ur://plum/", name: "/evs", network: "plum", ok: true},
		{word: "/evs/notes", name: "/evs/notes", ok: true}, {word: "/evs", name: "/evs", ok: true},
		{word: "README.md", name: "README.md"}, {word: "/etc/hosts", name: "/etc/hosts"}, {word: "/evsother", name: "/evsother"},
	} {
		if name, network, ok := urEvsPath(one.word); name != one.name || network != one.network || ok != one.ok {
			t.Errorf("%s: %s, %q, %t", one.word, name, network, ok)
		}
	}
}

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
