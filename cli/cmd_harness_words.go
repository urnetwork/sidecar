// The words of ur harness (DESIGN-COMPUTE §7.11, CO-257): a command of its own, a session, or a prompt that is run and
// answered.
//
//	ur harness runs          a word that is one of its commands is that command
//	ur harness <prompt>      any other word is a prompt, and several words are one prompt
//	ur harness -c <prompt>   the next word is a prompt, whatever it reads like
//	ur harness -- <prompt>   the same of every word that follows
//	ur harness -             the prompt is what stands on standard input
//
// A word that is a slip of the hand away from a command starts nothing: ur names the command.

package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/urhelp"
)

// The usage lines of ur harness with a prompt, as a person reads them.
const urHarnessPromptUsage = "  ur harness [-c] <prompt> [--task=<type>] [--plan] [--agent=<name>] [--model=<name>] [--run-budget=<usd>] [--json] [--network=<net>]\n" +
	"  ur harness [-c] <prompt> (--enclave=<name> | --device=<device>) [--agent=<name>] [--model=<name>] [--json] [--network=<net>]"

// The same as docopt reads them, once arrangeUrHarnessWords has put the prompt last.
const urHarnessPromptForms = "  ur harness [--task=<type>] [--plan] [--agent=<name>] [--model=<name>] [--run-budget=<usd>] [--json] [--network=<net>] -- <prompt>\n" +
	"  ur harness (--enclave=<name> | --device=<device>) [--agent=<name>] [--model=<name>] [--json] [--network=<net>] -- <prompt>"

// The prompt that stands for standard input.
const urHarnessPromptOfStdin = "-"

// The options of ur harness, those that take a value and those that take none.
var (
	urHarnessValueOptions = []string{"--agent", "--device", "--enclave", "--model", "--network", "--run-budget", "--task"}
	urHarnessFlags        = []string{"--json", "--plain", "--plan"}
)

// The words past ur harness, told apart.
type urHarnessWords struct {
	options []string
	prompt  []string
	// The prompt follows -c or --, so none of it is read as a command.
	marked bool
	// The command that the first word is, nil for none.
	subcommand *urHarnessSubcommand
	// Some option is none of ur harness's own, which docopt says, or takes for the beginning of one.
	unknown bool
}

func splitUrHarnessWords(args []string) *urHarnessWords {
	words := &urHarnessWords{}
	for at := 0; at < len(args); at += 1 {
		word := args[at]
		name, _, joined := strings.Cut(word, "=")
		switch {
		case word == "--":
			words.prompt, words.marked = append(words.prompt, args[at+1:]...), true
			return words
		case word == "-c" && at+1 < len(args):
			at += 1
			words.prompt, words.marked = append(words.prompt, args[at]), true
		case slices.Contains(urHarnessFlags, word) || joined && slices.Contains(urHarnessValueOptions, name):
			words.options = append(words.options, word)
		case slices.Contains(urHarnessValueOptions, word) && at+1 < len(args):
			at += 1
			words.options = append(words.options, word, args[at])
		case strings.HasPrefix(word, "-") && word != urHarnessPromptOfStdin && !strings.ContainsAny(word, " \t\n"):
			words.options, words.unknown = append(words.options, word), true
		case len(words.prompt) == 0 && urHarnessSubcommands[word] != nil:
			words.subcommand = urHarnessSubcommands[word]
			return words
		default:
			words.prompt = append(words.prompt, word)
		}
	}
	return words
}

// The words past ur harness as docopt takes them, and the usage lines that they are of, so that no command of ur harness
// that lacks a word is read as a prompt.
func arrangeUrHarnessWords(args []string) (arranged []string, usage string) {
	words := splitUrHarnessWords(args)
	switch {
	case words.subcommand != nil:
		return args, words.subcommand.usage
	case words.unknown:
		return args, urHarnessUsageLines()
	case len(words.prompt) == 0:
		return args, urHarnessUsage
	}
	return append(words.options, "--", strings.Join(words.prompt, " ")), urHarnessPromptForms
}

// Why a prompt starts nothing: its first word is nearly one of ur harness's commands. "" for every other.
func refuseUrHarnessWords(args []string) string {
	words := splitUrHarnessWords(args)
	if words.marked || words.subcommand != nil || words.unknown || len(words.prompt) == 0 || strings.ContainsAny(words.prompt[0], " \t\n") {
		return ""
	}
	names := []string{}
	for name := range urHarnessSubcommands {
		names = append(names, name)
	}
	slices.Sort(names)
	near := urhelp.Nearest(words.prompt[0], names)
	if near == "" {
		return ""
	}
	return fmt.Sprintf("ur harness has no command %q: did you mean ur harness %s?\n\nTo ask your agent that: ur harness -c %q",
		words.prompt[0], near, strings.Join(words.prompt, " "))
}
