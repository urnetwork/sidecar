package urhelp

import (
	"regexp"
	"strings"
)

var (
	agentLineValue  = regexp.MustCompile(`(--[a-z-]+) (<[^>]+>)`)
	agentLineChoice = regexp.MustCompile(`<[^<>]*\|[^<>]*>`)
)

// An agent's usage line as ur's own are written: a value after =, and a choice of values without |.
func AgentLine(line string) string {
	line = agentLineValue.ReplaceAllString(line, "$1=$2")
	return agentLineChoice.ReplaceAllStringFunc(line, func(choice string) string { return strings.ReplaceAll(choice, "|", "_or_") })
}

// What ur help tells an agent in a run of the command of these words, whose usage there is its own: the command's text,
// with the options and the examples that fit that. "" for a command with no text. Whoever hosts a Harness gives it this
// (sidecar's HarnessSettings.CommandText), ur's daemon and an app alike.
func AgentText(words []string, usage string) string {
	book := Embedded()
	if len(words) == 0 || book.Text(words) == nil {
		return ""
	}
	command := NewCommand(words[0], "  "+AgentLine(usage), "")
	inner, _ := command.Match(words)
	return book.PageForUsage(command, inner)
}
