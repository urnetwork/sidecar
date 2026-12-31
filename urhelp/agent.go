package urhelp

import (
	"regexp"
	"strings"
	"sync"
)

// Compiled at the first use, since an app that starts asks for none.
var (
	agentValue  = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(--[a-z-]+) (<[^>]+>)`) })
	agentChoice = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`<[^<>]*\|[^<>]*>`) })
)

// An agent's usage line as ur's own are written: a value after =, and a choice of values without |.
func AgentLine(line string) string {
	line = agentValue().ReplaceAllString(line, "$1=$2")
	return agentChoice().ReplaceAllStringFunc(line, func(choice string) string { return strings.ReplaceAll(choice, "|", "_or_") })
}

// What ur help tells an agent in a run of one of its commands, whose usage there is its own: the command's text, with the
// options and the examples that fit that. "" for a command without a text. Whatever runs a network's core gives it this as
// HarnessSettings.CommandText: ur's daemon, each app and ur.io's page.
func AgentText(words []string, usage string) string {
	book := Embedded()
	if len(words) == 0 || book.Text(words) == nil {
		return ""
	}
	command := NewCommand(words[0], "  "+AgentLine(usage), "")
	inner, _ := command.Match(words)
	return book.PageForUsage(command, inner)
}
