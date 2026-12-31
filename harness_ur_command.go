//go:build !ios_extension && !sidecar_http

// One ur invocation for a weak run (§42.7). A fixed table maps words to native tools. The registry, profile,
// explicit ceiling and availability narrow that table for each call. Never resolve a program on PATH.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// One command, its help line, the built-in that serves it, the positional argument names in order and the
// one field that may take stdin. A missing built-in leaves the command out of the agent's help and dispatch.
type harnessUrCommand struct {
	name        string
	usage       string
	tool        string
	positionals string
	input       string
	// One thing of many that its tool does, so that the tool's own name never stands for it.
	isPart bool
}

// Collects both parts of the command name before considering a single-word name.
func harnessUrCommands() []harnessUrCommand {
	return []harnessUrCommand{
		{name: "rg", usage: "[options] <pattern> [path]", tool: "rg"},
		{name: "grep", usage: "[-inF] <pattern> [path]", tool: "grep", positionals: "pattern path"},
		{name: "find", usage: "<glob or words> [--path <path>]", tool: "find", positionals: "query"},
		{name: "ls", usage: "[path]", tool: "ls", positionals: "path"},
		{name: "calc", usage: "'<Excel formula>' [table] [--by <columns>] (or a table in stdin)", tool: HarnessToolUrBash, input: "command", isPart: true},
		{name: "open", usage: "<path or words>", tool: "find", positionals: "pattern"},
		{name: "search", usage: "<words>", tool: "search", positionals: "query"},
		{name: "evs read", usage: "<path> [--version <n>]", tool: "evs_read", positionals: "path"},
		{name: "evs list", usage: "<path>", tool: "evs_list", positionals: "path"},
		{name: "evs history", usage: "<path>", tool: "evs_history", positionals: "path"},
		{name: "evs undo", usage: "<path> --version <n> [--line <n>] (undoes what that version did, or one line of it, and keeps all that came since)", tool: HarnessToolUrBash, isPart: true},
		{name: "evs write", usage: "<path> [--base-version <n>] (contents in stdin)", tool: "evs_write", positionals: "path", input: "content"},
		{name: "evs delete", usage: "<path> --base-version <n>", tool: "evs_delete", positionals: "path"},
		{name: "folder list", usage: "[folder] [path]", tool: HarnessToolFolderList, positionals: "folder path"},
		{name: "folder read", usage: "<folder> <path> [--to <path>]", tool: HarnessToolFolderRead, positionals: "folder path"},
		{name: "folder write", usage: "<folder> <path> [--from <path>] (contents in stdin)", tool: HarnessToolFolderWrite, positionals: "folder path", input: "content"},
		{name: "folder delete", usage: "<folder> <path>", tool: HarnessToolFolderDelete, positionals: "folder path"},
		{name: "go build", usage: "<folder>", tool: HarnessToolGoBuild, positionals: "path"},
		{name: "go run", usage: "<folder> --sha256 <hash> [--timeout-s <n>]", tool: HarnessToolGoRun, positionals: "path"},
		{name: "record query", usage: "<log>", tool: "record_query", positionals: "log"},
		{name: "record append", usage: "<kind> (text in stdin)", tool: "record_append", positionals: "kind", input: "text"},
		{name: "mail list", usage: "[--unread] [--alias <address>]", tool: HarnessToolMailList},
		{name: "mail read", usage: "<id>", tool: HarnessToolMailRead, positionals: "id"},
		{name: "calendar list", usage: "--from <time> --to <time>", tool: CalendarToolList},
		{name: "web-search", usage: "<query>... [--objective <text>] [--mode <mode>]", tool: WebSearchToolName},
		{name: "git", usage: "<subcommand> [arguments]", tool: HarnessToolGit},
		{name: "repo create", usage: "<name> [--git]", tool: HarnessToolRepoCreate, positionals: "name"},
		{name: "jj", usage: "<subcommand> [arguments]", tool: HarnessToolJj},
		{name: "threads", usage: "[--where <place>]", tool: "threads_list"},
		{name: "models show", usage: "<name>", tool: inferModelsListToolName},
		{name: "models", usage: "[--filter <provider|local|tee>]", tool: inferModelsListToolName},
		{name: "compute status", tool: HarnessToolComputeBalance},
		{name: "compute spend", tool: HarnessToolComputeSpend},
		{name: "agents ls", usage: "[--retired]", tool: AgentToolList},
		{name: "agents find", usage: "<task>", tool: AgentToolFind, positionals: "task"},
		{name: "agents inbox", tool: AgentToolInbox},
		{name: "agents summary", usage: "<text>", tool: AgentToolSummary, positionals: "text"},
		{name: "agents register", usage: "[<name>]", tool: AgentToolRegister, positionals: "name"},
		{name: "agents close", usage: "<thread>", tool: AgentToolClose, positionals: "thread"},
		{name: "agents wait", usage: "<agent>", tool: HarnessToolAgentWait, positionals: "agent"},
		{name: "agents stop", usage: "<agent>", tool: HarnessToolAgentStop, positionals: "agent"},
		{name: "harness ls", usage: "[--enclave <name>] [--live] [--untrusted <withhold|include>]", tool: "harness_list"},
		{name: "harness models", usage: "[<model>]", tool: "harness_models", positionals: "model"},
		{name: "harness runs", usage: "[--agent <label or id>] [--size]", tool: harnessToolRuns},
		{name: "listeners", tool: ListenersToolName},
		{name: "connections ls", tool: "connections_list"},
		{name: "jobs read", usage: "<id> [--from <line>] [--lines <count>]", tool: "job_read", positionals: "id"},
		{name: "jobs wait", usage: "<id>... --mode <any|all> --timeout-ms <n>", tool: "job_wait"},
		{name: "jobs stop", usage: "<id>", tool: "job_stop", positionals: "id"},
		{name: "result read", usage: "<id>", tool: HarnessToolResultRead, positionals: "id"},
		{name: "skills read", usage: "<name>", tool: "skill_read", positionals: "name"},
		{name: "skillhub search", usage: "<what the work needs>", tool: HarnessToolSkillFind, positionals: "needed"},
		{name: "skillhub show", usage: "<name> [file]", tool: HarnessToolSkillFind, positionals: "name file"},
		{name: "memory note", usage: "<text> --why <reason> --how <application> --source <id|latest>", tool: "memory_note", positionals: "text"},
		{name: "mentor ask", usage: "<question>", tool: "mentor_ask", positionals: "question"},
		{name: "support ls", tool: HarnessToolSupportList},
		{name: "support read", usage: "<entry>", tool: HarnessToolSupportRead, positionals: "entry"},
	}
}

// The words of a command that a terminal knows by another name (CO-253).
func harnessUrSameWords(words []string) []string {
	switch {
	case 0 < len(words) && words[0] == "cat":
		return append([]string{"evs", "read"}, words[1:]...)
	case 1 < len(words) && words[0] == "evs" && words[1] == "log":
		return append([]string{"evs", "history"}, words[2:]...)
	}
	return words
}

// A stable help line that never includes untrusted input.
func (self harnessUrCommand) help() string {
	return strings.TrimSpace("ur " + self.name + " " + self.usage)
}

// Whether word asks for a command's help.
func harnessAsksHelp(word string) bool {
	return word == "-h" || word == "--help" || word == "-?" || word == "--?"
}

// words as ur help's own, where what asks for help stands before a command or after it. After rg and grep, and the commands
// of git and jj, they answer that themselves.
func harnessHelpWords(words []string) []string {
	if 0 < len(words) && harnessAsksHelp(words[0]) {
		return append([]string{"help"}, words[1:]...)
	}
	last := len(words) - 1
	if last < 0 || !harnessAsksHelp(words[last]) {
		return words
	}
	command := strings.Join(words[:last], " ")
	if command != "" && (command == "rg" || command == "grep" ||
		!slices.ContainsFunc(harnessUrCommands(), func(known harnessUrCommand) bool { return known.name == command })) {
		return words
	}
	return append([]string{"help"}, words[:last]...)
}

// What ur help tells of the one command: its text, or its usage line.
func (self *Harness) commandText(command harnessUrCommand) string {
	if self.settings.CommandText != nil {
		if text := self.settings.CommandText(strings.Fields(command.name), command.help()); text != "" {
			return strings.TrimRight(text, "\n")
		}
	}
	return command.help()
}

// Parse a single line into literal words. Quotes group words and backslash escapes a single literal. Refuse
// shell operators, substitutions and unquoted wildcards. Stand-ins are reserved to their boundary tools.
func harnessUrWords(line string) ([]string, error) {
	invalid := errors.New("Use one command and its arguments. Quote words containing spaces. No shell operators, variables or globs. Try ur help.")
	if !utf8.ValidString(line) || strings.ContainsAny(line, "\r\n⟦⟧") {
		return nil, invalid
	}
	var quote rune
	var word strings.Builder
	var words []string
	escaped := false
	started := false
	finish := func() {
		if started {
			words = append(words, word.String())
			word.Reset()
			started = false
		}
	}
	for _, c := range line {
		switch {
		case c != '\t' && unicode.IsControl(c):
			return nil, invalid
		case escaped:
			word.WriteRune(c)
			escaped = false
		case c == '\\' && quote != '\'':
			started = true
			escaped = true
		case c == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(c)
		case c == '\'' || c == '"':
			started = true
			quote = c
		case c == ' ' || c == '\t':
			finish()
		case strings.ContainsRune("|<>;&$\x60*?[]()", c):
			return nil, invalid
		default:
			started = true
			word.WriteRune(c)
		}
	}
	if quote != 0 || escaped {
		return nil, invalid
	}
	finish()
	if len(words) > 0 && words[0] == "ur" {
		words = words[1:]
	}
	if len(words) == 0 {
		return nil, invalid
	}
	return words, nil
}

// harnessUrRefusal for this agent: it asks its person for a repository where it has the command for it.
func (self *harnessAgent) urRefusal(ctx context.Context, words []string) error {
	if 1 < len(words) && words[0] == "repo" && words[1] == "create" {
		if _, _, asks := self.commandTool(ctx, harnessUrCommand{tool: HarnessToolRepoCreate}); asks {
			return nil
		}
	}
	return harnessUrRefusal(words)
}

// Returns an explicit refusal for a person's command or a typed boundary. Check this before matching a
// shorter command, so models set cannot be treated as models and no control action can be delegated.
func harnessUrRefusal(words []string) error {
	if len(words) == 0 {
		return errors.New("Try ur help.")
	}
	name := words[0]
	if len(words) > 1 {
		name += " " + words[1]
	}
	switch words[0] {
	case "approve", "approvals", "secrets", "redact", "redactions", "connect", "provider-key", "install", "setup", "doctor":
		return harnessPersonAlone(words[0])
	case "bash":
		return errors.New("Use the bash tool in an enclave.")
	case "ssh":
		return errors.New("Use the ssh_exec tool.")
	case "fetch":
		return errors.New("Use the web_fetch tool.")
	}
	switch name {
	case "repo create":
		// for an agent that can't ask for one (harnessAgent.urRefusal)
		return errors.New("nothing was made: " + RepoAbsentNote(strings.Join(words[2:min(len(words), 3)], ""), RepoMakerPerson, slices.Contains(words[2:], "--git")))
	case "models set", "program share", "settings confirm", "agents revoke",
		"agents team", "agents ask", "agents asked", "agents answer", "agents answers", "agents use", "agents share", "agents end":
		return harnessPersonAlone(name)
	case "agents send", "agents broadcast", "agents prompt", "agents launch":
		return fmt.Errorf("Use the agent_%s tool.", words[1])
	case "service call", "calendar add", "calendar update", "calendar delete", "support send", "harness run", "harness continue", "enclave create", "enclave start", "enclave stop", "enclave delete":
		return fmt.Errorf("Use the %s tool.", strings.ReplaceAll(name, " ", "_"))
	}
	return nil
}

// A command argument by the handler's declared type, or the word itself where it isn't JSON. The full payload is read and
// checked by the schema after converting argv. No option is copied through unless the handler actually declares it.
func harnessUrValue(property *harnessToolSchema, word string) (any, bool) {
	if property == nil {
		return nil, false
	}
	if slices.Contains(property.types, "string") || slices.ContainsFunc(property.enum, func(choice harnessToolSchemaChoice) bool {
		_, ok := choice.value.(string)
		return ok
	}) {
		return word, true
	}
	if value, ok := readHarnessToolSchemaJSON([]byte(word)); ok {
		return value, true
	}
	return word, true
}

// Convert the arguments after the command name to the same JSON its typed tool takes. Reject duplicates,
// including fields supplied both as flags and positionals. Git's own handler takes literal argv.
func (self harnessUrCommand) arguments(ctx context.Context, harness *Harness, words []string, stdin *string, schema *harnessToolSchema, limit int) ([]byte, error) {
	invalid := errors.New("Usage: " + self.help())
	if schema == nil || (stdin != nil && (self.input == "" || strings.ContainsAny(*stdin, "⟦⟧"))) {
		return nil, invalid
	}
	fields := map[string]any{}
	switch {
	case self.name == "git" || self.name == "jj" || self.name == "rg" || self.name == "grep" && schema.properties["args"] != nil:
		if len(words) == 0 {
			return nil, invalid
		}
		fields["args"] = words
	case self.name == "open":
		if len(words) == 0 || strings.HasPrefix(words[0], "-") {
			return nil, invalid
		}
		// a slash, a dot or a glob makes one word a path. Several words are what find looks for in names, dots and
		// slashes among them, and a path with a space in it is the name they match whole
		target, field := strings.Join(words, " "), "query"
		if strings.ContainsAny(target, "*?[") || strings.ContainsAny(target, "/.") && len(strings.Fields(target)) == 1 {
			field = "pattern"
		}
		fields[field] = target
		fields["limit"] = harness.settings.OpenCardCount
	case self.isPart:
		// the script shell has it, over the network's files by the rules of any script
		if len(words) == 0 {
			return nil, invalid
		}
		script := "ur " + self.name + " " + harnessTerminalLine(words)
		if stdin != nil {
			script = "printf %s " + harnessTerminalLine([]string{*stdin}) + " | " + script
		}
		fields["command"] = script
	case self.name == "models show":
		if len(words) != 1 || words[0] == "" || strings.HasPrefix(words[0], "-") {
			return nil, invalid
		}
	default:
		positionals := strings.Fields(self.positionals)
		described := []string{}
		flags := true
		for len(words) > 0 {
			word := words[0]
			words = words[1:]
			key := ""
			if flags && word == "--" {
				flags = false
				continue
			}
			if flags && self.tool == "grep" && strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "--") && word != "-" {
				for _, option := range word[1:] {
					switch option {
					case 'n':
						// grep always prints line numbers.
					case 'i':
						fields["ignoreCase"] = true
					case 'F':
						fields["literal"] = true
					default:
						return nil, invalid
					}
				}
				continue
			}
			if flags && strings.HasPrefix(word, "--") {
				name, value, hasValue := strings.Cut(word[2:], "=")
				key = strings.ReplaceAll(name, "-", "_")
				switch {
				case self.name == "jobs wait" && key == "ids":
					return nil, invalid
				case self.name == "agents ls" && key == "retired":
					key = "include_retired"
				case self.name == "calendar list" && key == "from":
					key = "start"
				case self.name == "calendar list" && key == "to":
					key = "end"
				case self.name == "web-search" && key != "mode" && key != "objective":
					return nil, invalid
				}
				if self.tool == "grep" && key == "ignore_case" {
					key = "ignoreCase"
				}
				property := schema.properties[key]
				if property == nil {
					return nil, invalid
				}
				switch {
				case hasValue:
					word = value
				case slices.Contains(property.types, "boolean"):
					word = "true"
				case len(words) > 0:
					word, words = words[0], words[1:]
				default:
					return nil, invalid
				}
			} else {
				if self.name == "jobs wait" && (!flags || !strings.HasPrefix(word, "-")) {
					if word == "" {
						return nil, invalid
					}
					ids, _ := fields["ids"].([]string)
					fields["ids"] = append(ids, word)
					continue
				}
				if self.name == "web-search" && (!flags || !strings.HasPrefix(word, "-")) {
					queries, _ := fields["queries"].([]string)
					fields["queries"] = append(queries, word)
					continue
				}
				if self.name == "find" && (!flags || !strings.HasPrefix(word, "-")) {
					described = append(described, word)
					continue
				}
				if len(positionals) == 0 || flags && strings.HasPrefix(word, "-") {
					return nil, invalid
				}
				key, positionals = positionals[0], positionals[1:]
			}
			if _, supplied := fields[key]; supplied || key == self.input {
				return nil, invalid
			}
			value, ok := harnessUrValue(schema.properties[key], word)
			if !ok {
				return nil, invalid
			}
			fields[key] = value
		}
		if len(described) != 0 {
			// one glob or the words of a description, as the terminal's ur find tells them apart
			key, text := "query", strings.Join(described, " ")
			if fields["pattern"] == nil && strings.ContainsAny(text, "*?[") {
				key = "pattern"
			}
			if _, supplied := fields[key]; supplied || schema.properties[key] == nil {
				return nil, invalid
			}
			fields[key] = text
		}
		if self.input != "" {
			if stdin == nil || schema.properties[self.input] == nil {
				return nil, invalid
			}
			fields[self.input] = *stdin
		}
	}
	if schema.properties["base_version"] != nil {
		urEvsFields(self.name, fields)
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, invalid
	}
	// a word has no type, so nothing of how it was read is worth a note
	reader := &ToolArguments{name: self.tool, schema: schema, limit: limit, reads: func() bool { return false }}
	reading := reader.Read(data)
	if issue := reading.Refusal(); issue != "" {
		return nil, fmt.Errorf("%w. %s", invalid, issue)
	}
	return reading.Arguments(), nil
}

// Shell argv is already tokenized. Quote every word for the shared in-process parser. Single quotes
// in a word stay literal. No shell sees this string.
func harnessTerminalLine(words []string) string {
	quoted := make([]string, 0, len(words))
	for _, word := range words {
		quoted = append(quoted, "'"+strings.ReplaceAll(word, "'", "'\\''")+"'")
	}
	return strings.Join(quoted, " ")
}
