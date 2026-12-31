//go:build !ios_extension

// The marks of an agent's programs (§16.6): a variable that a harness puts into the environment of each program it
// starts for its agent, and that what the program starts inherits. The rules that tell an agent's program from the
// person's read it where the ancestry has nothing left to say, `(ur ... &)` in an agent's shell.
//
// A mark only ever says "an agent". Without one nothing is said: a harness that isn't listed gives none, and an agent
// that empties its environment (`env -i`) has none. A person's program has one where an agent started what it runs in,
// a tmux server or an editor, until the person starts that themselves.
//
// The variables are the harness's own, each named by its documentation or its source at the version beside it. One that
// a harness's extension also sets in a person's terminal is no mark: CLAUDECODE is not here for that. No value is
// kept, and nothing of an environment leaves the reader but which variable of this table was there: a refusal names it,
// so that a person who did type the command knows what to do. The table never changes; safe for concurrent use.

package sidecar

import (
	"bytes"
	"os"
	"slices"
	"strings"
)

// The variable ur gives what it starts for an agent: the harness of `ur gateway run` and `ur claude`, and each command
// our own Harness runs in the agents' container.
const agentMarkVariable = "UR_AGENT"

// The entry ur sets.
const AgentMarkEnvironment = agentMarkVariable + "=1"

// One harness's mark.
type agentMark struct {
	harness  string
	variable string
	// The names the harness's own program goes by, as processBaseName gives them.
	programs []string
}

// One line a harness.
var agentMarks = []*agentMark{
	{harness: "ur", variable: agentMarkVariable, programs: []string{"ur"}},
	// code.claude.com/docs/en/env-vars on 2026-12-23: the Bash, PowerShell and Monitor tools, hooks and the status line,
	// from 2.1.172
	{harness: "claude", variable: "CLAUDE_CODE_CHILD_SESSION", programs: []string{"claude", "node"}},
	// openai/codex 0.180.0, codex-rs/protocol/src/shell_environment.rs and core/src/unified_exec/process_manager.rs
	{harness: "codex", variable: "CODEX_THREAD_ID", programs: []string{"codex"}},
	// google-gemini/gemini-cli 0.74.1, docs/tools/shell.md and packages/core/src/services/shellExecutionService.ts
	{harness: "gemini", variable: "GEMINI_CLI", programs: []string{"gemini", "node"}},
	// github/copilot-cli, changelog.md at 1.0.129: from 0.0.421
	{harness: "copilot", variable: "COPILOT_CLI", programs: []string{"copilot", "node"}},
	// anomalyco/opencode 2.6.7, packages/core/src/tool/plugin/shell.ts
	{harness: "opencode", variable: "OPENCODE_SESSION_ID", programs: []string{"opencode"}},
	// QwenLM/qwen-code 0.31.0, packages/core/src/services/shellExecutionService.ts
	{harness: "qwen", variable: "QWEN_CODE", programs: []string{"qwen", "node"}},
	// docs.grok.com/build/agents-window/agent/tools/terminal on 2026-12-23, Cursor's agent and Grok Build
	{harness: "cursor", variable: "CURSOR_AGENT", programs: []string{"cursor-agent", "grok", "node"}},
}

// The programs that are a harness's and nothing else, as processBaseName gives them, a name followed by "-" too. One above
// a caller makes it an agent's for what is the person's alone (agentAbove), whether or not ur's hooks reach it. node and
// ur are not here: a person's programs run in them too, an editor's terminals on another computer and ur's own helpers,
// and what a harness starts through one has its mark. Antigravity's program is, though its maker names no mark.
var agentPrograms = []string{"claude", "codex", "gemini", "copilot", "opencode", "qwen", "cursor-agent", "grok", "agy"}

// The one of agentPrograms that name is; empty for none.
func agentProgramOf(name string) string {
	for _, program := range agentPrograms {
		if name == program || strings.HasPrefix(name, program+"-") {
			return program
		}
	}
	return ""
}

// The variable of the first mark in this process's environment, which getenv reads; empty for none, which says nothing.
func AgentMarkOf(getenv func(name string) string) string {
	for _, mark := range agentMarks {
		if getenv(mark.variable) != "" {
			return mark.variable
		}
	}
	return ""
}

// By what a command is taken for an agent's, in words for the person who may have typed it: a harness's program above it, or
// its mark. "" for neither.
func agentSignText(mark string, program string) string {
	switch {
	case program != "":
		return program + " started what this command runs in"
	case mark != "":
		return mark + " is set, so an agent started what this command runs in"
	}
	return ""
}

// What Linux calls a node of version 24 or later that gave itself no name, as processBaseName gives it.
const agentNodeMainThread = "mainthread"

// Whether a process of name, as processBaseName gives it, may be a harness's own program: one of the table's names, or
// one followed by "-", as Codex's binary is named for its target. A node or a ur that carries a mark itself is an
// agent's own.
func agentProgramNamed(name string, marked bool) bool {
	if marked && agentProgramAsMarked(name) {
		return false
	}
	if name == agentNodeMainThread {
		name = "node"
	}
	return slices.ContainsFunc(agentMarks, func(mark *agentMark) bool {
		return slices.ContainsFunc(mark.programs, func(program string) bool { return name == program || strings.HasPrefix(name, program+"-") })
	})
}

// Whether a program of name, as processBaseName gives it, is a harness's own only while it carries no mark itself.
func agentProgramAsMarked(name string) bool {
	return name == "node" || name == agentNodeMainThread || name == "ur"
}

// The variable of the first mark in an environment, entries of name=value each ended by a NUL; empty for none. A variable
// with an empty value is none.
func environmentMark(environment []byte) string {
	for entry := range bytes.SplitSeq(environment, []byte{0}) {
		name, value, _ := bytes.Cut(entry, []byte("="))
		if len(value) == 0 {
			continue
		}
		for _, mark := range agentMarks {
			if mark.variable == string(name) {
				return mark.variable
			}
		}
	}
	return ""
}

// environment without any mark: what ur's own daemon runs with, since an agent's ur command may have started it, and
// what the daemon starts for the person later is not that agent's.
func EnvironmentWithoutAgentMarks(environment []string) []string {
	return slices.DeleteFunc(slices.Clone(environment), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.ContainsFunc(agentMarks, func(mark *agentMark) bool { return mark.variable == name })
	})
}

// Takes the marks out of this process's environment: ur's daemon calls it as it starts, before it starts anything.
func DropAgentMarks() error {
	for _, mark := range agentMarks {
		if err := os.Unsetenv(mark.variable); err != nil {
			return err
		}
	}
	return nil
}
