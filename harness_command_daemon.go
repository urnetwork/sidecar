//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// §15.1's terminal spellings for commands that use a native Harness tool. Both entry points
// resolve one argv against the same built-in table, schema, profile, availability and handler.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// This method accepts only the §15.1 commands absent from the original CLI. It cannot invoke a
// shell, name a tool, select a caller, grant access to a boundary tool, or set trust or confirmation.
const HarnessDaemonMethodCommand = "harness.command"

// The CLI removes presentation and network flags. Arguments stay words even if they contain quotes.
type HarnessCommandParams struct {
	Network string   `json:"network,omitempty"`
	Words   []string `json:"words"`
	Stdin   *string  `json:"stdin,omitempty"`
}

// Text and structured data from the same underlying call.
type HarnessCommandReply struct {
	Text    string          `json:"text"`
	Details json.RawMessage `json:"details,omitempty"`
	Trust   string          `json:"trust"`
}

// Export only the additional terminal spellings. Other commands have their own daemon APIs, with
// terminal-specific rules for disclosures, the editor and untrusted results.
func harnessTerminalCommand(words []string) (harnessUrCommand, bool) {
	if len(words) < 2 {
		return harnessUrCommand{}, false
	}
	name := words[0] + " " + words[1]
	switch name {
	case "evs read", "evs list", "evs history", "evs write", "evs delete",
		"record query", "record append", "mail list", "mail read", "calendar list", "agents find",
		"agents summary", "agents register", "agents close", "agents wait", "agents stop", "harness models",
		"jobs read", "jobs wait", "jobs stop", "result read", "skills read", "memory note", "mentor ask", "support ls", "support read":
	default:
		return harnessUrCommand{}, false
	}
	for _, command := range harnessUrCommands() {
		if command.name == name {
			return command, true
		}
	}
	return harnessUrCommand{}, false
}

// Preserve the existing whole-repository evs delete by id. A file operand is a qualified EVS URL.
func HarnessCommandUsage(words []string) (usage string, readsStdin bool) {
	cmd, ok := harnessTerminalCommand(words)
	if !ok || cmd.name == "evs delete" && len(words) > 2 && !strings.HasPrefix(words[2], "ur://") {
		return "", false
	}
	return cmd.help(), cmd.input != ""
}

// The same grammar for ur help at a terminal without opening a session.
func HarnessCommandHelp(words []string) string {
	for _, command := range harnessUrCommands() {
		if slices.Equal(strings.Fields(command.name), words) {
			return command.help()
		}
	}
	return ""
}

// The usage line of each command that HarnessCommandUsage serves at a terminal, where every one also takes --json and
// --network. One that reads standard input ends in " < <file>".
func HarnessCommandLines() []string {
	lines := []string{}
	for _, command := range harnessUrCommands() {
		if _, ok := harnessTerminalCommand(strings.Fields(command.name)); !ok {
			continue
		}
		line := command.help()
		if command.input != "" {
			line, _, _ = strings.Cut(line, " (")
		}
		if line += " [--json] [--network=<net>]"; command.input != "" {
			line += " < <file>"
		}
		lines = append(lines, line)
	}
	return lines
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

var errHarnessCommandCaller = errors.New("ur: could not bind the caller to its runs")
var errHarnessCommandNoRun = errors.New("no run")

// As for web search, trust only the peer pid from the daemon's connection. A process under a
// harness outside this network must not gain a person's privileges by switching networks.
func HarnessCommandDaemonMethod(hosted func() []DaemonNetwork) *DaemonMethod {
	return &DaemonMethod{Name: HarnessDaemonMethodCommand, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &HarnessCommandParams{}
		if err := harnessDaemonParams(call, params); err != nil {
			return nil, err
		}
		if call.Sidecar == nil || call.Hello == nil || call.Hello.PeerPid <= 0 || hosted == nil {
			return nil, errHarnessCommandCaller
		}
		store, err := call.Sidecar.Runs()
		if err != nil {
			return nil, errHarnessCommandCaller
		}
		bound, err := webSearchAncestorRunsOn(ctx, store, call.Sidecar.settings.Ingest.processTable(), call.Sidecar.settings.Ingest, int(call.Hello.PeerPid))
		if err != nil || len(bound) == 0 && harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
			return nil, errHarnessCommandCaller
		}
		found, err := call.Sidecar.callerRunsBeside(ctx, int(call.Hello.PeerPid))
		if err != nil {
			return nil, errHarnessCommandCaller
		}
		beside := []*harnessCommandRun{}
		for _, run := range found {
			beside = append(beside, &harnessCommandRun{store: run.Runs, id: run.RunId})
		}
		harness, err := call.Sidecar.Harness()
		if err != nil {
			return nil, err
		}
		return harness.terminalCommand(ctx, params, bound, call.Agent, beside...)
	}}
}

// The run view exists only during this call. A terminal without a run can still read a skill or
// write to the person's repository but cannot reach a job, retained result, memory or mentor.
func (self *Harness) terminalCommand(ctx context.Context, params *HarnessCommandParams, bound []*RunFile, identity *SidecarAgent, beside ...*harnessCommandRun) (*HarnessCommandReply, error) {
	command, ok := harnessTerminalCommand(params.Words)
	if !ok || params.Stdin != nil && (!utf8.ValidString(*params.Stdin) || command.input == "") {
		return nil, errHarnessDaemonParams
	}
	for _, word := range params.Words {
		if !utf8.ValidString(word) {
			return nil, errHarnessDaemonParams
		}
	}
	if len(bound) == 0 && slices.Contains([]string{"jobs", "result", "memory", "mentor"}, params.Words[0]) {
		return nil, errHarnessCommandNoRun
	}
	runs := &harnessCommandRuns{HarnessRunStore: self.runs, beside: beside}
	for _, file := range bound {
		if file == nil || file.RunId == (Id{}) || self.runs == nil {
			return nil, errHarnessCommandCaller
		}
		// A vanished ancestor must not be recreated by a later write-ahead taint.
		if _, err := self.runs.Get(file.RunId); err != nil {
			return nil, errHarnessCommandCaller
		}
		if !slices.Contains(runs.ids, file.RunId) {
			runs.ids = append(runs.ids, file.RunId)
		}
	}
	if err := self.outsideRefusal(runs.ids...); err != nil {
		return nil, err
	}
	run := &HarnessRun{runs: runs, gate: self.gate, approvals: self.approvals, autoVerdicts: self.autoVerdicts}
	name := ""
	if len(runs.ids) > 0 {
		run.runId = runs.ids[0]
		run.affinityRunId = run.runId
		if identity != nil {
			name = identity.Label
			if identity.Id != nil {
				run.agentId = *identity.Id
			}
		}
	}
	agent := &harnessAgent{harness: self, run: run, spec: &HarnessAgentSpec{}, profile: HarnessProfileLocal, strength: HarnessStrengthWeak}
	if command.tool == "mentor_ask" {
		// Only the nearest live run's own declaration can express a pairing. The daemon's
		// asserted agent label is not an authority for this call.
		if len(runs.ids) != 1 || !self.bindTerminalMentor(agent) {
			return nil, errHarnessCommandNoRun
		}
		name = agent.cardName()
	}
	input, err := json.Marshal(map[string]any{"command": harnessTerminalLine(params.Words), "stdin": params.Stdin})
	if err != nil {
		return nil, err
	}
	resolved, err := agent.urInvocation(ctx, harnessToolSpecs[harnessToolUr], input)
	if err != nil {
		return nil, err
	}
	if resolved.spec.Name != command.tool {
		return nil, errHarnessDaemonParams
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: name, Profile: agent.profile, ToolName: resolved.spec.Name, ToolCallId: NewId().String()})
	ran, err := harnessRunToolCall(ctx, call, resolved.spec, resolved.tool, resolved.args, nil)
	if err != nil {
		return nil, err
	}
	result := ran.result
	return &HarnessCommandReply{Text: result.Text, Details: result.Details, Trust: result.Trust}, nil
}

// Bind only the declaration and caller snapshot, retaining the terminal's own run and taint
// handling. A closed run, another profile or a different run of the same name cannot be used.
func (self *Harness) bindTerminalMentor(terminal *harnessAgent) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	for _, current := range self.agents {
		if current.run.Id() != terminal.run.Id() || current.profile != terminal.profile {
			continue
		}
		current.stateLock.Lock()
		defer current.stateLock.Unlock()
		if current.closed {
			return false
		}
		terminal.name = current.name
		terminal.run.agentId = current.id
		terminal.toolSet = current.toolSet
		terminal.spec.Tools = slices.Clone(current.spec.Tools)
		return true
	}
	return false
}
