//go:build !ios_extension && !sidecar_http

// The weak harness's ur tool (§42.7). A command resolves to a typed built-in before dispatch, so the
// handler sees exactly the same tier, gate, agent, call id, workspace and taint machinery. Its name is
// kept for mail references and search stubs. The model and the event stream use the original ur call.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Stable command contract. The input text is never interpolated into the command.
const (
	harnessToolUr        = "ur"
	harnessUrDescription = "Runs one sidecar command, as the CLI would, and returns what it prints: one command line in the CLI's grammar, with no shell, pipes or redirection. ur help lists the commands. Each command keeps its own approvals."
	harnessUrSchema      = `{"type":"object","properties":{"command":{"type":"string","minLength":1},"stdin":{"type":"string"}},"required":["command"],"additionalProperties":false}`
)

// The registration only serves weak runs. Every command keeps its own profile check too.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     harnessToolUr,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		WeakOnly: true,
		New:      newHarnessUrTool,
	})
}

// The native command table and its available subset for one call.
type harnessUrTool struct {
	help string
}

// Constructs a fresh command dispatcher for a Harness.
func newHarnessUrTool(harness *Harness) (HarnessTool, error) {
	return &harnessUrTool{}, nil
}

// See HarnessTool.
func (self *harnessUrTool) Name() string {
	return harnessToolUr
}

// See HarnessTool.
func (self *harnessUrTool) Description() string {
	return harnessUrDescription
}

// See HarnessTool.
func (self *harnessUrTool) Schema() []byte {
	return []byte(harnessUrSchema)
}

// Commands that may change shared resources keep the batch in submission order.
func (self *harnessUrTool) Mode() string {
	return HarnessToolSequential
}

// Only help is executed by the dispatcher. Each command runs with its handler's own tier.
func (self *harnessUrTool) Tier() string {
	return HarnessToolTierRead
}

// Only help is served here, after resolution in a live run. Other commands already dispatched to their built-ins.
func (self *harnessUrTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	if self.help == "" {
		return nil, ErrHarnessToolOutsideProfile
	}
	return &HarnessToolResult{Text: self.help, Trust: HarnessToolTrusted}, nil
}

// The built-in the active agent can reach at this instant. A named replacement cannot inherit the authority
// of the built-in, and the ceiling must admit both ur and the individual target.
func (self *harnessAgent) urTool(ctx context.Context, command harnessUrCommand) (HarnessTool, *HarnessToolSpec, bool) {
	if command.isScript || len(self.spec.Tools) > 0 && !slices.Contains(self.spec.Tools, harnessToolUr) {
		return nil, nil, false
	}
	return self.commandTool(ctx, command)
}

// The built-in that a command is, for the ur tool and for a script (harness_shell.go): one that the agent's own ceiling
// holds.
func (self *harnessAgent) commandTool(ctx context.Context, command harnessUrCommand) (HarnessTool, *HarnessToolSpec, bool) {
	if len(self.spec.Tools) > 0 && !slices.Contains(self.spec.Tools, command.tool) {
		return nil, nil, false
	}
	if self.harness.tools.frontEnd(command.tool, self.profile, self.spec.Tools) != command.tool {
		return nil, nil, false
	}
	var tool HarnessTool
	var spec *HarnessToolSpec
	var ok bool
	if command.tool == "mentor_ask" {
		// Only this agent's admitted pairing carries the mentor. The shared registry and a
		// matching agent name are never proof that the person authorized a pairing.
		if self.toolSet == nil {
			return nil, nil, false
		}
		tool, spec, ok = self.toolSet.tool(command.tool)
	} else {
		tool, spec, ok = self.harness.tools.Tool(command.tool, self.profile)
	}
	if !ok || spec == nil || tool == nil || !spec.BuiltIn || spec.Name != command.tool || tool.Name() != command.tool {
		return nil, nil, false
	}
	if offered, dynamic := tool.(HarnessToolAvailable); dynamic && !offered.Available(ctx) {
		return nil, nil, false
	}
	return tool, spec, true
}

// A single dispatch. A model's details use the allow-filtered list returned by models_list.
type harnessUrInvocation struct {
	tool  HarnessTool
	spec  *HarnessToolSpec
	args  []byte
	model string
}

// Whether the agent's own calls may name ur: a weak agent's, and those of a run an earlier release moved to a strong
// harness, which keeps the tools it had (QD-1785). No strong set declares ur itself (HarnessToolSpec.WeakOnly).
func (self *harnessAgent) servesUr() bool {
	if self.weakHarness() {
		return true
	}
	self.stateLock.Lock()
	toolSet := self.toolSet
	self.stateLock.Unlock()
	if toolSet == nil {
		return false
	}
	_, spec, declared := toolSet.tool(harnessToolUr)
	return declared && spec.BuiltIn
}

// Parse and authorize the route before any tier, tool update or approval is requested. The typed handler
// retains every access check it already enforces. Refusal text does not echo a secret or arbitrary argv.
func (self *harnessAgent) urInvocation(ctx context.Context, spec *HarnessToolSpec, args []byte) (*harnessUrInvocation, error) {
	if spec == nil || !spec.BuiltIn || !self.servesUr() {
		return nil, ErrHarnessToolOutsideProfile
	}
	var input struct {
		Command string  `json:"command"`
		Stdin   *string `json:"stdin"`
	}
	if json.Unmarshal(args, &input) != nil || input.Stdin != nil && strings.ContainsAny(*input.Stdin, "⟦⟧") {
		return nil, errors.New("Use ur(command, stdin?) without stand-ins. Try ur help.")
	}
	words, err := harnessUrWords(input.Command)
	if err != nil {
		return nil, err
	}
	help := harnessUrIsHelp(words[0])
	if help {
		if input.Stdin != nil {
			return nil, errors.New("Usage: ur help [command]")
		}
		words = words[1:]
	}
	words = harnessUrSameWords(words)
	if !help || len(words) > 0 {
		if err := harnessUrRefusal(words); err != nil {
			return nil, err
		}
		if words[0] == harnessFetchCommand {
			return nil, errors.New("Use the web_fetch tool.")
		}
	}
	var lines []string
	for _, command := range harnessUrCommands() {
		prefix := strings.Fields(command.name)
		if !help || len(words) > 0 {
			if len(words) < len(prefix) || !slices.Equal(words[:len(prefix)], prefix) || (help && len(words) != len(prefix)) {
				continue
			}
		}
		tool, target, available := self.urTool(ctx, command)
		if !available {
			continue
		}
		if help {
			lines = append(lines, command.help())
			continue
		}
		shape, ok := readHarnessToolSchemaJSON(tool.Schema())
		if !ok {
			return nil, fmt.Errorf("Unavailable. Usage: %s", command.help())
		}
		remaining := words[len(prefix):]
		data, err := command.arguments(ctx, self.harness, remaining, input.Stdin, compileHarnessToolSchema(shape).taking(command.tool), self.harness.settings.ToolRefusalByteCount)
		if err != nil {
			return nil, err
		}
		next := &harnessUrInvocation{tool: tool, spec: target, args: data}
		if command.name == "models show" {
			next.model = remaining[0]
		}
		return next, nil
	}
	if help && len(lines) > 0 {
		return &harnessUrInvocation{tool: &harnessUrTool{help: strings.Join(lines, "\n")}, spec: spec, args: args}, nil
	}
	return nil, errors.New(harnessUrUnknown(words, self.harness.settings.ToolRefusalByteCount, func(command harnessUrCommand) bool {
		_, _, ok := self.urTool(ctx, command)
		return ok
	}))
}

// Whether a command's first word asks for the commands there are.
func harnessUrIsHelp(word string) bool {
	return word == "help" || word == "--help" || word == "-h"
}

// What ur answers to words that are no command of the run: the commands that begin with the same word, else the nearest
// one, else where they are listed. Only those that the agent has are named, and nothing of the call but a word of theirs.
func harnessUrUnknown(words []string, limit int, offered func(command harnessUrCommand) bool) string {
	const unknown = "No such command in this run. "
	if len(words) == 0 {
		return unknown + "Try ur help."
	}
	begun, closest, best := []string{}, "", limit
	searches := false
	for _, command := range harnessUrCommands() {
		prefix := strings.Fields(command.name)
		typed := strings.Join(words[:min(len(prefix), len(words))], " ")
		distance := best
		if len(typed) <= len(command.name)+best {
			distance = harnessCommandDistance(typed, command.name)
		}
		begins := 1 < len(prefix) && prefix[0] == words[0]
		if !begins && best <= distance && command.name != HarnessToolSearch || !offered(command) {
			continue
		}
		searches = searches || command.name == HarnessToolSearch
		if begins {
			begun = append(begun, command.help())
		}
		if distance < best {
			best, closest = distance, command.help()
		}
	}
	switch {
	case len(begun) != 0:
		text := unknown + "ur " + words[0] + " has: " + strings.Join(begun, "; ") + "."
		if searches && 1 < len(words) && words[1] == HarnessToolSearch {
			text += " ur search <words> looks in files and mail."
		}
		return text
	case closest != "":
		return unknown + "Did you mean " + closest + "?"
	}
	return unknown + "Try ur help."
}

// The keys a call touches, a ur call's by the command it runs. A command that only reads names what it reads, so ur
// agents wait holds nothing its child needs in a workspace they share. So does one that writes toward its own agent's
// calls alone, as ur agents launch. Any other command writes every key, as a tool that names none, which keeps an
// outward command behind the reads whose taint its gate checks.
func (self *harnessAgent) commandKeys(ctx context.Context, tool HarnessTool, spec *HarnessToolSpec, args []byte) []HarnessToolKey {
	if tool.Name() == harnessToolUr {
		if command, err := self.urInvocation(ctx, spec, args); err == nil && command.tool.Name() != harnessToolUr && !harnessToolTurnWide(command.tool) {
			keys := self.callKeys(command.tool, command.args)
			if !slices.ContainsFunc(keys, func(key HarnessToolKey) bool { return key.Writes && !key.ownCalls }) {
				return keys
			}
		}
	}
	return self.callKeys(tool, args)
}

// Limit models show to a single allowed name without looking up hidden models in another catalog.
func (self *harnessUrInvocation) selectModel(result *HarnessToolResult) error {
	var answer inferModelsListAnswer
	if json.Unmarshal(result.Details, &answer) == nil {
		for _, entry := range answer.Models {
			if entry != nil && entry.Name == self.model {
				data, err := json.Marshal(entry)
				if err != nil {
					return err
				}
				result.Details = data
				result.Text = string(data)
				return nil
			}
		}
	}
	return errors.New("That model is unavailable in this run. Try ur models.")
}

// A native command already served by ur is unavailable as a second, typed interface in a default
// weak run. Keep the same reachability check for the hint as for the command itself.
func (self *harnessAgent) urHint(ctx context.Context, name string) string {
	if self.controls.TypedTools.enabled(false) {
		return ""
	}
	if _, _, offered := self.toolSet.tool(harnessToolUr); !offered {
		return ""
	}
	for _, command := range harnessUrCommands() {
		if command.tool != name || command.name == "models show" || command.isPart {
			continue
		}
		if _, _, allowed := self.urTool(ctx, command); allowed {
			return "Use " + command.help() + "."
		}
	}
	if _, _, declared := self.toolSet.tool(name); declared || harnessWeakBoundary(name) {
		return ""
	}
	return "Only a typed boundary tool can load here. Try ur help."
}

// Show the typed card for an admitted command while keeping the original name for correlation.
func harnessUrCard(event *HarnessEvent, call *HarnessPiToolCall, commandTool string) *HarnessEvent {
	if call.Name == harnessToolUr && commandTool != "" {
		var args struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(call.readArguments(), &args) == nil {
			event.SetField("command", args.Command)
			event.SetField("commandTool", commandTool)
		}
	}
	return event
}

// Resolve the command for the start card without invoking its handler. The dispatch rechecks availability.
func (self *harnessAgent) toolStartEvent(ctx context.Context, call *HarnessPiToolCall) *HarnessEvent {
	event := NewHarnessToolExecutionStartEvent(call.Id, call.Name, call.Arguments)
	if call.Name == harnessToolUr {
		if _, spec, ok := self.toolSet.tool(call.Name); ok {
			if resolved, err := self.urInvocation(ctx, spec, call.readArguments()); err == nil {
				return harnessUrCard(event, call, resolved.spec.Name)
			}
		}
	}
	return event
}
