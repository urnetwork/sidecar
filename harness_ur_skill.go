//go:build !ios_extension && !sidecar_http

// Skill text for weak runs (§42.17). The source text stays unchanged for other profiles, and
// this transformation happens before any standing instructions or program text is attached.

package sidecar

import (
	"regexp"
	"slices"
	"strings"
)

// A tool name is an entire identifier. Never replace prose such as "find", "search" or "open".
var harnessSkillToolName = regexp.MustCompile(`\b[a-z]+_[a-z_]+\b`)

// Rewrite only the core's status paragraph and commands which actually have a ur spelling.
// A typed boundary such as agent_send or calendar_add keeps its declared tool name.
func harnessWeakSkill(text string) string {
	lines := strings.Split(text, "\n")
	retained := lines[:0]
	status := false
	for _, line := range lines {
		if status && strings.HasPrefix(line, "  ") {
			continue
		}
		status = strings.HasPrefix(line, "- status: the Harness keeps your status line")
		if status {
			line = "- status: the Harness keeps your status line and writes your summaries; ur agents summary is there when you want to write one"
		}
		retained = append(retained, line)
	}
	commands := map[string]string{}
	for _, command := range harnessUrCommands() {
		if command.name != "harness models" {
			commands[command.tool] = "ur " + command.name
		}
	}
	return harnessSkillToolName.ReplaceAllStringFunc(strings.Join(retained, "\n"), func(name string) string {
		if command, ok := commands[name]; ok {
			return command
		}
		return name
	})
}

// An installed reader's integration listing stays in the shared head even when the weak model
// reads a skill by command. A spec's explicit ceiling limits the reader in either interface.
func harnessUrSkill(registry *HarnessToolRegistry, profile HarnessProfile, ceiling []string) *HarnessToolSkill {
	if len(ceiling) > 0 && !slices.Contains(ceiling, HarnessToolSkillRead) {
		return nil
	}
	tool, spec, ok := registry.Tool(HarnessToolSkillRead, profile)
	if !ok || !spec.BuiltIn {
		return nil
	}
	section := spec.Skill
	if source, ok := tool.(interface{ toolSkill() *HarnessToolSkill }); ok {
		section = source.toolSkill()
	}
	if section == nil {
		return nil
	}
	result := *section
	result.Text = harnessWeakSkill(section.Text)
	return &result
}

// §42.7's boundary tools keep their typed schemas even in the weak profile. The registry, profile,
// current grants, explicit ceiling and tool budget are still checked on every load.
func harnessWeakBoundary(name string) bool {
	switch name {
	case "agent_send", "agent_broadcast", "agent_prompt", "agent_launch", "harness_run", "harness_run_steer", "harness_continue",
		"calendar_add", "calendar_update", "calendar_delete", "service_call", "web_fetch", "support_send", "ssh_exec",
		"enclave_create", "enclave_start", "enclave_stop", "enclave_delete", "compute_budget_raise", "ask_person", "connection_request":
		return true
	}
	return false
}
