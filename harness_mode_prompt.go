//go:build !ios_extension && !sidecar_http

// The prompt and the first tools of the two Harness modes (DESIGN-COMPUTE §7.4's Modes, CO-56, CO-57). The mode is the
// selected model's verified record's (the signed policy for a remote model, the release manifest for a local one): no
// tool, agent spec or setting picks it, and a record that measures none runs guided.
//
//	guided  the skill section is the run's salt line then the sidecar skill, followed by the skills its tools come
//	        with and the instructions; the profile's whole set where it fits the tool budget, else the small set
//	lean    the skill section is the run's salt line, the §7.4 prompt verbatim, then the sidecar skill's core (§20.9);
//	        the small set, bash where the profile serves it, context_edit and tools_load, within the tool budget
//
// In both modes the person's standing instructions (§33.7) follow the skills; they are the person's text, not the skill,
// so the tool budget does not count them. They are the same for every agent of the person's on a model and profile, so
// they stay in the shared head. The spec's own instructions are not in the system text at all: they open the agent's
// first message (entry 25 §50.4's body, D-CACHE-5, harness_prefix.go), so every agent of a run on one model and profile
// sends the same head.
//
// In both modes the core is followed by skill_read's list of the selected areas (owner decision 819).
// The turn cap and the summary and plan reminders follow the mode in harness_mode_dispatch.go and agents_summary.go.

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// The lean prompt, verbatim from DESIGN-COMPUTE §7.4, which the sidecar skill's core follows.
const harnessLeanPrompt = `You are an agent in the sidecar Harness: a loop that sends this conversation to you, runs the tools you
call and adds their results. Nothing else is decided for you. How you approach the task and how you use
your context are yours to manage. Tools that aren't listed load with tools_load. context_edit drops or
shortens earlier tool results and summarizes finished work; the full record is kept either way. After
each turn the Harness adds one line: the turn, the context in use, tokens and cost so far, the budget
left, and the time elapsed. Some actions ask the person first. When the task is done, reply without
calling a tool, and say what you produced and where.`

// The tools lean mode declares beside the small set, each where the agent's profile serves it (§7.4): bash only in
// an enclave's profile, context_edit and tools_load once their tracks register them.
const (
	harnessToolBash        = "bash"
	harnessToolContextEdit = "context_edit"
	harnessToolToolsLoad   = "tools_load"
)

// The skill section's text after the salt line for mode: for guided, the strong harness's taught paragraphs where it
// has any (§36.10's, Harness.threadsTaught) and the sidecar skill; for lean, the lean prompt and the skill's core.
func harnessModeSkillText(mode HarnessMode, taught string, skillText string) string {
	if mode.effective() == HarnessModeLean {
		return harnessLeanPrompt + "\n\n" + skillText
	}
	if taught == "" {
		return skillText
	}
	return taught + "\n\n" + skillText
}

// The tools lean mode starts with: the small set, then its own additions, each named once.
func harnessLeanToolNames(settings *HarnessSettings) []string {
	names := slices.Clone(settings.SmallToolNames)
	for _, name := range []string{harnessToolBash, harnessToolContextEdit, harnessToolToolsLoad} {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// The tools a lean agent in profile starts with (§7.4): harnessLeanToolNames each served by profile, under ceiling's
// names where the spec gives any, together with the lean prompt and skill within budget. A ceiling naming a tool
// profile does not serve is refused as for guided; the ceiling's other tools are left for tools_load.
func newHarnessLeanToolSet(settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile, ceiling []string, skillText string, budget int64) (*harnessToolSet, error) {
	names := harnessLeanToolNames(settings)
	if 0 < len(ceiling) {
		for _, name := range ceiling {
			if _, _, ok := registry.Tool(name, profile); !ok {
				return nil, fmt.Errorf("%w: %s is not served in %s", ErrHarnessToolOutsideProfile, name, profile)
			}
		}
		names = slices.DeleteFunc(names, func(name string) bool { return !slices.Contains(ceiling, name) })
	}
	set := &harnessToolSet{}
	for _, name := range names {
		tool, spec, ok := registry.Tool(name, profile)
		if !ok {
			continue
		}
		if available, offered := tool.(HarnessToolAvailable); offered && !available.Available(context.Background()) {
			continue
		}
		set.add(name, tool, spec)
	}
	if tokens := set.tokens(settings, harnessModeSkillText(HarnessModeLean, "", skillText)); budget < tokens {
		return nil, fmt.Errorf("%w: %d tokens for a budget of %d", ErrHarnessToolBudget, tokens, budget)
	}
	return set, nil
}

// The tools an agent in profile starts with in mode, as the file header says.
func newHarnessModeToolSet(settings *HarnessSettings, registry *HarnessToolRegistry, mode HarnessMode, profile HarnessProfile, ceiling []string, skillText string, budget int64) (*harnessToolSet, error) {
	if mode.effective() == HarnessModeLean {
		return newHarnessLeanToolSet(settings, registry, profile, ceiling, skillText, budget)
	}
	return newHarnessToolSet(settings, registry, profile, ceiling, skillText, budget)
}

// The first system message's sections for mode: the skill section with its salt line, the skills the tools come with,
// and the person's standing instructions (§33.7, in both modes). The person's section is written where it holds text or
// where continued, since a continuation's system message patches the continued run's and an empty section clears what
// that run started with. Nothing in them varies from one agent, call, clock or host to the next (entry 25 §50.4 rule
// 4): the spec's instructions open the first message instead (harness_prefix.go). A continuation also writes the
// instructions section empty, so a run recorded before they moved, whose system text still ends with them, sends them
// only where its opening now puts them.
func harnessModeSections(mode HarnessMode, saltLine string, taught string, skillText string, toolSet *harnessToolSet, standingInstructions string, continued bool) []*HarnessPiSection {
	sections := []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: inferCacheSaltText(saltLine, harnessModeSkillText(mode, taught, skillText))}}
	for _, skill := range toolSet.skills {
		sections = append(sections, &HarnessPiSection{Name: skill.Name, Text: skill.Text})
	}
	if standingInstructions != "" || continued {
		sections = append(sections, &HarnessPiSection{Name: harnessPersonInstructionsSection, Text: standingInstructions})
	}
	if continued {
		// A continuation patches the parent by section name. Clear a list the new run no longer offers, and
		// clear the support body that older releases included directly. Empty sections render no text.
		for _, name := range []string{harnessSkillReadSection, SupportSkillName} {
			if !slices.ContainsFunc(toolSet.skills, func(skill *HarnessToolSkill) bool { return skill.Name == name }) {
				sections = append(sections, &HarnessPiSection{Name: name})
			}
		}
		sections = append(sections, &HarnessPiSection{Name: sessionHarnessSectionLast})
	}
	return sections
}

// The declarations of set's tools, in its order.
func harnessPiToolsOf(set *harnessToolSet) []*HarnessPiTool {
	tools := []*HarnessPiTool{}
	for _, tool := range set.tools {
		tools = append(tools, &HarnessPiTool{Name: tool.Name(), Description: tool.Description(), Parameters: harnessJobSchema(tool)})
	}
	return tools
}
