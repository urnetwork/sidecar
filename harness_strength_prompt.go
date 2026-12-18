//go:build !ios_extension && !sidecar_http

// The prompt and the first tools of the two Harness strengths (DESIGN-COMPUTE §42.5, §42.6). The strength is the
// selected model's verified record's (the signed policy for a remote model, the release manifest for a local one): no
// tool, agent spec or setting picks it. Unmeasured frontier models start weak and every other default is strong.
//
//	strong  the skill section is the run's salt line then the sidecar skill, followed by the skills its tools come
//	        with and the instructions; the profile's whole set where it fits the tool budget, else the small set
//	weak    the skill section is the run's salt line, the §42.8 prompt verbatim, then the sidecar skill's core (§20.9);
//	        ur and the profile's primitives and typed boundaries (§42.7), within the tool budget
//
// At either strength the person's standing instructions (§33.7) follow the skills; they are the person's text, not the skill,
// so the tool budget does not count them. They are the same for every agent of the person's on a model and profile, so
// they stay in the shared head. The spec's own instructions are not in the system text at all: they open the agent's
// first message (entry 25 §50.4's body, D-CACHE-5, harness_prefix.go), so every agent of a run on one model and profile
// sends the same head.
//
// The core is followed by skill_read's list of the selected areas (owner decision 819).
// The turn cap and the summary and plan reminders follow the strength in harness_strength_dispatch.go and agents_summary.go.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// The same delegation guidance for both profiles and the launch tool (§42.14).
const harnessDelegation = "Give a part of the work to a child only when it needs its own context, or when running it beside the rest finishes sooner."

// Instructions for delayed results are also visible in tool descriptions at either strength.
const harnessParallelGuidance = "Give the child what it needs. While something waits on the person or a job, go on with what doesn't need it. Its result comes as a message. Never poll. A job's end and a child's answer come by themselves."

// The strong prompt's limits paragraph (§42.11) and the delegation guidance.
const harnessStrongLimits = `The line after your tool results shows every limit that can end this run: its turns of the cap, its
budget, its deadline, and its turns without progress once they count. The budget and time shown are
the run's to use. If the task or the environment is broken, say so with report_problem.` + "\n\n" + harnessBatchReminder + " " + harnessDelegation + " " + harnessParallelGuidance + "\n\n" + harnessDeadlineGuidance

// The weak prompt, verbatim from DESIGN-COMPUTE §42.8, which the sidecar skill's core follows.
const harnessWeakPrompt = `You are an agent in the sidecar Harness, a loop that runs the tools you call and adds their results.
Nothing else is decided for you: how you approach the task, the order of the work and how you use your
context are yours to manage. ur runs sidecar's own commands with the CLI's arguments; ur help lists
them. Give a part of the work to a child only when it needs its own context, or when running it beside
the rest finishes sooner. context_edit drops or shortens earlier tool results and summarizes finished
work; the full record is kept either way. Tools that aren't listed load with tools_load. After each turn
the Harness adds one line: the turn of the run's cap, the context in use, tokens and cost so far, the
budget left, the time used of the deadline with its phase, and the turns without progress once they
count. Those are the limits that can end the run, and the budget and time shown are the run's to use.
work_plan may mark each step's pass, 1 or later: steps marked 1 are delivered as soon as their checks
pass, and once they are past due no later step starts until they are; later steps are kept only where
the checks still pass. In the run's last part no new step starts, and at the deadline later steps stop.
When you finish, the Harness runs the check the opening note names, and a failure comes back once. File
what you leave open, a question or unmerged work, with thread_file, and say why. If the task or the
environment is broken, say so with report_problem. When the task is done, reply without calling a tool,
and say what you produced and where.`

// The tools weak harness declares beside the small set, each where the agent's profile serves it (§7.4): bash only in
// an enclave's profile, context_edit and tools_load once their tracks register them.
const (
	harnessToolBash        = "bash"
	harnessToolContextEdit = "context_edit"
	harnessToolToolsLoad   = "tools_load"
)

// The skill section's text after the salt line for strength: the sidecar skill for strong, the weak prompt and the
// skill's core for weak.
func harnessStrengthSkillText(strength HarnessStrength, skillText string, ceiling ...string) string {
	// A restricted run cannot claim to have filed a thread it was not allowed to create.
	// Rewrite only the Harness's own words. Preserve user, program and integration text.
	weak, strong := harnessWeakPrompt, harnessStrongLimits
	if len(ceiling) > 0 && !slices.Contains(ceiling, HarnessToolReportProblem) {
		weak = strings.Replace(weak, "say so with report_problem.", "say so in your result.", 1)
		strong = strings.Replace(strong, "say so with report_problem.", "say so in your result.", 1)
	}
	if strength.effective() == HarnessStrengthWeak {
		return weak + "\n\n" + harnessWeakSkill(skillText)
	}
	return skillText + "\n\n" + strong
}

// The profile's initial primitives. A measured typed-tool override restores the profile's small
// typed set beside the boundaries. The registry and any explicit ceiling can only narrow these names.
func harnessWeakToolNames(settings *HarnessSettings, profile HarnessProfile, typed bool) []string {
	names := []string{harnessToolUr}
	if typed {
		names = append(names, settings.SmallToolNames...)
	}
	tools := []string{"read", "write", "edit"}
	if profile == HarnessProfileEnclave {
		tools = []string{harnessToolBash}
	}
	for _, name := range append(tools, HarnessToolAgentLaunch, HarnessToolAskPerson, AgentToolWorkPlan, HarnessToolThreadFile, HarnessToolReportProblem, harnessToolContextEdit, harnessToolToolsLoad) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// The tools a weak agent in profile starts with (§7.4): harnessWeakToolNames each served by profile, under ceiling's
// names where the spec gives any, together with the weak prompt and skill within budget. A ceiling naming a tool
// profile does not serve is refused as for strong; the ceiling's other tools are left for tools_load.
func newHarnessWeakToolSet(settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile, typed bool, ceiling []string, skillText string, budget int64) (*harnessToolSet, error) {
	names := harnessWeakToolNames(settings, profile, typed)
	if 0 < len(ceiling) {
		for _, name := range ceiling {
			if _, _, ok := registry.Tool(name, profile); !ok {
				return nil, fmt.Errorf("%w: %s is not served in %s", ErrHarnessToolOutsideProfile, name, profile)
			}
		}
		names = slices.DeleteFunc(names, func(name string) bool { return !slices.Contains(ceiling, name) })
	}
	set := &harnessToolSet{noJobs: !settings.jobsEnabled()}
	for _, name := range names {
		if set.noJobs && harnessJobControl(name) {
			continue
		}
		tool, spec, ok := registry.Tool(name, profile)
		if !ok {
			continue
		}
		if available, offered := tool.(HarnessToolAvailable); offered && !available.Available(context.Background()) {
			continue
		}
		if name == harnessToolUr && !typed {
			if skill := harnessUrSkill(registry, profile, ceiling); skill != nil {
				owned := *spec
				owned.Skill = skill
				spec = &owned
			}
		}
		set.add(name, tool, spec)
	}
	if tokens := set.tokens(settings, harnessStrengthSkillText(HarnessStrengthWeak, skillText, ceiling...)); budget < tokens {
		return nil, fmt.Errorf("%w: %d tokens for a budget of %d", ErrHarnessToolBudget, tokens, budget)
	}
	return set, nil
}

// The tools an agent in profile starts with in strength, as the file header says.
func newHarnessStrengthToolSet(settings *HarnessSettings, registry *HarnessToolRegistry, strength HarnessStrength, typed bool, profile HarnessProfile, ceiling []string, skillText string, budget int64) (*harnessToolSet, error) {
	if strength.effective() == HarnessStrengthWeak {
		return newHarnessWeakToolSet(settings, registry, profile, typed, ceiling, skillText, budget)
	}
	return newHarnessToolSet(settings, registry, profile, ceiling, harnessStrengthSkillText(strength, skillText, ceiling...), budget)
}

// The first system message's sections for strength: the skill section with its salt line, the skills the tools come with,
// and the person's standing instructions (§33.7, at both strengths). The person's section is written where it holds text or
// where continued, since a continuation's system message patches the continued run's and an empty section clears what
// that run started with. Nothing in them varies from one agent, call, clock or host to the next (entry 25 §50.4 rule
// 4): the spec's instructions open the first message instead (harness_prefix.go). A continuation also writes the
// instructions section empty, so a run recorded before they moved, whose system text still ends with them, sends them
// only where its opening now puts them.
func harnessStrengthSections(strength HarnessStrength, saltLine string, skillText string, toolSet *harnessToolSet, standingInstructions string, continued bool, ceiling ...string) []*HarnessPiSection {
	sections := []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: inferCacheSaltText(saltLine, harnessStrengthSkillText(strength, skillText, ceiling...))}}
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
		tools = append(tools, &HarnessPiTool{Name: tool.Name(), Description: tool.Description(), Parameters: set.schema(tool)})
	}
	return tools
}
