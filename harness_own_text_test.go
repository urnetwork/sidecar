//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// The system text of agent's run where text is what its strength says before the tools are looked at.
func testHarnessSystem(agent *harnessAgent, text string) string {
	return agent.saltLine + "\n" + agent.toolSet.ownText(text)
}

// A set of the release's tools by name, without their executors.
func testHarnessNamedTools(t *testing.T, names ...string) *harnessToolSet {
	t.Helper()
	set := &harnessToolSet{}
	for _, name := range names {
		if harnessToolSpecs[name] == nil {
			t.Fatalf("no tool is registered as %s", name)
		}
		set.add(name, nil, &HarnessToolSpec{Name: name})
	}
	return set
}

// A sentence about a tool is said only to an agent that has it, and a paragraph that is about nothing else goes whole.
func TestOwnTextNamesOnlyToolsTheAgentHas(t *testing.T) {
	const text = "Look at the oars first. File a torn sail with thread_file. Then row (**slowly.**) A note to `reply_to. Now` stays.\n\n" +
		"A mate starts with agent_launch. Tell them the course.\n\n" +
		"- Ask with ask_person\n  only for the harbor. Keep the log.\n- agent_list shows who rows; agent_send writes to one.\n- Change a chart with the tool `git`: then edit it. Bail.\n\n" +
		"| To | Use |\n|---|---|\n| haul | thread_file |\n| rest | nothing |\n\nThe end."
	for _, row := range []struct {
		names []string
		want  string
	}{
		{want: "Look at the oars first. Then row (**slowly.**) A note to `reply_to. Now` stays.\n\n| To | Use |\n|---|---|\n| rest | nothing |\n\nThe end."},
		{names: []string{HarnessToolGit, HarnessToolAskPerson}, want: "Look at the oars first. Then row (**slowly.**) A note to `reply_to. Now` stays.\n\n" +
			"- Ask with ask_person\n  only for the harbor. Keep the log.\n- Change a chart with the tool `git`: then edit it. Bail.\n\n" +
			"| To | Use |\n|---|---|\n| rest | nothing |\n\nThe end."},
		{names: []string{HarnessToolThreadFile, HarnessToolAgentLaunch, HarnessToolAskPerson, AgentToolList, AgentToolSend, HarnessToolGit}, want: text},
		{names: []string{harnessToolToolsLoad}, want: text},
	} {
		if said := testHarnessNamedTools(t, row.names...).ownText(text); said != row.want {
			t.Errorf("with %v:\n%s\nwant\n%s", row.names, said, row.want)
		}
	}
	// the first sentence goes alone where another is about a tool that the agent has
	if said := testHarnessNamedTools(t, AgentToolSend).ownText("- agent_list shows them. agent_send writes to one.\n"); said != "- agent_send writes to one.\n" {
		t.Errorf("a list item keeps %q", said)
	}
}

// Every word of ours that looks like a tool's name is one, or is here: a tool that was renamed, or a name that is
// written wrong, is found by this test and not by a model.
func TestOwnTextsNameToolsAsTheyAreRegistered(t *testing.T) {
	others := []string{"approval_pending", "disclosure_required", "reply_to", "first_pass"}
	texts := map[string]string{"threads": harnessThreadsTaught, "strong": harnessStrongLimits, "weak": harnessWeakPrompt, "local": SkillStandingLocalText()}
	for _, profile := range []SkillProfile{SkillProfileLocal, SkillProfileEnclave, SkillProfileManaging} {
		skill, err := SkillText(profile)
		if err != nil {
			t.Fatal(err)
		}
		texts[string(profile)] = skill
	}
	for name, text := range texts {
		for _, word := range harnessSkillToolName.FindAllString(text, -1) {
			if harnessToolSpecs[word] == nil && !slices.Contains(others, word) {
				t.Errorf("the text %s names %s, which is no tool", name, word)
			}
		}
	}
}

// The whole opening of an agent with a few tools names none that it lacks, and holds what each of them is for.
func TestOpeningOfAFewTools(t *testing.T) {
	skill, err := SkillText(SkillProfileLocal)
	if err != nil {
		t.Fatal(err)
	}
	opening := func(names ...string) string {
		t.Helper()
		set := testHarnessNamedTools(t, names...)
		set.localText(DefaultHarnessSettings(), &InferCatalogEntry{Kind: InferCatalogKindLocal})
		text := []string{}
		for _, section := range harnessStrengthSections(HarnessStrengthStrong, "", harnessThreadsTaught+"\n\n"+skill, set, "", false) {
			text = append(text, section.Text)
		}
		return strings.Join(text, "\n\n")
	}
	few := []string{HarnessToolUrBash, HarnessToolGit, "read", "edit", "write", HarnessToolAskPerson, HarnessToolResultRead}
	text := opening(few...)
	t.Logf("%d characters:\n%s", len(text), text)
	for _, name := range harnessOwnTextTools(text) {
		if !slices.Contains(few, name) {
			t.Errorf("the opening names %s", name)
		}
	}
	for _, said := range []string{"Ask with ask_person only what you need to know", "goes in your last message", "what you chose where their words left it open",
		"what is still open", "with the tool `git`", "Never request secrets in chat", "`grep -rin sail /evs`"} {
		if strings.Count(text, said) != 1 {
			t.Errorf("the opening says %q %d times", said, strings.Count(text, said))
		}
	}
	for _, unsaid := range []string{"never only in your last message", "decided for the person", "account for what you leave", "A child", "This run has a deadline", "--repo", "grep -ril"} {
		if strings.Contains(text, unsaid) {
			t.Errorf("the opening says %q", unsaid)
		}
	}
	if with := opening(append(few, HarnessToolThreadFile, AgentToolWorkPlan, HarnessToolAgentLaunch, HarnessToolReportProblem)...); !strings.Contains(with, harnessThreadsTaught) ||
		!strings.Contains(with, harnessStrongLimits) || !strings.Contains(with, "call `work_plan` once with") {
		t.Errorf("with their tools, the paragraphs are not whole:\n%s", with)
	}
}
