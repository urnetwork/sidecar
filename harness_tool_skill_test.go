//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// testSkillReadHarnessTools selects the production skill_read spec through HarnessArgs.
func testSkillReadHarnessTools() map[string]*HarnessToolSpec {
	return map[string]*HarnessToolSpec{HarnessToolSkillRead: HarnessSkillReadSpec()}
}

// The names of the default set with the support switch off, as an unknown name's refusal lists them.
const testSkillReadDefaultNames = "sidecar, sidecar-git, sidecar-approvals, sidecar-network, sidecar-sharing, " +
	"sidecar-publish, sidecar-mail, sidecar-search, sidecar-models, sidecar-calendar, sidecar-programs, sidecar-connections, " +
	"sidecar-enclaves, sidecar-go"

func TestSkillReadHarness(t *testing.T) {
	if !HarnessToolRegistered(HarnessToolSkillRead) || !slices.Contains(DefaultHarnessSettings().SmallToolNames, HarnessToolSkillRead) {
		t.Fatal("skill_read is not in the default registry and the small set (QD-1869)")
	}
	world := newHarnessTestWorld(t, nil, testSkillReadHarnessTools(), nil)
	world.router.script(harnessToolsCall(
		[3]string{"call_core", HarnessToolSkillRead, `{"name":"sidecar"}`},
		[3]string{"call_git", HarnessToolSkillRead, `{"name":"sidecar-git"}`},
		[3]string{"call_models", HarnessToolSkillRead, `{"name":"sidecar-models"}`},
		[3]string{"call_unknown", HarnessToolSkillRead, `{"name":"sidecar-not-installed"}`},
	), harnessTextCall("Read the release instructions."))
	agent := world.agent(t, &HarnessAgentSpec{Tools: []string{HarnessToolSkillRead}})
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Read the available integration skills.")
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	requests := world.router.made()
	if len(requests) != 2 || len(requests[0].Tools) != 1 || requests[0].Tools[0].Name != HarnessToolSkillRead {
		t.Fatal("the explicit skill_read spec was not offered to the model")
	}
	want := map[string]string{
		"call_core":    testSkillReadFixture(t, "testdata/skill/sidecar.local.md"),
		"call_git":     testSkillReadFixture(t, "testdata/skill/sidecar-git.md"),
		"call_models":  testSkillReadFixture(t, "testdata/skill/sidecar-models.md"),
		"call_unknown": "unknown skill (available skills: " + testSkillReadDefaultNames + ")",
	}
	for id, text := range want {
		result := harnessToolResultOf(t, events, id)
		if result.Text() != text || result.IsError() != (id == "call_unknown") {
			t.Errorf("unexpected result for %s", id)
		}
	}

	run := agent.Run()
	if marks, err := run.Marks(); marks != 0 || err != nil || run.Tainted() {
		t.Fatalf("skill_read changed run marks or taint: %v, %v, %v", marks, err, run.Tainted())
	}
	world.journal.stateLock.Lock()
	defer world.journal.stateLock.Unlock()
	recorded := 0
	for _, node := range world.journal.runNodes[run.Id()] {
		if node.Tool == nil || node.Tool.Name != HarnessToolSkillRead {
			continue
		}
		recorded++
		message := node.Entry.Message()
		if node.Untrusted || node.Tool.KeepFalse || !node.Tool.BuiltIn || message.Text() != want[message.ToolCallId()] {
			t.Errorf("unexpected journal entry for %s", message.ToolCallId())
		}
	}
	if recorded != len(want) {
		t.Errorf("journal contains %d skill_read results, want %d", recorded, len(want))
	}
}

// testDispatchSkillRead builds the production spec via NewHarness and uses the normal dispatcher for a profile.
func testDispatchSkillRead(t *testing.T, args *HarnessArgs, profile HarnessProfile) func(string) (*harnessToolCallResult, error) {
	t.Helper()
	args.Router = newHarnessScriptedRouter(t)
	args.Tools = testSkillReadHarnessTools()
	harness, err := NewHarness(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	tool, spec, found := harness.Tools().Tool(HarnessToolSkillRead, profile)
	if !found || !spec.BuiltIn || tool.Mode() != HarnessToolParallel || tool.Tier() != HarnessToolTierRead {
		t.Fatalf("skill_read did not register as a parallel read in %s", profile)
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	return func(args string) (*harnessToolCallResult, error) {
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: profile, ToolName: HarnessToolSkillRead})
		ran, err := harnessRunToolCall(t.Context(), call, spec, tool, []byte(args), nil)
		if err == nil {
			testHarnessAnswer(HarnessToolSkillRead, ran.result)
		}
		return ran, err
	}
}

func TestSkillReadHarnessEnclaveProfiles(t *testing.T) {
	for _, profile := range []SkillProfile{SkillProfileEnclave, SkillProfileManaging} {
		skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
			ManagesEnclaves: func() bool { return profile == SkillProfileManaging },
		})
		read := testDispatchSkillRead(t, &HarnessArgs{Skill: skill}, HarnessProfileEnclave)
		got, err := read(`{"name":"sidecar"}`)
		if err != nil {
			t.Fatalf("skill_read for %s returned %v", profile, err)
		}
		want := testSkillReadFixture(t, "testdata/skill/sidecar."+string(profile)+".md")
		if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
			t.Errorf("unexpected skill_read result for %s", profile)
		}
	}
}

func TestSkillReadHarnessInventory(t *testing.T) {
	settings := testAllEmbeddedSkillSettings().Skill
	settings.NetworkTiers = []string{"free"}
	settings.Tiers[SkillGitName] = []string{"pro"}
	readWithSupport := testDispatchSkillRead(t, &HarnessArgs{
		SkillSettings: settings,
		Support: func() (*SupportClient, error) {
			t.Error("skill_read opened the support client")
			return nil, nil
		},
	}, HarnessProfileLocal)
	if got, err := readWithSupport(`{"name":"sidecar-git"}`); got != nil || !errors.Is(err, ErrSkillReadUnknown) {
		t.Fatalf("the tier-withheld skill resolved: %v", err)
	}
	got, err := readWithSupport(`{"name":"sidecar-support"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got.result.Text != testSkillReadFixture(t, "skill/sidecar-support/SKILL.md") {
		t.Fatal("skill_read returned different bytes from the embedded support body")
	}

	readWithoutSupport := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: settings}, HarnessProfileLocal)
	if got, err := readWithoutSupport(`{"name":"sidecar-support"}`); got != nil || !errors.Is(err, ErrSkillReadUnknown) {
		t.Fatalf("support skill resolved while the release switch was off: %v", err)
	}
}

func TestSkillReadTakesOnlyAName(t *testing.T) {
	read := testDispatchSkillRead(t, &HarnessArgs{}, HarnessProfileLocal)
	for _, args := range []string{
		"",
		`null`,
		`[]`,
		`{}`,
		`{"name":""}`,
		`{"name":null}`,
		`{"name":1}`,
		`{"Name":"sidecar"}`,
		`{"name":"sidecar","name":"sidecar-git"}`,
		`{"name":"sidecar","profile":"managing"}`,
		`{"name":"sidecar","path":"SKILL.md"}`,
		`{"name":"sidecar"} {}`,
	} {
		if got, err := read(args); got != nil || !errors.Is(err, errHarnessSkillReadArguments) {
			t.Errorf("arguments %q returned a result or the wrong error: %v", args, err)
		}
	}
}

// An agent whose tools hold skill_read gets the core first, then one section listing the set's other skills by name and
// description, support's included with the switch on and its body only through skill_read; the list is the same on the
// small set, names no switched-off skill, and is absent for an agent whose named tools leave skill_read out.
func TestHarnessSystemMessageListsSkills(t *testing.T) {
	specs := func() map[string]*HarnessToolSpec {
		tools := harnessSupportTestSpecs()
		tools[HarnessToolSkillRead] = HarnessSkillReadSpec()
		return tools
	}
	// the agent's system text, and what its core and the limits say to an agent with its tools
	systemOf := func(t *testing.T, world *harnessTestWorld, spec *HarnessAgentSpec) (string, string) {
		t.Helper()
		world.router.script(harnessTextCall("hello"))
		agent := world.agent(t, spec)
		log := harnessCollect(t, agent)
		harnessPromptIdle(t, agent, "hi")
		log.until(t, HarnessEventAgentSettled)
		requests := world.router.made()
		_, system := InferCacheSaltCut(requests[len(requests)-1].Messages[0].Text())
		return system, agent.(*harnessAgent).toolSet.ownText(world.skill.text + "\n\n" + harnessStrongLimits)
	}
	support := newTestSupportWorld(t)
	supportOn := func() (*SupportClient, error) { return support.client, nil }
	on := SkillSet(&SidecarSettings{Skill: DefaultSkillSettings(), Support: &SupportSettings{ServiceEnabled: true}})
	list, err := harnessSkillReadSkill(on)
	if err != nil || list == nil || list.Name != harnessSkillReadSection {
		t.Fatalf("no list section for the default set: %v", err)
	}
	for _, skill := range on {
		description, err := skill.Description()
		if err != nil {
			t.Fatal(err)
		}
		if line := "\n- " + skill.Name + ": " + description; strings.Contains(list.Text, line) != (skill.Name != SkillName) {
			t.Errorf("the list holds %s: %t", skill.Name, !strings.Contains(list.Text, line))
		}
	}

	world := newHarnessTestWorld(t, nil, specs(), &HarnessArgs{Support: supportOn})
	system, core := systemOf(t, world, &HarnessAgentSpec{Name: "lister"})
	if !strings.HasPrefix(system, core+"\n\n"+list.Text) || strings.Count(system, list.Text) != 1 {
		t.Fatalf("the system message does not hold the core and then the list once: %q", system)
	}
	if strings.Contains(system, SupportSkillText()) {
		t.Fatal("support's body is in the system message")
	}
	read := testDispatchSkillRead(t, &HarnessArgs{Support: supportOn}, HarnessProfileLocal)
	if body, err := read(`{"name":"sidecar-support"}`); err != nil || body.result.Text != testSkillReadFixture(t, "skill/sidecar-support/SKILL.md") {
		t.Fatalf("skill_read does not answer support's body: %v", err)
	}

	// a quarter of a 2,048-token window cannot hold the whole set, so the agent takes the small set, skill_read in it
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 2048
	entry.MaxOutput = 1024
	small := newHarnessTestWorld(t, newHarnessScriptedRouter(t, entry), specs(), &HarnessArgs{Support: supportOn})
	smallSystem, _ := systemOf(t, small, &HarnessAgentSpec{Name: "small"})
	if smallSystem != system {
		t.Fatalf("the small set's system message differs: %q", smallSystem)
	}
	requests := small.router.made()
	if tools := requests[len(requests)-1].Tools; len(tools) != 1 || tools[0].Name != HarnessToolSkillRead {
		t.Fatalf("the small set declares %d tools", len(tools))
	}

	off := newHarnessTestWorld(t, nil, specs(), nil)
	offSystem, _ := systemOf(t, off, &HarnessAgentSpec{Name: "switched-off"})
	if strings.Contains(offSystem, SupportSkillName) || !strings.Contains(offSystem, "\n- "+SkillMailName+": ") {
		t.Fatalf("with the switch off the list names support or misses mail: %q", offSystem)
	}

	named := newHarnessTestWorld(t, nil, specs(), &HarnessArgs{Support: supportOn})
	namedSystem, namedCore := systemOf(t, named, &HarnessAgentSpec{Name: "named", Tools: []string{HarnessToolSupportList}})
	if namedSystem != namedCore {
		t.Fatalf("an agent without skill_read got more than the core: %q", namedSystem)
	}
}

// A continuation can narrow the tool list or move to a release with a different set. Only the new list belongs
// in its prompt, even if a previous release carried the support body in a separate section.
func TestHarnessContinuationReplacesTheSkillList(t *testing.T) {
	now := time.UnixMilli(1_765_000_000_000)
	item := func(sections []*HarnessPiSection) *SessionRenderItem {
		t.Helper()
		message := NewHarnessPiSystemMessage(sections, nil, now.UnixMilli())
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, message)
		data, err := entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		return &SessionRenderItem{Item: data}
	}
	parent := item([]*HarnessPiSection{
		{Name: sessionHarnessSectionFirst, Text: "old core"},
		{Name: SupportSkillName, Text: SupportSkillText()},
		{Name: harnessSkillReadSection, Text: "old list"},
	})
	list, err := harnessSkillReadSkill(SkillSet(nil))
	if err != nil || list == nil {
		t.Fatalf("no default list: %v", err)
	}
	saltLine, err := NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, withReader := range []bool{false, true} {
		set := &harnessToolSet{}
		want := inferCacheSaltText(saltLine, set.ownText("current core\n\n"+harnessStrongLimits))
		if withReader {
			set.skills = []*HarnessToolSkill{list}
			want += "\n\n" + list.Text
		}
		sections := harnessStrengthSections(HarnessStrengthStrong, saltLine, "current core", set, "", true)
		system, _, _, err := sessionHarnessSystem([]*SessionRenderItem{parent, item(sections)})
		if err != nil || system != want {
			t.Errorf("continued prompt with reader %t: %q (%v), want %q", withReader, system, err, want)
		}
	}
}
