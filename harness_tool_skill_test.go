//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// testSkillReadHarnessTools selects the production skill_read spec through HarnessArgs.
func testSkillReadHarnessTools() map[string]*HarnessToolSpec {
	return map[string]*HarnessToolSpec{HarnessToolSkillRead: HarnessSkillReadSpec()}
}

func TestSkillReadHarness(t *testing.T) {
	if HarnessToolRegistered(HarnessToolSkillRead) {
		t.Fatal("skill_read appeared in the default registry")
	}
	world := newHarnessTestWorld(t, nil, testSkillReadHarnessTools(), nil)
	world.router.script(harnessToolsCall(
		[3]string{"call_core", HarnessToolSkillRead, `{"name":"sidecar"}`},
		[3]string{"call_git", HarnessToolSkillRead, `{"name":"sidecar-git"}`},
		[3]string{"call_unknown", HarnessToolSkillRead, `{"name":"sidecar-network"}`},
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
		"call_unknown": "unknown skill (available skills: sidecar, sidecar-git)",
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
		return harnessRunToolCall(t.Context(), call, spec, tool, []byte(args), nil)
	}
}

func TestSkillReadHarnessEnclaveProfiles(t *testing.T) {
	for _, profile := range []SkillProfile{SkillProfileEnclave, SkillProfileManaging} {
		t.Run(string(profile), func(t *testing.T) {
			skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
				ManagesEnclaves: func() bool { return profile == SkillProfileManaging },
			})
			read := testDispatchSkillRead(t, &HarnessArgs{Skill: skill}, HarnessProfileEnclave)
			got, err := read(`{"name":"sidecar"}`)
			if err != nil {
				t.Fatal(err)
			}
			want := testSkillReadFixture(t, "testdata/skill/sidecar."+string(profile)+".md")
			if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
				t.Errorf("unexpected skill_read result for %s", profile)
			}
		})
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
