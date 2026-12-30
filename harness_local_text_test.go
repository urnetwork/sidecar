//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

const testHarnessLocalModel = "local-gemma-4-e4b-off"

// One model of this device and one of a provider, both with a window that takes the small set.
func testHarnessLocalRouter(t *testing.T) *harnessScriptedRouter {
	t.Helper()
	local := testInferRemoteEntry("local", "gemma-4-e4b", ComputeLabelLocal, InferEffortOff)
	local.Kind, local.Remote, local.Local = InferCatalogKindLocal, nil, &InferLocalModel{}
	remote := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	local.ContextWindow, remote.ContextWindow = 32*1024, 32*1024
	// as the release's do: an answer as long as the window leaves no room for the note
	local.MaxOutput, remote.MaxOutput = 8*1024, 8*1024
	return newHarnessScriptedRouter(t, local, remote)
}

// What the first call of an agent on model sends, but for the run's own salt and note.
func testHarnessFirstRequest(t *testing.T, model string, tools []string, change func(settings *HarnessSettings)) *InferRequest {
	t.Helper()
	shell, network, _ := newTestHarnessShell()
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{"read"}
	change(settings)
	router := testHarnessLocalRouter(t)
	read := harnessTestSpec(&harnessTestTool{name: "read", tier: HarnessToolTierRead}, true, HarnessProfileLocal)
	// so long that the whole set is past the budget of either model
	long := harnessTestSpec(&harnessTestTool{name: "long", description: strings.Repeat("Reads much. ", 8*1024), tier: HarnessToolTierRead}, true, HarnessProfileLocal)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), "read": read, "long": long},
		&HarnessArgs{Network: network, Settings: settings})
	agent := world.agent(t, &HarnessAgentSpec{Model: model, Tools: tools})
	router.script(harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "add up the bills")
	harnessAwaitIdle(t, agent)
	request := router.made()[0]
	_, text := InferCacheSaltCut(request.Messages[0].Text())
	request.Messages[0].Parts = []*InferPart{{Kind: InferPartText, Text: text}}
	return request
}

// An agent on a model of this device starts with the text on ur and may call ur_bash, whatever the text is.
func TestLocalModelStartsWithTheTextOnUr(t *testing.T) {
	unchanged := func(*HarnessSettings) {}
	request := testHarnessFirstRequest(t, testHarnessLocalModel, nil, unchanged)
	names := []string{}
	for _, tool := range request.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"read", HarnessToolUrBash}) {
		t.Errorf("the tools are %v", names)
	}
	// what the text says of tools that this agent lacks is left out (harness_own_text.go)
	said := testHarnessNamedTools(t, names...).ownText(SkillStandingLocalText())
	system := request.Messages[0].Text()
	if strings.Count(system, said) != 1 || strings.Contains(said, "work_plan") || strings.Contains(said, "`git`") {
		t.Errorf("the system text is %q", system)
	}
	other := testHarnessFirstRequest(t, testHarnessLocalModel, nil, func(settings *HarnessSettings) { settings.LocalStandingText = "Another text." })
	if text := other.Messages[0].Text(); text != strings.Replace(system, said, "Another text.", 1) {
		t.Errorf("another text makes %q", text)
	}
	without := testHarnessFirstRequest(t, testHarnessLocalModel, nil, func(settings *HarnessSettings) { settings.LocalStandingText = "" })
	if text := without.Messages[0].Text(); text+"\n\n"+said != system {
		t.Errorf("no text makes %q", text)
	}
	// one that may not call ur_bash isn't told of it
	limited := testHarnessFirstRequest(t, testHarnessLocalModel, []string{"read"}, unchanged)
	if len(limited.Tools) != 1 || strings.Contains(limited.Messages[0].Text(), "ur_bash") {
		t.Errorf("an agent with one tool reads %q", limited.Messages[0].Text())
	}
}

// An agent on any other model sends the same bytes with the local text and tool as with none.
func TestOtherModelsRequestsHoldTheirBytes(t *testing.T) {
	encoded := func(change func(settings *HarnessSettings)) string {
		t.Helper()
		data, err := json.Marshal(testHarnessFirstRequest(t, harnessTestModel, nil, change))
		if err != nil {
			t.Fatal(err)
		}
		// the ids of the run and the agent are drawn anew
		return regexp.MustCompile(`"[0-9a-f-]{32,36}"`).ReplaceAllString(string(data), `"id"`)
	}
	with := encoded(func(*HarnessSettings) {})
	without := encoded(func(settings *HarnessSettings) { settings.LocalStandingText, settings.LocalToolNames = "", nil })
	if with != without || strings.Contains(with, HarnessToolUrBash) {
		t.Errorf("a model of a provider reads %s\nand without the local text %s", with, without)
	}
}

// A run that goes on with another model leaves the text behind, and one that never had it writes nothing about it.
func TestContinuedRunLeavesTheLocalText(t *testing.T) {
	entry := func(sections ...*HarnessPiSection) *HarnessPiEntry {
		return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", newHarnessTestClock().Now(), NewHarnessPiSystemMessage(sections, nil, 1))
	}
	local := &HarnessPiSection{Name: harnessLocalTextSection, Text: "On ur."}
	other := &HarnessPiSection{Name: "other", Text: "Other."}
	cleared := func(systems []*HarnessPiEntry, sections ...*HarnessPiSection) int {
		return len(harnessLocalTextCleared(systems, sections))
	}
	if cleared([]*HarnessPiEntry{entry(other, local)}, other) != 1 {
		t.Error("the text of the continued run stays")
	}
	if cleared([]*HarnessPiEntry{entry(other, local)}, other, local) != 0 {
		t.Error("a run with the text empties it")
	}
	if cleared([]*HarnessPiEntry{entry(other)}, other) != 0 || cleared([]*HarnessPiEntry{entry(local), entry(&HarnessPiSection{Name: harnessLocalTextSection})}, other) != 0 {
		t.Error("a run that has no text to leave empties one")
	}
}

// An agent on a model of this device reads where the person's files are before their first word, with the paths that every
// tool takes. One on any other model asks for them as before.
func TestLocalModelIsShownTheRepositories(t *testing.T) {
	_, network, _ := newTestHarnessShell()
	network.names = map[Id]string{}
	for name, kind := range map[string]protocol.RepoKind{"plum": protocol.RepoKind_REPO_KIND_GENERAL, "lantern": protocol.RepoKind_REPO_KIND_GENERAL,
		"keys": protocol.RepoKind_REPO_KIND_SECRET, "settings": protocol.RepoKind_REPO_KIND_CONFIG, "out\nof line": protocol.RepoKind_REPO_KIND_GENERAL} {
		repoId, _ := network.addRepo(kind)
		network.names[repoId] = name
	}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		remotes := map[Id]EvsRepoRemote{}
		for repoId := range kinds {
			if network.names[repoId] == "lantern" {
				remotes[repoId] = EvsRepoRemote{Url: "ur://orchard/lantern", RefMode: "git"}
			}
		}
		return remotes
	}
	note := func(model string, change func(settings *HarnessSettings)) string {
		t.Helper()
		settings := DefaultHarnessSettings()
		change(settings)
		router := testHarnessLocalRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Network: network, Settings: settings})
		agent := world.agent(t, &HarnessAgentSpec{Model: model})
		router.script(harnessTextCall("Done."))
		harnessSituationTestPromptAs(t, agent, HarnessPersonOrigin(), "add up the bills")
		for _, message := range router.made()[0].Messages {
			if harnessSituationTestIsNote(message) {
				return message.Text()
			}
		}
		t.Fatal("the prompt has no note")
		return ""
	}
	shown := note(testHarnessLocalModel, func(*HarnessSettings) {})
	if !strings.Contains(shown, "Your person's files: ") || !strings.Contains(shown, "/evs/keys (locked: only your person can open it), /evs/lantern (Git), /evs/plum") ||
		strings.Contains(shown, "settings") || strings.Contains(shown, "of line\n") {
		t.Errorf("the note is %q", shown)
	}
	few := note(testHarnessLocalModel, func(settings *HarnessSettings) { settings.Situation.RepoCount = 1 })
	if strings.Count(few, "/evs/") != 1 || !strings.Contains(few, " more that ls /evs lists") {
		t.Errorf("a note with room for one is %q", few)
	}
	for _, without := range []string{note(harnessTestModel, func(*HarnessSettings) {}), note(testHarnessLocalModel, func(settings *HarnessSettings) { settings.Situation.RepoCount = 0 })} {
		if strings.Contains(without, "/evs/") {
			t.Errorf("a note that shows none is %q", without)
		}
	}
}

// A model of this device can be given a few tools that don't overlap, and without a plan among them no change waits for one.
func TestLocalModelCanHaveAFewToolsAlone(t *testing.T) {
	only := func(settings *HarnessSettings) { settings.LocalOnlyToolNames = []string{HarnessToolUrBash} }
	request := testHarnessFirstRequest(t, testHarnessLocalModel, nil, only)
	if len(request.Tools) != 1 || request.Tools[0].Name != HarnessToolUrBash {
		t.Errorf("the tools are %+v", request.Tools)
	}
	if other := testHarnessFirstRequest(t, harnessTestModel, nil, only); len(other.Tools) != 1 || other.Tools[0].Name != "read" {
		t.Errorf("a model of a provider has %+v", other.Tools)
	}
	for _, names := range [][]string{nil, {HarnessToolUrBash}, {HarnessToolUrBash, AgentToolWorkPlan}} {
		settings := DefaultHarnessSettings()
		settings.LocalOnlyToolNames = names
		world := newHarnessTestWorld(t, testHarnessLocalRouter(t), map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Settings: settings})
		if needs := world.agent(t, &HarnessAgentSpec{Model: testHarnessLocalModel}).(*harnessAgent).needsFirstPlan(); needs != (len(names) != 1) {
			t.Errorf("with %v a change waits for a plan: %v", names, needs)
		}
	}
}

// Every tool that the local text names is one that an agent on a model of this device has, and every command of ur's one
// that a script of its may run. scriptevs holds the Unix commands to the shell's.
func TestLocalTextNamesOnlyWhatIsThere(t *testing.T) {
	text := SkillStandingLocalText()
	settings := DefaultHarnessSettings()
	names := append(slices.Clone(settings.SmallToolNames), settings.LocalToolNames...)
	// what it says to put into work_plan, if it does, is what work_plan takes
	before, plan, _ := strings.Cut(text, "call `work_plan` once with ")
	arguments, after, _ := strings.Cut(plan, ".")
	schema := struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}{}
	world := newHarnessTestWorld(t, testHarnessLocalRouter(t), map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Settings: settings})
	tool, err := harnessToolSpecs[AgentToolWorkPlan].New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(tool.Schema(), &schema); err != nil {
		t.Fatal(err)
	}
	for _, name := range regexp.MustCompile("`([a-z_]+)`").FindAllStringSubmatch(arguments, -1) {
		if schema.Properties[name[1]] == nil {
			t.Errorf("work_plan takes no %s", name[1])
		}
	}
	if plan != "" {
		text = before + "`work_plan`" + after
	}
	for _, name := range regexp.MustCompile("`([a-z]+(?:_[a-z]+)+)`").FindAllStringSubmatch(text, -1) {
		if name[1] != "approval_pending" && !slices.Contains(names, name[1]) {
			t.Errorf("the agent has no tool %s", name[1])
		}
	}
	for _, name := range regexp.MustCompile("the tool `([a-z]+)`|with `([a-z]+)`").FindAllStringSubmatch(text, -1) {
		if !slices.Contains(names, name[1]+name[2]) {
			t.Errorf("the agent has no tool %s", name[1]+name[2])
		}
	}
	for _, span := range regexp.MustCompile("`ur ([a-z][a-z -]*)").FindAllStringSubmatch(text, -1) {
		if !slices.ContainsFunc(harnessUrCommands(), func(command harnessUrCommand) bool {
			return strings.HasPrefix(strings.TrimSpace(span[1])+" ", command.name+" ")
		}) {
			t.Errorf("there is no ur %s", span[1])
		}
	}
	// what every text of ur's starts from: it costs the least, and the person's time costs the most
	head := text[:min(1000, len(text))]
	for _, premise := range []string{"cheapest and fastest", "time is worth far more"} {
		if !strings.Contains(head, premise) {
			t.Errorf("the text doesn't say near its top that something is %q", premise)
		}
	}
	// what a model of this device had no other word of: where mail is said, that /tmp is seen by nobody, what adds up, what puts
	// a part back, and that nothing waits for a locked folder
	for _, said := range []string{"files, and mail where there is some", "Your person never sees it: what they asked for goes under `/evs`", "| add up, average, count by group | `ur calc ",
		"`ur evs undo ", "Do the rest of what they asked, then say what waits for them."} {
		if strings.Count(text, said) != 1 {
			t.Errorf("the text says %q %d times", said, strings.Count(text, said))
		}
	}
	if strings.Contains(text, "clone") || strings.Contains(text, "add up | `cat`") {
		t.Error("the text sends its reader to a clone, or to awk for a sum")
	}
	// the window is small, and so is its budget for tools and skills
	if 4000 < len(text) || !strings.Contains(text, "`ur_bash`") {
		t.Errorf("%d bytes", len(text))
	}
}

// A script of an agent on a model of this device reads before the run's first plan, and its first change waits for it. On any
// other model the script waits whole, as it did.
func TestLocalScriptReadsBeforeTheFirstPlan(t *testing.T) {
	for _, row := range []struct {
		model string
		reads bool
	}{{model: testHarnessLocalModel, reads: true}, {model: harnessTestModel}} {
		shell, network, repo := newTestHarnessShell()
		repo.put("lamps.md", "Three lamps\n", network.identity.SidecarId, &EvsPushProvenance{})
		router := testHarnessLocalRouter(t)
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
			&HarnessArgs{Network: network})
		agent := world.agent(t, &HarnessAgentSpec{Model: row.model, Tools: []string{HarnessToolUrBash, AgentToolWorkPlan}}).(*harnessAgent)
		router.script(harnessToolsCall(shellCall("read", "cat lamps.md")), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "count the lamps")
		harnessAwaitIdle(t, agent)
		messages := router.made()[1].Messages
		if read := messages[len(messages)-1].Text(); strings.Contains(read, "Three lamps") != row.reads || strings.Contains(read, errHarnessFirstPass.Error()) == row.reads {
			t.Errorf("%s: a script that reads answers %q", row.model, read)
		}
		// what a save asks before it sends anything (EvsRepo.admitWrites)
		guard := &harnessShellGuard{network: network, call: agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "c", Name: HarnessToolUrBash})}
		saved := &EvsRepo{repoId: shell.repoId}
		if err := guard.admitContent(t.Context(), saved, evsContentRead, "lamps.md"); err != nil {
			t.Errorf("%s: a read is refused: %v", row.model, err)
		}
		err := guard.admitContent(t.Context(), saved, evsContentWrite, "notes.txt")
		if refusal := scriptRefusalOf(err); !errors.Is(err, errHarnessFirstPass) || refusal == nil || refusal.Text != err.Error() {
			t.Errorf("%s: the first change answers %v, and the script hears %+v", row.model, err, refusal)
		}
	}
	// a script hears what a plan still lacks, as any other tool's call does
	lacking := harnessFirstPlanRefusal(&AgentWorkPlan{Goal: "Count the lamps"}, &agentWorkIntent{FirstPass: []string{"count"}})
	if refusal := scriptRefusalOf(lacking); refusal == nil || !strings.Contains(refusal.Text, "your plan still needs done,") || strings.Contains(refusal.Text, "goal") {
		t.Errorf("of a plan that lacks its end, a script hears %+v", refusal)
	}
}
