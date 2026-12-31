//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A run for the test of what a whole scripted run counts, in the real shell (harness_run_counts_ext_test.go): files in
// /evs/house. call answers with what the model reads, and counts with what the run's views then show.
func RunCountsForTest(t *testing.T) (call func(tool string, args any) string, counts func() *AgentWorkCounts) {
	t.Helper()
	agent := newTestCountsAgent(t)
	return agent.call, func() *AgentWorkCounts {
		t.Helper()
		activity, err := agent.world.harness.WorkActivity(agent.Id(), agent.Run().Id())
		if err != nil {
			t.Fatal(err)
		}
		return activity.Counts
	}
}

// A random id, a salt or a digest. Runs have others, whatever they do.
var testCountsRandom = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32,}`)

// The same run with its counts or without any, for the test that no model reads them. read answers with all that the run's
// model was sent so far, a request a text: the messages and the tools, as they are but for the ids, each of which is named
// by when it came first.
func RunReadForTest(t *testing.T, isCounted bool) (call func(tool string, args any) string, read func() []string) {
	t.Helper()
	agent := newTestCountsAgent(t)
	if !isCounted {
		agent.Run().counts = nil
	}
	return agent.call, func() []string {
		t.Helper()
		texts, names := []string{}, map[string]string{}
		for _, request := range agent.world.router.made() {
			text, err := json.Marshal([]any{request.Messages, request.Tools})
			if err != nil {
				t.Fatal(err)
			}
			texts = append(texts, testCountsRandom.ReplaceAllStringFunc(string(text), func(id string) string {
				if names[id] == "" {
					names[id] = fmt.Sprintf("id %d", len(names)+1)
				}
				return names[id]
			}))
		}
		return texts
	}
}

func newTestCountsAgent(t *testing.T) *testCopiesAgent {
	t.Helper()
	world := newTestCopiesWorldOf(t, false, &HarnessArgs{})
	house, own := world.network.repos[world.network.repoNamed(t, "house")], world.network.identity.SidecarId
	house.put("note.md", "one lamp\n", own, &EvsPushProvenance{})
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		house.put("many/"+name+".md", name+"\n", own, &EvsPushProvenance{})
	}
	return world.worker("first", append([]string{HarnessToolUrBash}, testCopiesTools...)...)
}

func testCountsText(counts *AgentWorkCounts) string {
	text, _ := json.Marshal(counts)
	return string(text)
}

func testCountedPlace(repoId Id, path string) harnessWrittenChange {
	return harnessWrittenChange{place: EvsPlace{RepoId: repoId, Path: path}}
}

// A file is counted once however often it is read, written or opened, also by a sub-agent, whose counts are in those of
// the agent above it.
func TestRunCountsEachFileOnce(t *testing.T) {
	repoId, approvalId := NewId(), NewId()
	lead := &harnessRunCounts{}
	helper, other := &harnessRunCounts{parent: lead}, &harnessRunCounts{parent: lead}
	want := func(name string, counts *harnessRunCounts, want string) {
		t.Helper()
		if text := testCountsText(counts.numbers()); text != want {
			t.Errorf("%s counts %s, want %s", name, text, want)
		}
	}
	want("a run before its first call", lead, `{"v":1,"files":{}}`)
	for _, counts := range []*harnessRunCounts{lead, helper, helper, other} {
		counts.called()
		counts.read(testCountedPlace(repoId, "a.md"))
		counts.opened(testCountedPlace(repoId, "a.md"), true)
	}
	helper.wrote(testCountedPlace(repoId, "a.md"))
	other.wrote(testCountedPlace(NewId(), "a.md"))
	answered, again := helper.waits(approvalId.String()), helper.waits(approvalId.String())
	want("the lead", lead, `{"v":1,"files":{"read":1,"written":2,"open":1},"tool_calls":4,"approvals_waiting":1}`)
	want("its helper", helper, `{"v":1,"files":{"read":1,"written":1,"open":1},"tool_calls":2,"approvals_waiting":1}`)
	answered()
	answered()
	want("a helper with another call that waits", helper, `{"v":1,"files":{"read":1,"written":1,"open":1},"tool_calls":2,"approvals_waiting":1}`)
	again()
	helper.decided(approvalId, true)
	helper.decided(approvalId, true)
	other.decided(NewId(), false)
	for _, counts := range []*harnessRunCounts{lead, helper, helper, other} {
		counts.opened(testCountedPlace(repoId, "a.md"), false)
	}
	want("the lead", lead, `{"v":1,"files":{"read":1,"written":2},"tool_calls":4,"approvals_given":1,"approvals_refused":1}`)
	// somebody else's shell ran: no count of files, and never a zero
	other.hide()
	want("the lead of a helper with a foreign shell", lead, `{"v":1,"tool_calls":4,"approvals_given":1,"approvals_refused":1}`)
	want("another helper of it", helper, `{"v":1,"files":{"read":1,"written":1},"tool_calls":2,"approvals_given":1}`)
	if (*harnessRunCounts)(nil).numbers() != nil {
		t.Error("nothing counted something")
	}
}

// A launched agent's calls and files are in the counts of the run that launched it.
func TestRunCountsHaveThoseOfASubagent(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	launched, err := harnessAgentToolCall(t, world, lead, HarnessToolAgentLaunch, `{"name":"reader","instructions":"","model":"`+harnessTestModel+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	child, ok := world.harness.Agent(mustParseId(t, harnessAgentTestOut(t, launched).Agent))
	if !ok {
		t.Fatal("the reader isn't there")
	}
	before := lead.Run().runCounts().numbers()
	child.Run().runCounts().read(testCountedPlace(NewId(), "a.md"))
	router.script(harnessToolsCall([3]string{"c1", "none", `{}`}), harnessTextCall("Done."), harnessTextCall("Fine."), harnessTextCall("Fine."))
	harnessPromptIdle(t, child, "Go on.")
	harnessAwaitIdle(t, child)
	harnessAwaitIdle(t, lead)
	own, all := child.Run().runCounts().numbers(), lead.Run().runCounts().numbers()
	if own.ToolCalls != 1 || own.Files.Read != 1 || all.ToolCalls != before.ToolCalls+1 || all.Files.Read != before.Files.Read+1 {
		t.Errorf("the sub-agent counts %s, and its lead %s after %s", testCountsText(own), testCountsText(all), testCountsText(before))
	}
}

// The person's yes and no are counted. What waits is counted while it waits, and what this device's own check decided, or
// what nobody decided, is in no count.
func TestRunCountsThePersonsDecisions(t *testing.T) {
	approvalId := NewId()
	person, check := []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE}, []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO}
	for _, one := range []struct {
		name   string
		status *ApprovalStatus
		want   string
	}{
		{name: "given", status: &ApprovalStatus{State: ApprovalStatusApproved, Channels: person}, want: `{"v":1,"files":{},"approvals_given":1}`},
		{name: "given and used", status: &ApprovalStatus{State: ApprovalStatusSpent, Channels: person}, want: `{"v":1,"files":{},"approvals_given":1}`},
		{name: "refused", status: &ApprovalStatus{State: ApprovalStatusDenied, Channels: person}, want: `{"v":1,"files":{},"approvals_refused":1}`},
		{name: "given by the check", status: &ApprovalStatus{State: ApprovalStatusApproved, Channels: check}, want: `{"v":1,"files":{}}`},
		{name: "still open", status: &ApprovalStatus{State: ApprovalStatusPending}, want: `{"v":1,"files":{}}`},
	} {
		run := &HarnessRun{counts: &harnessRunCounts{}}
		run.countDecision(approvalId, one.status)
		run.countDecision(approvalId, one.status)
		if text := testCountsText(run.runCounts().numbers()); text != one.want {
			t.Errorf("an approval that is %s counts %s, want %s", one.name, text, one.want)
		}
	}
}

// A run that is opened again goes on from the numbers of its last turn, and from none that its journal doesn't have.
func TestRunCountsGoOnOnceReopened(t *testing.T) {
	starts := newTestHarnessStarts(t)
	world := newTestCopiesWorldOf(t, false, starts.args())
	starts.first(world.harnessTestWorld)
	keeper := world.worker("keeper")
	keeper.call("write", map[string]any{"path": "draft.md", "content": "one\n"})
	keeper.call("read", map[string]any{"path": "draft.md"})
	const want = `{"v":1,"files":{"read":1,"written":1},"tool_calls":2}`
	if text := testCountsText(keeper.Run().runCounts().numbers()); text != want {
		t.Fatalf("the run counts %s, want %s", text, want)
	}
	world.harness.Close()
	_, reopened, err := starts.next()
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	if text := testCountsText(reopened[0].Run().runCounts().numbers()); text != want {
		t.Errorf("the reopened run counts %s, want %s", text, want)
	}

	for _, one := range []struct{ kept, want string }{
		{kept: `null`, want: `{"v":1,"files":{}}`},
		{kept: `{"v":2,"tool_calls":3}`, want: `{"v":1,"files":{}}`},
		{kept: `{"v":1,"tool_calls":3}`, want: `{"v":1,"tool_calls":3}`},
	} {
		kept, counts := &AgentWorkCounts{}, &harnessRunCounts{}
		if err := json.Unmarshal([]byte(one.kept), &kept); err != nil {
			t.Fatal(err)
		}
		if counts.restore(kept); testCountsText(counts.numbers()) != one.want {
			t.Errorf("from %s a run goes on with %s, want %s", one.kept, testCountsText(counts.numbers()), one.want)
		}
	}
}

// A status carries the counts of its run. One without them, as an older writer makes it, and one of a later version read as
// nil, and nothing else of the status is lost.
func TestAgentStatusCarriesItsRunsCounts(t *testing.T) {
	settings := DefaultSkillSettings()
	counts := &AgentWorkCounts{V: AgentWorkCountsVersion, Files: &AgentWorkFileCounts{Read: 12, Written: 3, Open: 1}, ToolCalls: 41, ApprovalsWaiting: 1}
	status := &AgentStatus{State: AgentStateIdle, Activity: "idle", Updated: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), RunId: testConfigId("run"), Counts: counts}
	data, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := ParseAgentStatus(data, settings); err != nil || testCountsText(read.Counts) != testCountsText(counts) {
		t.Fatalf("%s reads back as %+v: %v", data, read, err)
	}
	for _, member := range []string{``, `,"counts":null`, `,"counts":{"v":2,"tool_calls":3,"files":7}`, `,"counts":{"v":1,"tool_calls":-3}`, `,"counts":[1]`} {
		wire := map[string]json.RawMessage{}
		if err := json.Unmarshal(data, &wire); err != nil {
			t.Fatal(err)
		}
		delete(wire, "counts")
		older, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		older = append(older[:len(older)-1], member+"}"...)
		if read, err := ParseAgentStatus(older, settings); err != nil || read.Counts != nil || read.Activity != "idle" || read.RunId != status.RunId {
			t.Errorf("%s reads as %+v: %v", older, read, err)
		}
	}
	// the list of agents has them where no plan stands
	entry := func(status *AgentStatus) *AgentListEntry {
		return agentListEntryOf(&AgentRead{Card: &AgentCardView{AgentCardRead: &AgentCardRead{Card: &AgentCard{Name: "fix"}}}, Status: &AgentStatusRead{Status: status}}, status.Updated)
	}
	planned := *status
	planned.Work = &AgentWorkSnapshot{}
	if listed, beside := entry(status).Counts, entry(&planned).Counts; testCountsText(listed) != testCountsText(counts) || beside != nil {
		t.Errorf("the list has %s, and %s beside a plan", testCountsText(listed), testCountsText(beside))
	}
	ofNoRun := *status
	ofNoRun.RunId = Id{}
	if _, err := EncodeAgentStatus(&ofNoRun, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Errorf("the counts of no run were written: %v", err)
	}
}

// The view of a run shows its entry agent's counts, which have those of its sub-agents in them already.
func TestTheEntryAgentsCountsAreTheRuns(t *testing.T) {
	runId, entryId := NewId(), NewId()
	members := []AgentWorkMember{
		{ScopeRunId: runId, RunId: runId, AgentId: NewId(), Busy: AgentStateWorking, Counts: &AgentWorkCounts{V: AgentWorkCountsVersion, ToolCalls: 2}},
		{ScopeRunId: runId, RunId: runId, AgentId: entryId, Busy: AgentStateWorking, Counts: &AgentWorkCounts{V: AgentWorkCountsVersion, ToolCalls: 5}},
	}
	view := ProjectAgentWorkRun(runId, entryId, members, nil)
	if view.Counts == nil || view.Counts.ToolCalls != 5 {
		t.Errorf("the run counts %s", testCountsText(view.Counts))
	}
	members[1].Counts = nil
	if view = ProjectAgentWorkRun(runId, entryId, members, nil); view.Counts != nil {
		t.Errorf("a run whose entry agent says nothing counts %s", testCountsText(view.Counts))
	}
}

// A device that watches a run over a link has its counts as each turn settles, and none from a device that says nothing.
func TestALinkTellsTheCountsOfItsRun(t *testing.T) {
	agentId := NewId()
	log := NewHarnessLinkLog(agentId, true, nil)
	settled := func(seq uint64, counts *AgentWorkCounts) string {
		event := newHarnessEventOf(HarnessEventUsage, harnessTurnMeterMember, &HarnessTurnMeter{Turn: seq, Counts: counts})
		event.Agent, event.Seq = agentId.String(), seq
		log.Add(event)
		return testCountsText(log.Work().Counts)
	}
	if text := settled(1, nil); text != "null" {
		t.Errorf("a run whose device says nothing counts %s", text)
	}
	counts := &AgentWorkCounts{V: AgentWorkCountsVersion, Files: &AgentWorkFileCounts{Read: 2}, ToolCalls: 3}
	for seq, one := range []*AgentWorkCounts{counts, nil} {
		if text := settled(uint64(seq)+2, one); text != testCountsText(counts) {
			t.Errorf("after %s the linked run counts %s", testCountsText(one), text)
		}
	}
	if log.Begin(9); log.Work().Counts != nil {
		t.Error("a link that began anew has the counts of the one before it")
	}
}
