//go:build !ios_extension && !sidecar_http && !js

// The signed status reader hands Programs only projected waits. The same program, run and
// device selection drives rows, details, daemon, CLI and native status subscriptions.
package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// This device, a remote desktop and an enclave contribute different observations. An action
// still needs attention when the remote device goes offline or another agent starts working.
func TestProgramStatusRemoteWaits(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Nightly review", "entry", "tester")
	other := world.program("Other", "entry")
	desk := NewId()
	makeWaits := func(kind AgentWorkAttentionKind, count uint16, age time.Duration) *AgentStatusWaits {
		return &AgentStatusWaits{NeedsYou: count, Oldest: &AgentStatusWait{Kind: kind, At: world.now.Add(-age)}}
	}
	retired := world.card("entry", program.Id, desk, "desk", AgentStateIdle, 7*time.Hour, 8*time.Hour)
	retired.Retired = true
	retired.WorkWaits = makeWaits(AgentWorkAttentionQuestion, 17, 7*time.Hour)
	entry := world.card("entry", program.Id, desk, "desk", AgentStateWaiting, time.Minute, time.Hour)
	entry.Work = world.statusWork("Review changes", AgentWorkDoing)
	entry.Work.NeedsYou = 2
	entry.Work.Oldest = makeWaits(AgentWorkAttentionQuestion, 2, 5*time.Minute).Oldest
	tester := world.card("tester", program.Id, NewId(), "enclave", AgentStateWorking, time.Minute, 30*time.Minute)
	tester.Parent, tester.Enclave = "entry", true
	tester.WorkWaits = makeWaits(AgentWorkAttentionApproval, 1, 12*time.Minute)
	unrelated := world.card("entry", other.Id, desk, "desk", AgentStateWorking, time.Minute, 30*time.Minute)
	unrelated.WorkWaits = makeWaits(AgentWorkAttentionPlanLimit, 9, 15*time.Minute)
	world.schedules = []*ProgramListSchedule{}
	list := world.list(t)
	check := func(count int, busy AgentState) {
		t.Helper()
		status, err := list.Status(t.Context(), program.Id)
		if err != nil || status.Run == nil || *status.Run != entry.RunId || status.NeedsYou != count || status.Busy != busy || status.Progress.TimeLeftS != nil {
			t.Fatalf("remote projection: %+v %v", status, err)
		}
		testProgramStatusKeys(t, status)
	}
	check(3, AgentStateWorking)
	page, err := list.Show(t.Context(), program.Id)
	if err != nil || len(page.Runs) != 2 || page.Runs[0].NeedsYou != 3 || page.Runs[0].Oldest == nil ||
		*page.Runs[0].Oldest != *tester.WorkWaits.Oldest || page.Runs[1].NeedsYou != 0 || page.Runs[1].Oldest != nil {
		t.Fatalf("run detail: %+v, %v", page, err)
	}
	raw, err := json.Marshal(page.Runs[0].Oldest)
	if err != nil || strings.Contains(string(raw), "id") || !strings.Contains(string(raw), `"kind":"approval"`) {
		t.Fatal("incorrect or overbroad hint")
	}
	entry.State, tester.State = AgentStateOffline, AgentStateOffline
	check(3, AgentStateOffline)
	world.schedules = []*ProgramListSchedule{{ProgramId: program.Id, Paused: true, Trigger: "weekly"}}
	check(4, AgentStateOffline)
	page, err = list.Show(t.Context(), program.Id)
	if err != nil || len(page.Runs) != 2 || page.Runs[0].NeedsYou != 4 || page.Runs[1].NeedsYou != 0 ||
		page.Runs[0].Oldest == nil || *page.Runs[0].Oldest != *tester.WorkWaits.Oldest {
		t.Fatal("a program-wide pause appeared twice or hid the timed wait", err)
	}
	tester.WorkWaits = nil
	check(3, AgentStateOffline)
	entry.Work.NeedsYou, entry.Work.Oldest = 0, nil
	check(1, AgentStateOffline)
	world.schedules = nil
	check(0, AgentStateOffline)
}

// A live zero clears stale observations and duplicate rows cannot multiply reported waits.
func TestProgramStatusRemoteWaitScope(t *testing.T) {
	world := newTestProgramListWorld()
	wait := &AgentStatusWaits{NeedsYou: 3, Oldest: &AgentStatusWait{Kind: AgentWorkAttentionHarnessPrompt, At: world.now}}
	agent := &programLiveAgent{agentId: NewId(), runId: NewId(), workWaits: wait, statusTime: world.now, place: ProgramListPlace{Kind: ProgramPlaceDevice, SidecarId: NewId()}}
	run := &programStatusRun{agents: []*programLiveAgent{agent, agent}}
	seconds := int64(15)
	view := &AgentWorkRunProjection{Progress: AgentWorkProgress{TimeLeftS: &seconds}}
	run.addRemoteWaits(view)
	if view.NeedsYou != 3 || view.Progress.TimeLeftS != nil || view.Oldest == nil || view.Oldest.Id != "" {
		t.Fatal("duplicated or leaked a target")
	}
	for _, live := range []bool{true, false} {
		clear := *agent
		clear.workWaits = nil
		if live {
			clear.measured = &AgentWorkMember{}
		} else {
			clear.statusTime = world.now.Add(time.Minute)
		}
		view := &AgentWorkRunProjection{}
		run := &programStatusRun{agents: []*programLiveAgent{agent, &clear}}
		run.addRemoteWaits(view)
		if view.NeedsYou != 0 || view.Oldest != nil {
			t.Fatal("a stale observation survived a later zero")
		}
	}
	for _, change := range []func(*programLiveAgent){
		func(a *programLiveAgent) { a.measured = &AgentWorkMember{} },
		func(a *programLiveAgent) { a.local = &ProgramLocalAgent{} },
		func(a *programLiveAgent) { a.retired = true },
		func(a *programLiveAgent) { a.place.Kind = ProgramPlaceThisDevice },
		func(a *programLiveAgent) { a.statusTime = time.Time{} },
		func(a *programLiveAgent) { a.runId = Id{} },
		func(a *programLiveAgent) { a.work = world.statusWork("Goal") },
	} {
		copy := *agent
		change(&copy)
		if copy.remoteWaits() != nil {
			t.Fatal("accepted stale, ambiguous or unbound status")
		}
	}
}
