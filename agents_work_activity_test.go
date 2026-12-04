//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"
)

func TestAgentWorkActivityMeasuresOverlappingInvocationsAndWaits(t *testing.T) {
	clock := newHarnessTestClock()
	var activity agentWorkActivity
	entryId, helperId := NewId(), NewId()
	activity.setRunning(entryId, true)
	read := func(agentId Id, busy AgentState, label string, own, all time.Duration, needs int) AgentWorkMember {
		t.Helper()
		member, working, total := activity.member(agentId, clock.Now())
		if member.Busy != busy || member.Activity != label || working != own || total != all || len(member.Attention) != needs {
			t.Fatalf("state %+v (%v individual, %v run), want %v, %q (%v individual, %v run, %d needs)", member, working, total,
				busy, label, own, all, needs)
		}
		return member
	}

	read(entryId, AgentStateWaiting, "", 0, 0, 0)
	clock.Advance(10 * time.Minute)
	model := activity.begin(entryId, clock, "model", false, nil)
	clock.Advance(20 * time.Second)
	read(entryId, AgentStateWorking, "model", 20*time.Second, 20*time.Second, 0)
	model.finish()

	waitTool := activity.begin(entryId, clock, "waiting for another agent", true, nil)
	clock.Advance(20 * time.Minute)
	read(entryId, AgentStateWaiting, "waiting for another agent", 20*time.Second, 20*time.Second, 0)

	readTool := activity.begin(entryId, clock, "reading", false, nil)
	writeTool := activity.begin(entryId, clock, "writing", false, nil)
	helper := activity.begin(helperId, clock, "helper", false, nil)
	clock.Advance(10 * time.Second)
	resolved := writeTool.wait("waiting for approval", &AgentWorkAttention{Kind: AgentWorkAttentionApproval, Id: "approval"})
	clock.Advance(10 * time.Second)
	member := read(entryId, AgentStateWorking, "reading", 40*time.Second, 40*time.Second, 1)
	if !member.Attention[0].At.Equal(clock.Now().Add(-10 * time.Second)) {
		t.Fatalf("approval age: %+v", member.Attention)
	}
	readTool.finish()
	clock.Advance(10 * time.Second)
	read(entryId, AgentStateWaiting, "waiting for approval", 40*time.Second, 50*time.Second, 1)
	helper.finish()
	clock.Advance(30 * time.Minute)
	read(entryId, AgentStateWaiting, "waiting for approval", 40*time.Second, 50*time.Second, 1)

	resolved()
	resolved()
	clock.Advance(10 * time.Second)
	writeTool.finish()
	writeTool.finish()
	waitTool.finish()
	activity.setRunning(entryId, false)
	read(entryId, AgentStateIdle, "", 50*time.Second, time.Minute, 0)
	activity.setQueued(entryId, true)
	read(entryId, AgentStateWaiting, "", 50*time.Second, time.Minute, 0)
	activity.setQueued(entryId, false)
	clock.Advance(time.Minute)
	member = read(entryId, AgentStateIdle, "", 50*time.Second, time.Minute, 0)
	if !member.LastActive.Equal(clock.Now().Add(-time.Minute)) {
		t.Fatalf("idle last active: %v", member.LastActive)
	}
}

func TestAgentWorkActivityCancelDoesNotRestartMeasurement(t *testing.T) {
	clock := newHarnessTestClock()
	var activity agentWorkActivity
	agentId := NewId()
	tool := activity.begin(agentId, clock, "tool", false, nil)
	clock.Advance(time.Second)
	answer := tool.wait("waiting for the person", &AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "input"})
	other := tool.wait("waiting to retry", nil)
	tool.finish()
	answer()
	other()
	clock.Advance(time.Minute)
	member, own, total := activity.member(agentId, clock.Now())
	if member.Busy != AgentStateIdle || len(member.Attention) != 0 || own != time.Second || total != time.Second {
		t.Fatalf("cancelled invocation leaked a wait or work: %+v, %v, %v", member, own, total)
	}
}

func TestAgentWorkRunProjectionUsesTheEntryAndBusiestReachableAgent(t *testing.T) {
	runId, otherRunId, helperRunId := NewId(), NewId(), NewId()
	entryId, helperId, offlineId, otherId := NewId(), NewId(), NewId(), NewId()
	onlineDeviceId, offlineDeviceId := NewId(), NewId()
	now := newHarnessTestClock().Now()
	approval := AgentWorkAttention{Kind: AgentWorkAttentionApproval, Id: "approval", At: now}
	question := AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "question", At: now.Add(-time.Minute)}
	paused := AgentWorkAttention{Kind: AgentWorkAttentionPausedSchedule, Id: "schedule", At: now.Add(time.Minute)}
	entryGuess := int64(600)
	entryProgress := AgentWorkProgress{Kind: AgentWorkProgressSteps, Goal: "entry", TimeLeftS: &entryGuess}
	helperProgress := AgentWorkProgress{Kind: AgentWorkProgressSteps, Goal: "helper"}
	members := []AgentWorkMember{
		{AgentId: entryId, RunId: runId, ScopeRunId: runId, DeviceId: onlineDeviceId, Reachable: true,
			Busy: AgentStateBlocked, Activity: "approval", LastActive: now, Attention: []AgentWorkAttention{approval}, Progress: &entryProgress},
		{AgentId: helperId, RunId: helperRunId, ScopeRunId: runId, DeviceId: onlineDeviceId, Reachable: true,
			Busy: AgentStateWorking, Activity: "running go test", LastActive: now, Attention: []AgentWorkAttention{approval}, Progress: &helperProgress},
		{AgentId: offlineId, RunId: NewId(), ScopeRunId: runId, DeviceId: offlineDeviceId,
			Busy: AgentStateWorking, LastActive: now.Add(-time.Hour), Attention: []AgentWorkAttention{question}},
		{AgentId: otherId, RunId: otherRunId, ScopeRunId: otherRunId, Reachable: true,
			Busy: AgentStateWorking, LastActive: now.Add(2 * time.Minute), Progress: &helperProgress},
	}
	projection := ProjectAgentWorkRun(runId, entryId, members, []AgentWorkAttention{paused})
	if projection.Busy != AgentStateWorking || projection.Activity != "running go test" || projection.DevicesOffline != 1 ||
		projection.OfflineDevices[0] != offlineDeviceId || projection.NeedsYou != 3 || projection.Oldest == nil ||
		*projection.Oldest != question || projection.Progress.Goal != "entry" || projection.Progress.TimeLeftS != nil ||
		!projection.LastActive.Equal(now) || entryProgress.TimeLeftS == nil {
		t.Fatalf("run projection: %+v", projection)
	}
	members[1].Reachable = false
	projection = ProjectAgentWorkRun(runId, entryId, members, nil)
	if projection.Busy != AgentStateWaiting || projection.DevicesOffline != 1 {
		t.Fatalf("a stale working status hid a reachable waiting agent: %+v", projection)
	}
	members[0].Reachable = false
	projection = ProjectAgentWorkRun(runId, entryId, members, nil)
	if projection.Busy != AgentStateOffline || projection.DevicesOffline != 2 || projection.Progress.Goal != "entry" {
		t.Fatalf("offline view lost the entry fallback or counted a reachable agent: %+v", projection)
	}
}

func TestAgentWorkRunProjectionUsesHookStatusForExternalAgents(t *testing.T) {
	runId, agentId := NewId(), NewId()
	progress := AgentWorkProgress{Kind: AgentWorkProgressCount, Goal: "agent supplied"}
	member := AgentWorkMember{AgentId: agentId, RunId: runId, ScopeRunId: runId, Reachable: true, External: true,
		Running: true, Busy: AgentStateWorking, Activity: "running a tool", Progress: &progress}
	projection := ProjectAgentWorkRun(runId, agentId, []AgentWorkMember{member}, nil)
	if projection.Busy != AgentStateWorking || projection.Progress.Kind != AgentWorkProgressNone ||
		projection.Progress.Goal != "" || projection.Progress.Open != 1 || projection.Progress.Fraction != nil {
		t.Fatalf("external hook status: %+v", projection)
	}
}
