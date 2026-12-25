//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A run's deadline in its agent's status: the clock, how far the first pass is, and that a run without one says
// nothing.

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A run's clock travels in its agent's status within the status's old bound, and a status without one says nothing.
func TestAgentStatusDeadline(t *testing.T) {
	settings := DefaultSkillSettings()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	due := now.Add(40 * time.Minute)
	status := &AgentStatus{State: AgentStateWorking, Activity: "running the tests", Updated: now, RunId: testConfigId("run"),
		Deadline: due, FirstPass: "3/5", Work: testAgentStatusLargeWork(t, now)}
	data, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil || settings.StatusMaxByteCount < len(data) || !strings.Contains(string(data), `"deadline":"2026-12-01T10:40:00Z","first_pass":"3/5"`) {
		t.Fatalf("the published status is %d bytes, %s: %v", len(data), data, err)
	}
	read, err := ParseAgentStatus(data, settings)
	if err != nil || !read.Deadline.Equal(due) || read.FirstPass != "3/5" || read.Work == nil {
		t.Fatalf("the status reads back as %+v: %v", read, err)
	}
	for _, firstPass := range []string{"", AgentFirstPassReady, AgentFirstPassOverdue, "0/1"} {
		told := *status
		told.Work, told.FirstPass = nil, firstPass
		if data, err = EncodeAgentStatus(&told, settings); err != nil {
			t.Fatalf("the first pass %q was refused: %v", firstPass, err)
		}
		if read, err = ParseAgentStatus(data, settings); err != nil || read.FirstPass != firstPass {
			t.Fatalf("the first pass %q reads %+v: %v", firstPass, read, err)
		}
	}
	for _, firstPass := range []string{"late", "3", "6/5", "0/0", "-1/5", "03/5", "3/5 ", "3/5/7"} {
		wrong := *status
		wrong.Work, wrong.FirstPass = nil, firstPass
		if _, err := EncodeAgentStatus(&wrong, settings); !errors.Is(err, ErrAgentStatusInvalid) {
			t.Fatalf("the first pass %q was written: %v", firstPass, err)
		}
		// a clock that cannot be told leaves the status itself standing
		data, err := encodeCompatibleAgentStatus(&wrong, settings)
		if read, parseErr := ParseAgentStatus(data, settings); err != nil || parseErr != nil || !read.Deadline.IsZero() || read.Activity != status.Activity {
			t.Fatalf("the status beside %q reads %+v: %v", firstPass, read, err)
		}
	}
	ofNoRun, ofNoDeadline := *status, *status
	ofNoRun.Work, ofNoRun.RunId = nil, Id{}
	ofNoDeadline.Work, ofNoDeadline.Deadline = nil, time.Time{}
	for _, wrong := range []*AgentStatus{&ofNoRun, &ofNoDeadline} {
		if _, err := EncodeAgentStatus(wrong, settings); !errors.Is(err, ErrAgentStatusInvalid) {
			t.Fatalf("the clock of %+v was written: %v", wrong, err)
		}
	}
}

// How far a first pass is, by the run's own reading: an item's count, its delivery, and its lateness only past the time
// the person gave.
func TestHarnessDeadlineStatusFirstPass(t *testing.T) {
	requested := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	due := requested.Add(20 * time.Minute)
	for _, check := range []struct {
		name    string
		reading HarnessDeadline
		at      time.Time
		want    string
	}{
		{name: "no deadline", reading: HarnessDeadline{FirstCount: 2, FirstChecked: 1}, at: requested, want: ""},
		{name: "no plan yet", reading: HarnessDeadline{Due: due}, at: requested, want: ""},
		{name: "under way", reading: HarnessDeadline{Due: due, FirstCount: 5, FirstChecked: 3}, at: requested, want: "3/5"},
		{name: "ready", reading: HarnessDeadline{Due: due, FirstCount: 5, FirstChecked: 5, FirstReady: due.Add(-time.Minute)}, at: due.Add(time.Hour), want: "ready"},
		{name: "past its time", reading: HarnessDeadline{Due: due, FirstCount: 5, FirstChecked: 3}, at: due, want: "overdue"},
		{name: "stopped past its time", reading: HarnessDeadline{Due: due, FirstCount: 5, FirstChecked: 3, Stopped: true, StoppedAt: due.Add(time.Minute)},
			at: due.Add(time.Hour), want: "overdue"},
		{name: "stopped before its time", reading: HarnessDeadline{Due: due, FirstCount: 5, FirstChecked: 3, Stopped: true, StoppedAt: due.Add(-time.Minute)},
			at: due.Add(time.Hour), want: "3/5"},
	} {
		if first := check.reading.statusFirstPass(check.at); first != check.want {
			t.Fatalf("%s reads %q, want %q", check.name, first, check.want)
		}
	}
	for firstPass, want := range map[string]string{
		"3/5": "first pass 3 of 5, due Dec 1, 10:20 am", "ready": "first pass ready, due Dec 1, 10:20 am",
		"overdue": "first pass overdue, due Dec 1, 10:20 am", "": "due Dec 1, 10:20 am",
	} {
		if text := AgentClockText(agentCardTimeText(due), firstPass, time.UTC); text != want {
			t.Fatalf("the clock with %q reads %q, want %q", firstPass, text, want)
		}
	}
	if text := AgentClockText("", "3/5", time.UTC); text != "" {
		t.Fatalf("a run with no deadline reads %q", text)
	}
}

// The status of a run with a deadline tells its due time and its first pass, of that run alone, and one with none says
// nothing.
func TestHarnessStatusClock(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	clock := func(runId Id) *AgentStatus {
		status := &AgentStatus{RunId: runId, Deadline: now, FirstPass: AgentFirstPassReady}
		agent.noteStatusClock(status)
		return status
	}
	if status := clock(agent.run.Id()); !status.Deadline.IsZero() || status.FirstPass != "" {
		t.Fatalf("a run with no deadline tells %+v", status)
	}
	const plan = `{"goal":"Sort notes","done":"Notes are in folders","first_pass":["sort"],"deadline":"propose","estimate":12,"steps":[{"id":"sort","title":"File notes","state":"doing","estimate":12,"makes":["folders"]}]}`
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, plan})
	reading, err := world.harness.Deadline(agent.id, agent.run.Id())
	if err != nil || reading.Due.IsZero() {
		t.Fatalf("the proposed deadline reads %+v: %v", reading, err)
	}
	if status := clock(agent.run.Id()); !status.Deadline.Equal(reading.Due) || status.FirstPass != "0/1" {
		t.Fatalf("the run's status tells %+v, want due %v", status, reading.Due)
	}
	if status := clock(NewId()); !status.Deadline.IsZero() || status.FirstPass != "" {
		t.Fatalf("another run's status tells %+v", status)
	}
}
