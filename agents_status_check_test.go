//go:build !ios_extension && !sidecar_http && !js

package sidecar

// How a run's check shows in its agent's status and on its program's page (agents_status_check.go).

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// A run's check travels in its agent's status within the status's old bound, one line and no more.
func TestAgentStatusCheck(t *testing.T) {
	settings := DefaultSkillSettings()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	status := &AgentStatus{State: AgentStateIdle, Activity: "idle", Updated: now, RunId: testConfigId("run"),
		Check: &AgentStatusCheck{Result: "passed", Detail: "tests pass"}, Work: testAgentStatusLargeWork(t, now)}
	data, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil || settings.StatusMaxByteCount < len(data) {
		t.Fatalf("the published status is %d bytes: %v", len(data), err)
	}
	read, err := ParseAgentStatus(data, settings)
	if err != nil || read.Check == nil || *read.Check != *status.Check || read.Work == nil || read.Check.Text() != "Checked: tests pass" {
		t.Fatalf("the status reads back as %+v: %v", read, err)
	}
	for _, refused := range []*AgentStatusCheck{{Result: "verified"}, {Result: "failed", Detail: "two\nlines"},
		{Result: "failed", Detail: strings.Repeat("a", settings.StatusCheckCharCount+1)}} {
		wrong := *status
		wrong.Work, wrong.Check = nil, refused
		if _, err := EncodeAgentStatus(&wrong, settings); !errors.Is(err, ErrAgentStatusInvalid) {
			t.Fatalf("the check %+v was written: %v", refused, err)
		}
		// a check that cannot be told leaves the status itself standing
		data, err := encodeCompatibleAgentStatus(&wrong, settings)
		if read, parseErr := ParseAgentStatus(data, settings); err != nil || parseErr != nil || read.Check != nil || read.Activity != "idle" {
			t.Fatalf("the status beside %+v reads %+v: %v", refused, read, err)
		}
	}
	ofNoRun := *status
	ofNoRun.Work, ofNoRun.RunId = nil, Id{}
	if _, err := EncodeAgentStatus(&ofNoRun, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatalf("a check of no run was written: %v", err)
	}
}

// A program's page shows how each ended run's check came out, and never one of another run.
func TestProgramPageShowsRunsCheck(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Nightly tests", "tester")
	card := world.card("tester", program.Id, world.self, "", AgentStateIdle, time.Minute, time.Hour)
	card.RunId, card.Check = NewId(), &AgentStatusCheck{Result: "passed", Detail: "tests pass"}
	check := func() *AgentStatusCheck {
		t.Helper()
		page, err := world.list(t).Show(t.Context(), program.Id)
		if err != nil || len(page.Runs) != 1 {
			t.Fatalf("the program's page: %+v, %v", page, err)
		}
		return page.Runs[0].Check
	}
	if shown := check(); shown == nil || shown.Text() != "Checked: tests pass" {
		t.Fatalf("the ended run's check shows as %+v", shown)
	}
	card.State = AgentStateWorking
	if shown := check(); shown != nil {
		t.Fatalf("a run at work shows the check %+v", shown)
	}
	card.State = AgentStateIdle
	world.local = []*ProgramLocalAgent{{AgentId: NewId(), cardId: card.AgentId, Name: "tester", Program: program.Id, RunId: NewId()}}
	if shown := check(); shown != nil {
		t.Fatalf("a new run shows the last one's check %+v", shown)
	}
}

// The agent's status tells the check its run's end carried, without the evidence, and nothing while a prompt runs.
func TestHarnessStatusCheck(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	settings := DefaultSkillSettings()
	router.script(harnessToolsCall([3]string{"1", "write", `{"path":"plan.yaml","content":"days: 5"}`}), harnessTextCall("Saved plan.yaml"),
		harnessTextCall("Nothing else."))
	agent := world.agent(t, nil)
	native, runId := agent.(*harnessAgent), agent.Run().Id()
	during := []*AgentStatusCheck{}
	world.harness.outcomeCheck = func(_ context.Context, name string, ended bool) {
		if name == "report" && !ended {
			during = append(during, native.statusCheck(runId, settings))
		}
	}
	if native.statusCheck(runId, settings) != nil {
		t.Fatal("an agent that ran nothing has a check")
	}
	for index, want := range []string{`{"result":"passed","detail":"confirmed plan.yaml, files parse (plan.yaml)"}`,
		`{"result":"none","detail":"no independently checkable result"}`} {
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		data, err := json.Marshal(native.statusCheck(runId, settings))
		if err != nil || string(data) != want {
			t.Fatalf("after prompt %d the status tells %s: %v", index+1, data, err)
		}
	}
	if len(during) != 2 || during[0] != nil || during[1] != nil {
		t.Fatalf("the status told a check before its prompt ended: %+v", during)
	}
	if native.statusCheck(NewId(), settings) != nil {
		t.Fatal("the check was told of another run")
	}
	native.stateLock.Lock()
	native.lastCheck = harnessOutcome{status: "failed", detail: "tests failed\n--- FAIL: TestSecret"}
	native.stateLock.Unlock()
	if told := native.statusCheck(runId, settings); told == nil || told.Text() != "Check failed: tests failed" {
		t.Fatalf("a failed check is told as %+v", told)
	}
}
