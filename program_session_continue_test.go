//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// Continues agent's run as name, which keeps the session's program and has a reviewer only as reviewed says.
func requireContinuedReview(t *testing.T, host *testProgramHost, continues *sidecar.SessionContinue, agent sidecar.HarnessAgent, name string, reviewed bool) {
	t.Helper()
	program := *sidecar.HarnessAgentProgramForTest(agent)
	continued, err := continues.Continue(t.Context(), &sidecar.SessionContinueSpec{RunId: agent.Run().Id(), Name: name, Model: testProgramModel})
	if err != nil {
		t.Fatal(err)
	}
	next, held := host.harness.Agent(continued.AgentId)
	if !held {
		t.Fatalf("the Harness does not hold %s", name)
	}
	if named := sidecar.HarnessAgentProgramForTest(next); named == nil || *named != program {
		t.Fatalf("%s lost its session's program", name)
	}
	if got := sidecar.HarnessAgentReviewedForTest(t, next); got != reviewed {
		t.Fatalf("%s has a reviewer: %t, wanted %t", name, got, reviewed)
	}
}

// Every session draws a program, so continuing the person's own session is still theirs to watch and takes no
// reviewer (§49.10), also once their Go on a plan has kept it there (§34.8). Once they have confirmed that program as
// one of theirs, a run that continues it is a program's.
func TestSessionContinueReviewsOnlyAProgramsRun(t *testing.T) {
	host := newTestProgramHost(t)
	session := host.records.HarnessPrograms.(*sidecar.ProgramSession)
	sidecar.SetHarnessProgramsForTest(host.harness, session)
	agent, _ := host.newSession("planner")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Plan the rehearsal")
	program := *sidecar.HarnessAgentProgramForTest(agent)
	first := host.programVersion(program)
	if first.Source != sidecar.RecordSourceObserved || sidecar.HarnessAgentReviewedForTest(t, agent) {
		t.Fatalf("the person's own session: its program from %s, or a reviewer of its own", first.Source)
	}
	continues, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{
		Reader: host.record.SessionReader(), Harness: host.harness, Live: &testSessionLiveness{state: sidecar.AgentStateOffline}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, reviewed bool) {
		t.Helper()
		requireContinuedReview(t, host, continues, agent, name, reviewed)
	}
	check("on-the-train", false)
	plan := &sidecar.AgentWorkPlan{Goal: "Plan the rehearsal", Steps: []sidecar.AgentWorkStep{
		{Id: "A", Title: "Book the hall", State: sidecar.AgentWorkDone},
		{Id: "B", Title: "Tell the cast", State: sidecar.AgentWorkTodo, After: []string{"A"}},
	}}
	keep := func(want int) *sidecar.ProgramVersion {
		t.Helper()
		if err := session.KeepProgramWork(t.Context(), program, plan); err != nil {
			t.Fatal(err)
		}
		version := host.programVersion(program)
		if version.Source != sidecar.RecordSourceApprover || version.Program.DeclaredWork == nil || len(host.versionsOf(program)) != want {
			t.Fatalf("the kept plan's version is from %s, one of %d, wanted %d", version.Source, len(host.versionsOf(program)), want)
		}
		return version
	}
	keep(2)
	check("after-a-plan", false)
	plan.Steps[1].Title = "Tell the cast and the crew"
	kept := keep(3)
	check("after-another-plan", false)
	confirmed := *kept.Program
	confirmed.Favorite = true
	if _, err := host.store.Put(t.Context(), &sidecar.ProgramPutArgs{Program: &confirmed, Replaces: &kept.EntryId,
		Source: sidecar.RecordSourceApprover, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if version := host.programVersion(program); version.Source != sidecar.RecordSourceApprover || !version.Program.Favorite {
		t.Fatalf("the confirmed version is from %s", version.Source)
	}
	check("as-a-program", true)
	// a plan kept in their program later leaves it theirs
	plan.Steps[1].Title = "Tell everyone"
	keep(5)
	check("as-a-planned-program", true)
}

// A session's programs whose capture refuses every first prompt.
type testProgramRefusedCapture struct {
	*sidecar.ProgramSession
}

func (self testProgramRefusedCapture) CapturePromptProgram(string, string) (*sidecar.ProgramPromptStart, error) {
	return nil, sidecar.ErrProgramVaultUnavailable
}

// A session whose first prompt could not be captured draws a program no version ever stands for. Continuing it is
// still the person's own chat, with no reviewer (§49.10), until a definition they confirmed stands under that id.
func TestSessionContinueReviewsNoSessionWithoutARecordedProgram(t *testing.T) {
	host := newTestProgramHost(t)
	sidecar.SetHarnessProgramsForTest(host.harness, testProgramRefusedCapture{ProgramSession: host.records.HarnessPrograms.(*sidecar.ProgramSession)})
	agent, _ := host.newSession("planner")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Plan the rehearsal")
	program := *sidecar.HarnessAgentProgramForTest(agent)
	if versions := host.versionsOf(program); len(versions) != 0 {
		t.Fatalf("the refused capture recorded %d versions", len(versions))
	}
	continues, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{
		Reader: host.record.SessionReader(), Harness: host.harness, Live: &testSessionLiveness{state: sidecar.AgentStateOffline}})
	if err != nil {
		t.Fatal(err)
	}
	requireContinuedReview(t, host, continues, agent, "on-the-train", false)
	if _, err := host.store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: &sidecar.Program{Id: program, Kind: sidecar.ProgramKindPrompt, Name: "Rehearsal", Entry: "planner", Trusted: true,
			Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{Name: "planner", Model: testProgramModel, Profile: sidecar.HarnessProfileLocal}}}},
		Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	if version := host.programVersion(program); version.Source != sidecar.RecordSourceApprover {
		t.Fatalf("the confirmed version is from %s", version.Source)
	}
	requireContinuedReview(t, host, continues, agent, "as-a-program", true)
}
