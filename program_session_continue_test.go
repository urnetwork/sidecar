//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// Every session draws a program, so continuing the person's own session is still theirs to watch and takes no
// reviewer (§49.10). Once they have confirmed that program as one of theirs, a run that continues it is a program's.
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
	check("on-the-train", false)
	confirmed := *first.Program
	confirmed.Favorite = true
	if _, err := host.store.Put(t.Context(), &sidecar.ProgramPutArgs{Program: &confirmed, Replaces: &first.EntryId,
		Source: sidecar.RecordSourceApprover, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if version := host.programVersion(program); version.Source != sidecar.RecordSourceApprover {
		t.Fatalf("the confirmed version is from %s", version.Source)
	}
	check("as-a-program", true)
}
