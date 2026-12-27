//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// Which continued sessions a reviewer watches.

import (
	"bytes"
	"context"
	"sync/atomic"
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

// A session whose prompts could not be recorded draws a program no version ever stands for. Continuing it is
// still the person's own chat, with no reviewer (§49.10), until a definition they confirmed stands under that id.
func TestSessionContinueReviewsNoSessionWithoutARecordedProgram(t *testing.T) {
	host := newTestProgramHost(t)
	// the vault opens only after the session's first prompt
	opened := atomic.Bool{}
	programs, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{
		Store: func() (*sidecar.ProgramStore, error) {
			if !opened.Load() {
				return nil, sidecar.ErrProgramVaultUnavailable
			}
			return host.store, nil
		},
		Redactor: func() (*sidecar.Redactor, error) { return host.redactor, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.SetHarnessProgramsForTest(host.harness, programs)
	agent, _ := host.newSession("planner")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Plan the rehearsal")
	opened.Store(true)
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
	// the version may still stand in this device's journal alone, which the vault's listing leaves out
	requireContinuedReview(t, host, continues, agent, "as-an-unpushed-program", true)
	if version := host.programVersion(program); version.Source != sidecar.RecordSourceApprover {
		t.Fatalf("the confirmed version is from %s", version.Source)
	}
	requireContinuedReview(t, host, continues, agent, "as-a-program", true)
}

// Only a whole history can say a program was never recorded. Once a version was erased and BASE removed its file, the
// vault's record has a gap where it stood, and neither its program nor any unknown one is taken for a session.
func TestSessionContinueNeverRecordedNeedsAWholeHistory(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x57}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	sessionOver := func(store *sidecar.ProgramStore) *sidecar.ProgramSession {
		t.Helper()
		session, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{
			Store:    func() (*sidecar.ProgramStore, error) { return store, nil },
			Redactor: func() (*sidecar.Redactor, error) { return redactor, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	after := testRecordAppend(t, record, testRecordNote(nil, "The link after the program."))
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first, after}); err != nil {
		t.Fatal(err)
	}
	unknown := sidecar.NewId()
	whole := sessionOver(store)
	if !sidecar.ProgramPromptSessionForTest(t.Context(), whole, program.Id) || !sidecar.ProgramPromptSessionForTest(t.Context(), whole, unknown) {
		t.Fatal("a whole history does not tell a session from a program")
	}
	eraser, _ := world.eraserDevice()
	eraserRecord := eraser.open()
	if _, err := eraserRecord.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{first.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	retention := eraserRecord.Retention()
	retention.SetBase(func(ctx context.Context, logId sidecar.Id, writerId sidecar.Id, paths []string) (int, error) {
		world.streams.RemoveStreamEntries(logId, writerId, paths)
		return len(paths), nil
	})
	if removed, err := retention.Base(t.Context(), world.vaultId); err != nil || removed != 1 {
		t.Fatalf("BASE removed %d files: %v", removed, err)
	}
	reopened := device.open()
	cut := sessionOver(testOpenProgramStore(t, reopened))
	for _, id := range []sidecar.Id{program.Id, unknown} {
		if sidecar.ProgramPromptSessionForTest(t.Context(), cut, id) {
			t.Fatalf("a history with a gap says %s was never recorded", id)
		}
	}
	if _, held := reopened.Reader().Entry(world.vaultId, first.EntryId); held {
		t.Fatal("the erased version must be absent on cold read")
	}
}
