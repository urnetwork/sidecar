//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A new run keeps the program on the source's signed root, both at the tip and at an earlier fork.
func TestSessionContinueKeepsTheSourceProgram(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	source := newTestSessionRecorder(t, world)
	program := sidecar.NewId()
	key := sidecar.NewHarnessPiEntryId()
	entry := sidecar.NewHarnessPiMessageEntry(key, "", source.now(), testSessionRebuildSystem("Plan the meeting."))
	run, root, err := sidecar.SessionNodeOfHarness(&sidecar.HarnessJournalNode{
		RunId: source.run.RunId, AgentId: *source.run.AgentId, Entry: entry, ProgramId: &program,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := world.journalNodes(run, root)[0]
	source.message(key, testSessionRebuildUser("Choose a room."), "")
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []*sidecar.SessionContinueSpec{
		{RunId: run.RunId, Model: testSessionContinueModel},
		{RunId: run.RunId, Model: testSessionContinueModel, Act: sidecar.SessionContinueActFork, At: start.NodeId.String()},
	} {
		host := newTestSessionHarnessHost(t, world.world, false)
		continued, err := host.continues.Continue(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := host.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		reader := world.world.device(true).open().SessionReader()
		view, err := reader.Open(t.Context(), world.world.vaultId, continued.NewRunId)
		if err != nil {
			t.Fatal(err)
		}
		if got := testSessionContinueRoot(t, view).GetProgramId(); !bytes.Equal(got, program.Bytes()) {
			t.Errorf("%s root names program %x, want %s", continued.Plan.Act, got, program)
		}
	}
}
