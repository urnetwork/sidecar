//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Sessions of external harnesses belong to no program (DESIGN-COMPUTE §29.5; PROG-M13-03 (7)): a session the gateway
// records names none on any node, ProgramOfRun answers none for its run, and the session journal refuses a program on
// an item a harness's request carried, on the zero id, and on any node but a native run's root.

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A session an external harness runs through the gateway: its system node, prompt and answers carry no program and
// its run reads as no program's; a program put on a harness's item, on a later node or as the zero id is refused with
// nothing written, while a native root takes one.
func TestGatewaySessionHasNoProgram(t *testing.T) {
	world := newTestSessionGatewayWorld(t)
	binding := world.bound()
	body := testResponsesBody("You are Codex.", testResponsesUser("list the synthetic files"))
	world.call(binding, body, "req-program", testResponsesReasoning(1, "Run ls.", "blob-1"),
		testResponsesCallDone(1, `{"command":["ls"]}`))
	nodes, _ := world.stored(binding.RunId)
	if len(nodes) != 4 {
		t.Fatalf("%d nodes, not a system node, the prompt and two answers", len(nodes))
	}
	for nodeId, node := range nodes {
		if len(node.GetProgramId()) != 0 {
			t.Errorf("the gateway's node %s names program %x", nodeId, node.GetProgramId())
		}
	}
	store := testOpenProgramStore(t, world.journal.record)
	if program, err := store.ProgramOfRun(t.Context(), binding.RunId); program != nil {
		t.Fatalf("the gateway's run reads as program %s (%v)", program, err)
	}

	program, zero := sidecar.NewId(), sidecar.Id{}
	run := testSessionRun()
	world.journal.world.runs.StartRun(run.RunId)
	item := []byte(`{"role":"user","content":"a harness's prompt"}`)
	for _, node := range []*sidecar.SessionNode{
		{Key: "gateway", Type: sidecar.SessionNodeMessage, Item: item, FromHarness: true, ProgramId: &program},
		{Key: "zero", Type: sidecar.SessionNodeMessage, Item: item, ProgramId: &zero},
	} {
		if _, err := world.journal.journal.Journal(t.Context(), run, node); !errors.Is(err, sidecar.ErrSessionNodeRefused) {
			t.Errorf("node %s naming program %s: %v", node.Key, node.ProgramId, err)
		}
	}
	world.journal.journalNodes(run, &sidecar.SessionNode{Key: "root", Type: sidecar.SessionNodeMessage, Item: item, ProgramId: &program})
	later := &sidecar.SessionNode{Key: "later", ParentKey: "root", Type: sidecar.SessionNodeMessage, Item: item, ProgramId: &program}
	if _, err := world.journal.journal.Journal(t.Context(), run, later); !errors.Is(err, sidecar.ErrSessionNodeRefused) {
		t.Errorf("a later node naming the program: %v", err)
	}
	stored, _ := world.stored(run.RunId)
	named := 0
	for _, node := range stored {
		if len(node.GetProgramId()) != 0 {
			named += 1
			if got, err := sidecar.IdFromBytes(node.GetProgramId()); err != nil || got != program {
				t.Errorf("the root names program %x", node.GetProgramId())
			}
		}
	}
	if len(stored) != 1 || named != 1 {
		t.Fatalf("the run holds %d nodes, %d naming a program, not its root alone", len(stored), named)
	}
}
