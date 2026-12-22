//go:build !js && !ios_extension && !sidecar_http

// Full synthetic signed-world exercise for the selected history and goal share. The approval is
// intentionally interrupted after its first effect. Replay must find the original publication.
package sidecar_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Prove that the history permission and exact program, goal, counts and bytes reach approval and
// the served record, and no disclosure occurs on merely previewing or requesting the share.
func TestProgramHistorySignedShare(t *testing.T) {
	world := newTestShareWorld(t)
	session := newTestSessionJournalWorld(t, nil, nil)
	id, agent, run := sidecar.Id{1}, sidecar.NewId(), sidecar.NewId()
	nodes := testProgramPromptNodes(t, session, &id)
	nodeId, err := sidecar.IdFromBytes(nodes[2].GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	sheet, receipts := sidecar.ProgramHistoryShareForTest(t, world.store, world.shares, agent, run, nodeId, func(program *sidecar.Program) {
		if program.Id != id {
			t.Fatal("unexpected fixture identity")
		}
		refs := []*sidecar.RecordEntryRef{testPutVaultProgram(t, world.store, program, nil, sidecar.RecordSourceObserved)}
		world.records.runs.StartRun(run)
		for _, body := range nodes {
			ref := testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &run, AgentId: &agent, Body: body})
			refs = append(refs, ref)
		}
		if err := world.record.Land(t.Context(), refs); err != nil {
			t.Fatal(err)
		}
	})
	derived, err := world.store.Get(t.Context(), sheet.ProgramId)
	if err != nil || derived.Program.Kind != sidecar.ProgramKindDerived || derived.Program.Parent == nil ||
		*derived.Program.Parent != id || derived.Program.Trusted || !sheet.History || sheet.Goal != "report [removed]" || receipts() != 0 {
		t.Fatalf("derived definition or sheet: %+v %v", sheet, err)
	}
	pending, err := world.shares.Share(t.Context(), sheet.ReviewId, true)
	if err != nil || pending.State != sidecar.ProgramShareStatePending || receipts() != 0 {
		t.Fatalf("filing: %+v %v", pending, err)
	}
	approval, err := sidecar.ParseProgramShareAction(world.gate.presented[0].Canonical, nil)
	if err != nil || approval.Piece != sidecar.ProgramSharePieceGoal || !approval.History || approval.Goal != sheet.Goal ||
		approval.ProgramId != sheet.ProgramId || approval.AgentxSha256.String() != sheet.AgentxSha256 || !reflect.DeepEqual(approval.Counts, sheet.Counts) {
		t.Fatalf("kind 28: %+v, %v", approval, err)
	}
	world.gate.approved, world.gate.lose = true, true
	if _, err := world.shares.Share(t.Context(), sheet.ReviewId, true); !errors.Is(err, errTestShareAnswerLost) || receipts() != 1 {
		t.Fatalf("first release: %v, %d receipts", err, receipts())
	}
	world.gate.lose = false
	world.approve(sheet)
	_, bodies := world.versions()
	if len(bodies) != 1 || receipts() != 1 || bodies[0].GetPiece() != sidecar.ProgramSharePieceGoal || !bodies[0].GetHistory() ||
		!bytes.Equal(bodies[0].GetAgentxSha256(), approval.AgentxSha256[:]) || uint64(sheet.AgentxByteCount) != bodies[0].GetAgentxSize() {
		t.Fatal("replay changed the publication, bytes or receipt")
	}
	if int64(len(world.file(bodies[0]))) != sheet.AgentxByteCount {
		t.Fatal("file pieces disagree with the approved size")
	}
}
