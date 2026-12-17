//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// CostEntries returns each cost in read order. Both costs of a run use its first context,
// even when that context follows the first cost. A caller owns the returned bodies.
func TestRecordCostEntriesKeepOrderAndFirstProject(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	run, other := sidecar.NewId(), sidecar.NewId()
	world.runs.StartRun(run)
	world.runs.StartRun(other)
	first, middle, last := testTeamCostBody(10), testTeamCostBody(20), testTeamCostBody(30)
	first.Usage[0].Complete = false
	firstRef := testRecordAppend(t, record, sidecar.RecordRunCostDraft(run, first))
	testRecordAppend(t, record, testRecordNote(&run, "unrelated"))
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &run,
		Body: &protocol.ContextBody{Stage: 1, Project: "first"},
	})
	middleRef := testRecordAppend(t, record, sidecar.RecordRunCostDraft(other, middle))
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &run,
		Body: &protocol.ContextBody{Stage: 2, Project: "later"},
	})
	lastRef := testRecordAppend(t, record, sidecar.RecordRunCostDraft(run, last))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		costs, err := record.CostEntries(t.Context(), world.vaultId)
		if err != nil {
			t.Fatal(err)
		}
		if len(costs) != 3 {
			t.Fatalf("got %d costs, want 3", len(costs))
		}
		for i, want := range []sidecar.RecordCostEntry{
			{RunId: run, Seq: firstRef.Seq, Project: "first", Body: first},
			{RunId: other, Seq: middleRef.Seq, Body: middle},
			{RunId: run, Seq: lastRef.Seq, Project: "first", Body: last},
		} {
			got := costs[i]
			if got.RunId != want.RunId || got.Seq != want.Seq || got.Project != want.Project ||
				got.WriterSidecarId != device.sidecarId || !proto.Equal(got.Body, want.Body) {
				t.Fatalf("unexpected cost at index %d", i)
			}
		}
		costs[0].Body.Usage[0].InputTokens = 0
	}
}
