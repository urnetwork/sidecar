//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// The drop of work a run left with no repository.

import (
	"context"
	"slices"
	"testing"
)

// Dropping a call that waits for the person's approval cancels that request, which else goes on asking on their other devices
// for a call nothing runs any more. A call that runs already has none left to cancel.
func TestThreadDropOfAParkedCallCancelsItsRequest(t *testing.T) {
	h, store, _ := threadDropFixture(t, t.TempDir())
	h.parked = newHarnessParkedCalls(h)
	canceled := []Id{}
	h.threads.work.cancel = func(ctx context.Context, approvalId Id) error {
		canceled = append(canceled, approvalId)
		return nil
	}
	run, agent, waiting := NewId(), NewId(), NewId()
	for _, call := range []struct {
		request   Id
		executing bool
	}{{request: waiting}, {request: NewId(), executing: true}} {
		id := NewId()
		filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatParkedCall, Title: "Left by a run",
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent}, Where: ThreadWhere{Message: id.String()}})
		h.parked.agents[agent] = map[Id]*harnessParkedCall{id: {
			threadId: filed.Thread.Id, executing: call.executing, view: HarnessParkedCall{Id: id, RunId: run, AgentId: agent, ApprovalId: call.request},
		}}
		choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(canceled, []Id{waiting}) {
		t.Errorf("the drops canceled %v, not only the waiting call's %s", canceled, waiting)
	}
}

// What a run of the Harness left has no repository: Drop closes its thread at once, and a dropped call is gone for good.
func TestThreadDropOfALeftover(t *testing.T) {
	h, store, _ := threadDropFixture(t, t.TempDir())
	run, agent := NewId(), NewId()
	for _, variant := range []struct {
		what     ThreadWhat
		line     string
		restored bool
	}{
		{what: ThreadWhatParkedCall, line: "Withdraw this action and cancel its request. It can't be restored."},
		{what: ThreadWhatJobResult, line: "Discard this result. Restore within 30 days.", restored: true},
		{what: ThreadWhatLaterList, line: "Discard this list. Restore within 30 days.", restored: true},
	} {
		filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: variant.what, Title: "Left by a run",
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent}, Where: ThreadWhere{Message: NewId().String()}})
		choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil || !slices.Contains(sheet.Lines, variant.line) {
			t.Fatalf("%d: the sheet %+v, %v", variant.what, sheet, err)
		}
		if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if held, err := store.Get(t.Context(), filed.Thread.Id); err != nil || held.Thread.State != ThreadStateDropped || held.Thread.Close.By != ThreadCloserPerson {
			t.Fatalf("%d: after the drop %+v, %v", variant.what, held, err)
		}
		choice.Verb = ThreadRestore
		if _, err := h.PreviewThread(t.Context(), choice); (err == nil) != variant.restored {
			t.Errorf("%d: a restore says %v", variant.what, err)
		}
	}
}
