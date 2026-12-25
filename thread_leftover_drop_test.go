//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// The drop of work a run left with no repository.

import (
	"slices"
	"testing"
)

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
