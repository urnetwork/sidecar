//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"slices"
	"testing"
)

// An app words a preview from its facts (DESIGN-UI.md's T36 and T37): each English line of ours has one beside it.
func TestThreadPreviewNotes(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	h := &Harness{threads: &harnessThreads{store: store}}
	runId, agentId := Id{1}, Id{2}
	asked := threadActionFixture(t, store, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Should we update?", DefaultChoice: "Keep the old one",
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId, AgentId: &agentId}})
	id := threadReviewId(asked.Thread.Id)

	preview, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadDrop, Id: id})
	if err != nil {
		t.Fatal(err)
	}
	days := threadKeptDays(store.Settings().DroppedKept)
	if days != 30 || !slices.Equal(preview.Notes, []ThreadNote{{Id: ThreadNoteQuestionDropped, Count: days}, {Id: ThreadNoteDefaultStands, Text: "Keep the old one"}}) || preview.BlockedBy != nil {
		t.Fatalf("a dropped question is %+v", preview)
	}
	preview, err = h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: id})
	if err != nil || preview.BlockedBy == nil || preview.BlockedBy.Id != ThreadBlockedAnswer || preview.Need != "answer" || preview.Digest != "" {
		t.Fatalf("a question with no answer is %+v, %v", preview, err)
	}
	preview, err = h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: id, Answer: "Yes"})
	if err != nil || preview.BlockedBy == nil || preview.BlockedBy.Id != ThreadBlockedRunBusy || !slices.Equal(preview.Notes, []ThreadNote{{Id: ThreadNoteContinue, Text: "Yes"}}) {
		t.Fatalf("an answer to a run that is not open is %+v, %v", preview, err)
	}

	review, err := h.ThreadReview(t.Context())
	if err != nil || len(review.Groups) != 1 {
		t.Fatalf("the review is %+v, %v", review, err)
	}
	if from := review.Groups[0].Rows[0].From; from != (ThreadReviewFrom{Kind: "run", RunId: runId.String(), AgentId: agentId.String()}) {
		t.Fatalf("it is from %+v", from)
	}

	choice := &ThreadChoice{Verb: ThreadDrop, Id: id}
	preview, err = h.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	review, err = h.ThreadReview(t.Context())
	if err != nil || len(review.Groups) != 1 || review.Groups[0].Rows[0].Evidence != "dropped" {
		t.Fatalf("a dropped question's review is %+v, %v", review, err)
	}
}
