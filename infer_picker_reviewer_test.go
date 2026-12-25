//go:build !ios_extension && !sidecar_http

package sidecar

// The reviewer the picker names beside a combination (infer_picker_reviewer.go).

import (
	"testing"
)

// The line names the reviewer beside the combination with the model's own figure and cost, says so where only the
// worker's family is left, and offers nothing where no model may check the work.
func TestInferPickerReviewerShowsItsOwnFigure(t *testing.T) {
	const combination = "worker-high+mentor:coach-high"
	selected := testHarnessReviewModel("judge", "family", InferCatalogKindTee)
	tag := PickerTag{Task: PickerFiles, Combination: selected.Name, Display: "Best 1.4x", Projected: true}
	view := inferPickerReviewerOf(combination, true, &harnessReviewPick{selection: selected}, tag, 150_000_000)
	if view.Combination != combination || !view.Unattended || view.Model != selected.Name || view.SameFamily || view.Tag == nil || view.Tag.Combination != selected.Name ||
		view.Text != "Independent review: off · "+selected.Name+", another family" || view.Figure != "Best 1.4x" || view.Cost != "Up to $0.15 a check" {
		t.Fatalf("another family: %+v", view)
	}
	view = inferPickerReviewerOf(combination, false, &harnessReviewPick{selection: selected, sameFamily: true}, PickerTag{Status: "No tag yet"}, 0)
	if !view.SameFamily || view.Unattended || view.Text != "Independent review: off · "+selected.Name+", same family as the worker" || view.Figure != "No tag yet" || view.Cost != "No charge a check" {
		t.Fatalf("the worker's family: %+v", view)
	}
	view = inferPickerReviewerOf(combination, true, nil, PickerTag{}, 0)
	if view.Model != "" || view.Tag != nil || view.Figure != "" || view.Cost != "" || view.Text != "Independent review: off · no model here can check this work" {
		t.Fatalf("none: %+v", view)
	}
	// chat has no delivery to check, and an empty picker nothing to check it for
	for _, picker := range []*InferPicker{nil, {Task: PickerChat, Pick: "worker"}, {Task: PickerFiles}} {
		if (&Sidecar{}).pickerReviewer(t.Context(), picker) != nil {
			t.Fatalf("a reviewer beside %+v", picker)
		}
	}
}
