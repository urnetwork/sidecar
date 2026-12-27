//go:build !ios_extension && !sidecar_http

// The independent reviewer shown under the picker's chosen combination (DESIGN-COMPUTE §49.13). It is a setting of its
// own: no combination id, rank or tag of a pair ever holds one, and naming it here turns nothing on.
package sidecar

import (
	"cmp"
	"context"
	"math"
)

// The reviewer Auto takes for one combination, with its own figure and its cost a check.
type InferPickerReviewer struct {
	// The row of the picker it was chosen for.
	Combination string `json:"combination"`
	// Whether the member's unattended runs have one. An agent the person starts has none until its card's switch.
	Unattended bool `json:"unattended"`
	// The model, empty where none here can check the combination's work.
	Model      string `json:"model,omitempty"`
	SameFamily bool   `json:"same_family,omitempty"`
	// The model's own figure for the task alone, projected or measured, never a pair's.
	Tag              *PickerTag `json:"tag,omitempty"`
	WorstCaseNanoUsd uint64     `json:"worst_case_nano_usd"`
	// What the picker shows: the setting and the model, the figure, the cost a check.
	Text   string `json:"text"`
	Figure string `json:"figure,omitempty"`
	Cost   string `json:"cost,omitempty"`
}

// The words for what Auto picked, or that it found none.
func inferPickerReviewerOf(combination string, unattended bool, pick *harnessReviewPick, tag PickerTag, worstCaseNanoUsd uint64) *InferPickerReviewer {
	view := &InferPickerReviewer{Combination: combination, Unattended: unattended, Text: "Independent review: off · no model here can check this work"}
	if pick == nil || pick.selection == nil {
		return view
	}
	family := "another family"
	if pick.sameFamily {
		family = "same family as the worker"
	}
	view.Model, view.SameFamily, view.WorstCaseNanoUsd = pick.selection.Name, pick.sameFamily, worstCaseNanoUsd
	view.Tag = &tag
	view.Text = "Independent review: off · " + view.Model + ", " + family
	view.Figure = cmp.Or(tag.Display, tag.Status)
	view.Cost = "Up to " + approvalComputeUsd(worstCaseNanoUsd) + " a check"
	if worstCaseNanoUsd == 0 {
		view.Cost = "No charge a check"
	}
	return view
}

// Reads the reviewer for the picker's pick, else for its first recommendation. Chat has none, and a member whose
// settings do not read sees no reviewer rather than a guess.
func (self *Sidecar) pickerReviewer(ctx context.Context, picker *InferPicker) *InferPickerReviewer {
	if picker == nil || picker.Task == PickerChat {
		return nil
	}
	chosen := picker.Entry(picker.Pick)
	if chosen == nil && len(picker.Recommendations) > 0 {
		chosen = picker.Entry(picker.Recommendations[0])
	}
	if chosen == nil || chosen.Worker == nil || chosen.WholeTask || chosen.Disabled != "" {
		return nil
	}
	settings, err := self.deliveryReviewSettings(ctx)
	if err != nil || settings == nil {
		return nil
	}
	harness, err := self.Harness()
	if err != nil {
		return nil
	}
	spec := &HarnessAgentSpec{Task: string(picker.Task), Model: chosen.Worker.Name}
	names := []string{chosen.Worker.Name}
	if chosen.Mentor != nil {
		if chosen.Role == "mentor" {
			spec.Mentor = chosen.Mentor.Name
		} else {
			// a backup can write the result, so the reviewer is chosen beside both
			names = append(names, chosen.Mentor.Name)
		}
	}
	unattended := settings.defaultChoice.Reviewer.On
	auto := &harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}
	pick, err := harness.selectDeliveryReviewer(ctx, spec, names, nil, auto, nil, false)
	if err != nil {
		return inferPickerReviewerOf(chosen.Id, unattended, nil, PickerTag{}, 0)
	}
	worst := uint64(0)
	if harnessRunBudgetBinds(pick.selection.Entry) {
		if harness.runBudgets == nil {
			return nil
		}
		held, ok := harness.runBudgets.WorstCase(pick.selection.Entry)
		if !ok || held > math.MaxUint64/2 {
			return nil
		}
		worst = held
	}
	tag := PickerTag{Task: picker.Task, Status: "No tag yet"}
	if table, err := self.pickerTable(); err == nil && table != nil {
		tag = table.Lookup(picker.Task, pick.selection.Name)
	}
	return inferPickerReviewerOf(chosen.Id, unattended, pick, tag, worst)
}
