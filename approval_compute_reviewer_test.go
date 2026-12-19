//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Reading and re-rendering a schedule must retain every part of its quote.
func TestHarnessReviewSchedule(t *testing.T) {
	legacy := testStandingApproval()
	before, err := legacy.Body(nil)
	if err != nil || bytes.Contains(before, []byte("reviewer")) {
		t.Fatalf("legacy %s %v", before, err)
	}
	card := testStandingApproval()
	reviewer := ProgramStandingReviewer{Choice: "auto", Model: "example-worker-high", Label: "A1", WorstCaseNanoUsd: 700000000, SameFamily: true}
	card.Agents[0].Reviewer = reviewer
	card.Agents[1].Reviewer = ProgramStandingReviewer{Choice: "none"}
	body, err := card.Body(nil)
	if err != nil || bytes.Equal(before, body) {
		t.Fatalf("no quote %s: %v", body, err)
	}
	checked, err := ParseProgramStandingBody(body, nil)
	if err != nil || checked.Agents[0].Reviewer != reviewer || !slices.Equal(card.Lines(), checked.Lines()) {
		t.Fatalf("quote lost %v", err)
	}
	lines := strings.Join(checked.Lines(), " ")
	for _, want := range []string{"Independent review: off", "example-worker-high", "Same family as the worker: no other is allowed here", "$1.40"} {
		if !strings.Contains(lines, want) {
			t.Fatalf("missing %q in %s", want, lines)
		}
	}
	named := reviewer
	named.Choice = "named"
	if line := named.line(); !strings.Contains(line, named.Model) || strings.Contains(line, "no other is allowed") {
		t.Fatalf("a personal selection claimed there were no alternatives: %s", line)
	}
	for _, bad := range []ProgramStandingReviewer{
		{Choice: "named", Model: "other-model-high", Label: "none"},
		{Choice: "auto", Model: "other-model-high", Label: "none", DisclosureId: "inference:other"},
		{Choice: "none", Model: "other-model-high"},
		{Choice: "auto", Model: "example-worker-high", Label: "A1", WorstCaseNanoUsd: 300000001},
		{Choice: "named", Model: "other-model-high", Label: "A2", DisclosureId: "inference:other", DisclosureVersion: 3},
	} {
		card.Agents[1].Reviewer = bad
		if _, err := card.Body(nil); !errors.Is(err, ErrProgramActionInvalid) {
			t.Fatalf("accepted %+v: %v", bad, err)
		}
	}
	card.Agents[1].Reviewer = ProgramStandingReviewer{Choice: "named", Model: "other-model-high", Label: "none", DisclosureId: "inference:other", DisclosureVersion: 3}
	if _, err := card.Body(nil); err != nil {
		t.Fatal(err)
	}
}
