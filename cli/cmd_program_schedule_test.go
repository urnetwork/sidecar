// Check the terminal review and the exact schedule arguments sent for approval.
package main

import (
	"strings"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Use explicit portable zones without consulting the host clock or a
// daemon. A malformed deadline, identity or budget is never filed.
func TestUrProgramScheduleDraft(t *testing.T) {
	runner := sidecar.NewId()
	options := docopt.Opts{"<trigger>": "weekly mon,thu 23:30 due 00:15", "--zone": "America/Chicago", "--runner": runner.String(),
		"--run-nano-usd": "1234567", "--month-nano-usd": "53000000"}
	draft, err := urProgramScheduleDraft(options)
	if err != nil || draft.Trigger != options["<trigger>"] || draft.Runner != runner.String() || draft.Zone != "America/Chicago" ||
		draft.RunBudgetNanoUsd != 1_234_567 || draft.MonthBudgetNanoUsd != 53_000_000 {
		t.Fatalf("draft = %+v, %v", draft, err)
	}
	for key, bad := range map[string]string{"<trigger>": "daily 10:00 due 10:00", "--zone": "Local", "--runner": "unknown", "--month-nano-usd": "-1"} {
		saved := options[key]
		options[key] = bad
		if _, err := urProgramScheduleDraft(options); err == nil {
			t.Errorf("accepted %s = %s", key, bad)
		}
		options[key] = saved
	}
}

// The terminal includes the disclosure, selected runner, outward scope
// and exact amounts. No handle may appear, and a different program fails.
func TestUrProgramScheduleTerminal(t *testing.T) {
	id, runner := sidecar.NewId(), sidecar.NewId()
	sheet := &sidecar.ProgramPageScheduleReview{ReviewId: "synthetic-review", Approval: &sidecar.ProgramStandingApproval{
		Format: 1, Schedule: sidecar.ProgramStandingSchedule{ProgramId: id, ProgramEntryId: sidecar.NewId(), ScheduleId: sidecar.NewId(), Name: "Morning mail",
			ManifestSha256: sidecar.ProgramSha256{1}, Trigger: "daily 07:00 due 07:30", Zone: "America/Chicago", RunnerName: "studio",
			RunnerSidecarId: runner, CatchUpMinutes: 360, PauseLimitMinutes: 1440},
		Agents: []*sidecar.ProgramStandingAgent{{Name: "helper", Model: "synthetic", Label: "none", DisclosureId: "provider", DisclosureVersion: 3}},
		Tools:  []string{"mail.send"}, Scope: sidecar.ProgramStandingScope{MailRecipients: []string{"a@example.test"}},
		RunBudget: sidecar.ProgramStandingBudget{Period: 3, Amount: 1_234_567}, MonthBudget: sidecar.ProgramStandingBudget{Period: 2, Amount: 53_000_000},
	}}
	text, err := urProgramScheduleText(id, sheet)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"Morning mail", "due 07:30", "30 minutes", "America/Chicago", runner.String(), "studio", "provider version 3",
		"a@example.test", "1234567", "53000000", "untrusted input"} {
		if !strings.Contains(text, part) {
			t.Errorf("missing %q in %q", part, text)
		}
	}
	if strings.Contains(text, sheet.ReviewId) {
		t.Fatal("printed a review handle")
	}
	if _, err := urProgramScheduleText(sidecar.NewId(), sheet); err == nil {
		t.Fatal("accepted a different program's review")
	}
}
