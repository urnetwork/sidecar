//go:build !ios_extension && !sidecar_http && !js

// The programs' kinds as an app draws them (QD-1675, owner decision 1161): each value of a share, a schedule and a
// finish has a line with an id, what an approval adds to the one before is read out of its English lines, and a body
// whose lines do not match keeps them.

package sidecar

import (
	"crypto/sha256"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A schedule that differs from testStandingApproval in all an approval can widen, with every word a schedule has.
func testWidenedApproval() (*ProgramStandingApproval, *ProgramStandingApproval) {
	approved, proposed := testStandingApproval(), testStandingApproval()
	approved.Schedule.Trigger, approved.Schedule.Zone = "every 6h due in 90m", "America/New_York"
	approved.Schedule.RunnerSidecarId, approved.Schedule.RunnerName = testConfigId("earlier runner"), "Laptop (old)"
	approved.Schedule.ManifestSha256 = ProgramSha256(sha256.Sum256([]byte("earlier manifest")))
	approved.Schedule.CatchUpMinutes, approved.Schedule.PauseLimitMinutes = 10, 60
	approved.RunBudget.Amount, approved.MonthBudget.Amount = 1_250_000_000, 12_000_000_000
	approved.Tools, approved.Scope = []string{"fetch"}, ProgramStandingScope{}
	approved.Agents = approved.Agents[:1]
	proposed.Schedule.Trigger, proposed.Schedule.CheapestBy = "weekly mon,sat,sun 07:00 due 09:30", true
	proposed.Agents[0].Reviewer = ProgramStandingReviewer{Choice: "auto", Model: "example/model-r", Label: "A2", WorstCaseNanoUsd: 100_000_000, SameFamily: true}
	proposed.Agents[1].Reviewer = ProgramStandingReviewer{Choice: "none"}
	proposed.Scope.FinishThreads = []ProgramStandingFinish{
		{Repository: "app", Branch: "digest", Target: "main", Remote: "origin", Destination: "git.example/app", Practice: ThreadFinishPull},
		{Repository: "site", Branch: "digest", Target: "main", Remote: "origin", Destination: "git.example/site", Practice: ThreadFinishMerge},
	}
	proposed.Scope.GitRepositories = []string{"git.example/app"}
	proposed.Widens = ProgramStandingWidens(approved, proposed)
	return approved, proposed
}

// A schedule that installs a template, or changes how one drafts.
func testTemplateApproval(edit func(approval *ProgramStandingApproval)) *ProgramStandingApproval {
	approval := testStandingApproval()
	approval.Tools, approval.Scope, approval.Schedule.Trigger = []string{}, ProgramStandingScope{}, "daily 07:00"
	approval.Template = &ProgramTemplateApproval{Id: "evals", Version: "1.2", Sha256: ProgramSha256(sha256.Sum256([]byte("template"))),
		PreviewSha256: ProgramSha256(sha256.Sum256([]byte("preview"))), Repository: "app", Prefix: "ur/evals/", Files: []string{"evals/a.yml", "evals/b.yml"}}
	edit(approval)
	return approval
}

// The approval of an installed suite whose drafts were changed once, after edit, as asked over the one before.
func testDraftedApproval(edit func(approval *ProgramStandingApproval)) *ProgramStandingApproval {
	drafted := func(approval *ProgramStandingApproval) {
		approval.Template.DraftChange, approval.Template.Files = true, nil
	}
	approval := testTemplateApproval(func(approval *ProgramStandingApproval) {
		drafted(approval)
		edit(approval)
	})
	approval.Widens = ProgramStandingWidens(testTemplateApproval(drafted), approval)
	return approval
}

// Actions of the programs' kinds that hold between them every id and word their lines have.
func testApprovalProgramForms(t *testing.T) map[string]*StoredCanonicalAction {
	t.Helper()
	_, widened := testWidenedApproval()
	first := testStandingApproval()
	first.Schedule.Trigger = "once 2026-12-31 07:00"
	first.Agents[0].Label = "AP"
	first.Agents[0].Reviewer = ProgramStandingReviewer{Choice: "named", Model: "local-model", Label: "local", WorstCaseNanoUsd: 0}
	first.Schedule.ScheduleId = testConfigId("another schedule")
	first.Widens = ProgramStandingWidens(testStandingApproval(), first)
	// every weekday, back from the deadline's price, and from an hourly schedule to one hour more
	was, days := testStandingApproval(), testStandingApproval()
	was.Schedule.Trigger, was.Schedule.CheapestBy = "daily 06:00 due 07:00", true
	days.Schedule.Trigger = "every 2h"
	days.Widens = ProgramStandingWidens(was, days)
	onTime := testStandingApproval()
	onTime.Schedule.Trigger, onTime.Schedule.CheapestBy = "weekly tue,wed,thu,fri 07:00 due 08:00", true
	was = testStandingApproval()
	was.Schedule.Trigger = onTime.Schedule.Trigger
	onTime.Widens = append(ProgramStandingWidens(was, onTime), "something a later build says")
	whole := testShareApproval()
	whole.Piece, whole.Goal, whole.History, whole.Description, whole.Audience = ProgramSharePieceWhole, "", false, "", ProgramShareAudienceAnyone
	whole.Counts = []*ProgramShareCount{{Category: "a later category", Count: 5}}
	for _, form := range approvalShareCounts {
		whole.Counts = append(whole.Counts, &ProgramShareCount{Category: form.category, Count: 2})
	}
	slices.SortFunc(whole.Counts, func(a *ProgramShareCount, b *ProgramShareCount) int { return strings.Compare(a.Category, b.Category) })
	step, next := testingThreadFinishStep(), testingThreadFinishStep()
	next.Thread, next.Version, next.Run, next.Branch, next.After = strings.Repeat("4", 32), strings.Repeat("5", 32), strings.Repeat("6", 32), "follow", step.Thread
	next.Conflict = false
	pull := testingThreadFinishStep()
	pull.Practice, pull.Update, pull.Conflict, pull.Commit, pull.Content = ThreadFinishPull, false, false, nil, ""
	forms := map[string]*StoredCanonicalAction{}
	for name, build := range map[string]func() (*StoredCanonicalAction, error){
		"schedule_widened": func() (*StoredCanonicalAction, error) { return NewProgramScheduleAction(widened, nil) },
		"schedule_first":   func() (*StoredCanonicalAction, error) { return NewProgramScheduleAction(first, nil) },
		"schedule_hourly":  func() (*StoredCanonicalAction, error) { return NewProgramScheduleAction(days, nil) },
		"schedule_cheap":   func() (*StoredCanonicalAction, error) { return NewProgramScheduleAction(onTime, nil) },
		"template_install": func() (*StoredCanonicalAction, error) {
			return NewProgramScheduleAction(testTemplateApproval(func(approval *ProgramStandingApproval) {
				approval.Template.Drafts = &ProgramTemplateDraftQuote{Model: "example-frontier", Label: "A1", ExtraNanoUsd: 500_000_000}
			}), nil)
		},
		"template_update": func() (*StoredCanonicalAction, error) {
			return NewProgramScheduleAction(testTemplateApproval(func(approval *ProgramStandingApproval) { approval.Template.Update = true }), nil)
		},
		"template_drafts": func() (*StoredCanonicalAction, error) {
			return NewProgramScheduleAction(testDraftedApproval(func(approval *ProgramStandingApproval) {
				approval.Schedule.ManifestSha256 = sha256.Sum256([]byte("other drafts"))
			}), nil)
		},
		"template_time": func() (*StoredCanonicalAction, error) {
			return NewProgramScheduleAction(testDraftedApproval(func(approval *ProgramStandingApproval) { approval.Schedule.Trigger = "daily 09:00" }), nil)
		},
		"share_whole": func() (*StoredCanonicalAction, error) { return NewProgramShareAction(whole, nil) },
		"finish_two": func() (*StoredCanonicalAction, error) {
			return NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{step, next}})
		},
		"finish_always": func() (*StoredCanonicalAction, error) {
			return NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{pull}, Always: true})
		},
	} {
		stored, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		forms[name] = stored
	}
	return forms
}

// The lines of one of the programs' actions, those for support left out.
func testApprovalProgramLines(t *testing.T, stored *StoredCanonicalAction) []string {
	t.Helper()
	return slices.DeleteFunc(testApprovalLinesOfCompute(t, stored), func(line string) bool { return strings.Contains(line, " support |") })
}

// Kind 28: how much is shared, what that holds with each count, and who sees what; hashes and the program's id for
// support alone.
func TestApprovalLinesShare(t *testing.T) {
	stored, err := NewProgramShareAction(testShareApproval(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"program | content Morning digest", "shares | word program_part", "goal | content Summarize the inbox", "history | word yes",
		"description | content A digest\nof the morning", "holds_agents | count 2", "holds_messages | count 14", "secrets_removed | count 3",
		"audience | word network_members", "link_shows | word share_preview", "url | content https://xn--bcher-kva.example/abcd2345"}
	if got := testApprovalProgramLines(t, stored); !slices.Equal(got, want) {
		t.Errorf("a share:\n%s", strings.Join(got, "\n"))
	}
	share := testShareApproval()
	support := []string{"(share.program) support | code " + share.ProgramId.String(), "(share.manifest_sha256) support | code " + share.ManifestSha256.String(),
		"(share.agentx_sha256) support | code " + share.AgentxSha256.String()}
	if got := testApprovalLinesOfCompute(t, stored); !slices.Equal(got[len(got)-len(support):], support) {
		t.Errorf("a share for support:\n%s", strings.Join(got, "\n"))
	}
	got := testApprovalProgramLines(t, testApprovalProgramForms(t)["share_whole"])
	for _, line := range []string{"shares | word program_whole", "history | word no", "description | word none", "audience | word any_account",
		"holds_other | content a later category 5", "left_out_private | count 2", "takes_mails | count 2"} {
		if !slices.Contains(got, line) {
			t.Errorf("a whole share does not say %q:\n%s", line, strings.Join(got, "\n"))
		}
	}
}

// Kind 29: when, where and with what a program runs, what each agent's model can be read by, how far it may reach, and
// what it may spend.
func TestApprovalLinesSchedule(t *testing.T) {
	approval := testStandingApproval()
	stored, err := NewProgramScheduleAction(approval, nil)
	if err != nil {
		t.Fatal(err)
	}
	reach := []string{"tools | content calendar.write | content fetch | content mail.send",
		"may_mail | content ops@example.com | content team@xn--bcher-kva.example", "may_mail_domains | content example.org",
		"may_write_calendars | content Team", "may_call | content Tracker (GET POST)", "may_fetch | content status.example.com",
		"run_budget | amount 2000000000USD", "month_budget | amount 40000000000USD"}
	want := slices.Concat([]string{"program | content Morning digest",
		"runs_at | word monday | word tuesday | word wednesday | word thursday | word friday | content 07:00", "time_zone | content Europe/Lisbon",
		"runs_on | content Laptop", "catch_up | count 30", "pause_limit | count 1440", "agent 1 | content entry",
		"model 1 | content example/model-a | word in_tee", "agent 2 | content helper", "model 2 | content other/model-b | word not_in_tee"}, reach)
	if got := testApprovalProgramLines(t, stored); !slices.Equal(got, want) {
		t.Errorf("a schedule:\n%s", strings.Join(got, "\n"))
	}
	// where this device has the disclosure, its text is a line too
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored),
		Disclosures: testApprovalDisclosureLines{"inference:other": "Other keeps what it is sent for 30 days."}})
	last := render.Lines[len(render.Lines)-1]
	if got := testApprovalLineText(last); got != "disclosure | content inference:other version 3: Other keeps what it is sent for 30 days." {
		t.Errorf("the disclosure's line: %s", got)
	}
	got := testApprovalProgramLines(t, testApprovalProgramForms(t)["template_install"])
	want = []string{"program | content Morning digest", "template | content evals 1.2", "effect | word template_install", "repository | content app",
		"practice | word own_pulls", "branch_prefix | content ur/evals/", "first_run | word in_enclave", "template_files | content evals/a.yml | content evals/b.yml",
		"drafts_model | content example-frontier | word in_tee", "drafts_cost | amount 500000000USD", "runs_at | word every_day | content 07:00"}
	if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Errorf("a template's install:\n%s", strings.Join(got, "\n"))
	}
	for _, line := range []string{"tools | word none", "may_mail | word none", "may_fetch | word none"} {
		if !slices.Contains(got, line) {
			t.Errorf("a template's install does not say %q", line)
		}
	}
}

// What an approval adds to the one before is read out of its English lines whole: each reach by its name, each setting
// beside what it was. A line this build does not read, or whose new value is not the body's, stays as it is.
func TestApprovalLinesWidens(t *testing.T) {
	approved, proposed := testWidenedApproval()
	stored, err := NewProgramScheduleAction(proposed, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"program | content Morning digest", "program_changed | word yes",
		"new_access | content calendar.write | content mail.send | content ops@example.com | content team@xn--bcher-kva.example | content example.org | " +
			"content Team | content Tracker (GET) | content Tracker (POST) | content app digest | content site digest | content status.example.com | content git.example/app",
		"new_agents | content entry | content helper", "runs_at | word monday | word saturday | word sunday | content 07:00", "was | content 6 h",
		"time_zone | content Europe/Lisbon", "was | content America/New_York", "runs_on | content Laptop", "was | content Laptop (old)",
		"due_after | count 150", "was | count 90", "timing | word cheapest_by", "was | word on_time", "catch_up | count 30", "was | count 10",
		"pause_limit | count 1440", "was | count 60"}
	got := testApprovalProgramLines(t, stored)
	if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Errorf("a wider schedule:\n%s", strings.Join(got, "\n"))
	}
	for _, line := range []string{"model 1 | content example/model-a | word in_tee", "reviewer 1 | content example/model-r | word in_tee_holder | word chosen_for_you | word same_family",
		"review_cost_most 1 | amount 100000000USD", "review_hold 1 | amount 200000000USD", "reviewer 2 | word off",
		"may_finish 1 | content digest", "practice 1 | word pull_updated", "practice 2 | word merge_push", "may_use_git | content git.example/app | word push_asks",
		"was | amount 1250000000USD", "was | amount 12000000000USD"} {
		if !slices.Contains(got, line) {
			t.Errorf("a wider schedule does not say %q:\n%s", line, strings.Join(got, "\n"))
		}
	}
	// the requester's own words are read only where they say what the body holds
	budget := "budget " + approvalComputeUsd(proposed.RunBudget.Amount) + " a run, from "
	for _, line := range []string{"tool shell", "mail to other@example.com", "budget $9.00 a run, from $1.25", budget + "$1.2", budget + "$1.25 or so", budget + "$",
		"catch-up window 30 minutes, from 010", "runner Laptop (" + proposed.Schedule.RunnerSidecarId.String() + "), from Laptop",
		"runs " + proposed.Schedule.Trigger + " in time zone Europe/Lisbon, from whenever in Europe/Lisbon", "run On time instead of Cheapest by",
		"the program's manifest SHA-256 " + proposed.Schedule.ManifestSha256.String() + ", from before"} {
		proposed.Widens = []string{line}
		lines := []string{}
		for _, said := range proposed.pageLines() {
			lines = append(lines, testApprovalLineText(said))
		}
		if !slices.Contains(lines, "widens | content "+line) || slices.ContainsFunc(lines, func(said string) bool {
			return strings.HasPrefix(said, "was") || strings.HasPrefix(said, "new_") || strings.HasPrefix(said, "program_changed") || strings.HasPrefix(said, "(was")
		}) {
			t.Errorf("%q reads as\n%s", line, strings.Join(lines, "\n"))
		}
	}
	// nothing an earlier approval can lack is left unread
	for _, pair := range [][2]*ProgramStandingApproval{{approved, proposed}, {proposed, approved}} {
		pair[1].Widens = ProgramStandingWidens(pair[0], pair[1])
		if len(pair[1].Widens) == 0 || slices.ContainsFunc(pair[1].pageLines(), func(line *ApprovalLine) bool { return line.Id == ApprovalLineWidens }) {
			t.Errorf("of %q a line is not read", pair[1].Widens)
		}
	}
}

// A suite whose drafts were changed once keeps that mark. Its card says that only the drafts change, and that the schedule
// stays, where that is so. Asked for another time, for another time with other drafts, or to be turned on again, it says
// what the runs may do in the repository, and in no form that anything is installed.
func TestApprovalLinesOfASuiteWhoseDraftsWereChanged(t *testing.T) {
	time := func(approval *ProgramStandingApproval) { approval.Schedule.Trigger = "daily 09:00" }
	drafts := func(approval *ProgramStandingApproval) {
		approval.Schedule.ManifestSha256 = sha256.Sum256([]byte("other drafts"))
	}
	on := testDraftedApproval(func(*ProgramStandingApproval) {})
	for label, step := range map[string]struct {
		approval    *ProgramStandingApproval
		draftsAlone bool
	}{
		"other drafts": {approval: testDraftedApproval(drafts), draftsAlone: true},
		"another time": {approval: testDraftedApproval(time)},
		"another time and other drafts": {approval: testDraftedApproval(func(approval *ProgramStandingApproval) {
			drafts(approval)
			time(approval)
		})},
		"turned on again": {approval: on},
	} {
		stored, err := NewProgramScheduleAction(step.approval, nil)
		if err != nil {
			t.Fatal(label, err)
		}
		said, english := testApprovalProgramLines(t, stored), strings.Join(step.approval.Lines(), "\n")
		for line, want := range map[string]bool{
			"effect | word draft_settings": step.draftsAlone, "practice | word own_pulls": !step.draftsAlone, "branch_prefix | content ur/evals/": !step.draftsAlone,
			"effect | word template_install": false, "first_run | word in_enclave": false, "drafts_model | word off": true,
		} {
			if slices.Contains(said, line) != want {
				t.Errorf("%s: the card says %q: %t\n%s", label, line, !want, strings.Join(said, "\n"))
			}
		}
		for line, want := range map[string]bool{
			"Change eval drafts for": step.draftsAlone, "Keep this schedule": step.draftsAlone, "own pull requests under ur/evals/ only": !step.draftsAlone,
			"No installation": true, "Install template": false, "First run": false, "Drafts off": true,
		} {
			if strings.Contains(english, line) != want {
				t.Errorf("%s: the English card says %q: %t\n%s", label, line, !want, english)
			}
		}
	}
}

// Kind 32: each piece of work with where it goes, how, what comes first, its checks and every command.
func TestApprovalLinesFinish(t *testing.T) {
	forms := testApprovalProgramForms(t)
	step := testingThreadFinishStep()
	commands := "commands 1"
	for _, command := range step.Commands() {
		quoted := []string{}
		for _, word := range command {
			quoted = append(quoted, strconv.Quote(word))
		}
		commands += " | content [" + strings.Join(quoted, ",") + "]"
	}
	want := []string{"repository 1 | content app", "branch 1 | content feature", "practice 1 | word merge_push", "target_branch 1 | content main",
		"destination 1 | content git.example/app", "remote 1 | content origin", "runs_on 1 | content Claude Code on dana-laptop", "session 1 | content attached-1",
		"commit_files 1 | content src/new file.go", "does_first 1 | word update_first | word conflict", "checks 1 | content go test ./...", commands,
		"repository 2 | content app", "branch 2 | content follow"}
	got := testApprovalProgramLines(t, forms["finish_two"])
	if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Errorf("two pieces of work:\n%s", strings.Join(got, "\n"))
	}
	if !slices.Contains(got, "after_merge 2 | content feature") || !slices.Contains(got, "does_first 2 | word update_first") {
		t.Errorf("the second piece of work:\n%s", strings.Join(got, "\n"))
	}
	got = testApprovalProgramLines(t, forms["finish_always"])
	for _, line := range []string{"applies_to | word all_work", "practice | word pull_opened", "commit_files | word none", "does_first | word nothing_first"} {
		if !slices.Contains(got, line) {
			t.Errorf("a standing finish does not say %q:\n%s", line, strings.Join(got, "\n"))
		}
	}
	plan := &ThreadFinishPlan{Items: []ThreadFinishStep{step}}
	tips := 0
	for _, line := range plan.pageLines() {
		if line.Support && line.Values[0].Text == step.Tip || line.Support && line.Values[0].Text == step.Base {
			tips += 1
		}
	}
	if tips != 2 {
		t.Errorf("%d of the 2 commits stand for support", tips)
	}
}

// A body whose English lines are not its own keeps them, beside the reason Approve is missing, and a title the body
// does not make keeps its line.
func TestApprovalLinesOfAnotherBody(t *testing.T) {
	stored, err := NewProgramShareAction(testShareApproval(), nil)
	if err != nil {
		t.Fatal(err)
	}
	render := func(edit func(device *protocol.DeviceActionFields)) *ApprovalRender {
		action := proto.Clone(stored.Action).(*protocol.CanonicalAction)
		edit(action.DeviceAction)
		edited, err := NewCanonicalAction(action)
		if err != nil {
			t.Fatal(err)
		}
		return RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, edited)})
	}
	has := func(render *ApprovalRender, text string) bool {
		return slices.ContainsFunc(render.Page().Lines, func(line *ApprovalLine) bool { return !line.Support && strings.Contains(line.Text(), text) })
	}
	page := render(func(device *protocol.DeviceActionFields) { device.Lines[1] = "Shares nothing" })
	if !has(page, "Shares nothing") || page.Whole() || len(page.Page().Reasons) == 0 {
		t.Error("the lines of another body are gone from the page, or it can be approved")
	}
	if page = render(func(device *protocol.DeviceActionFields) { device.Title = "Read one file" }); !has(page, "Read one file") {
		t.Error("a title the body does not make is gone from the page")
	}
	if page = render(func(device *protocol.DeviceActionFields) {}); has(page, "Shares the part") || !page.Whole() {
		t.Error("the page still holds the English lines, or the request does not render whole")
	}
}

// The three kinds are drawn without the English block.
func TestApprovalProgramsWorded(t *testing.T) {
	for name, stored := range testApprovalProgramForms(t) {
		request := testDeviceActionRequest(t, stored)
		render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request,
			Disclosures: testApprovalDisclosureLines{"inference:other": "Other keeps what it is sent for 30 days."}})
		if page := render.Page(); !page.Worded(nil) {
			t.Errorf("%s draws the English block too", name)
		}
	}
}
