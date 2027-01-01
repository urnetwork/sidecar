//go:build !ios_extension && !sidecar_http

// Exercise the owner's T14 settings route against the durable version,
// real approval bytes, selected schedule and the original first receipt.
package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// An actual installation on the test runner. The next approval has its
// own identity and may remain pending across retries and restarts.
func templateDraftsInstalled(t *testing.T) (*testStandingWorld, *sidecar.ProgramStanding, *templateFixture, *sidecar.ProgramTemplateRequest) {
	t.Helper()
	ctx := t.Context()
	world, standing, host, request := templateService(t)
	sidecar.TemplateReviewersForTest(standing, nil, &sidecar.ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1", WorstCaseNanoUsd: 5})
	request.Template = "evals"
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	version, err := world.store.Get(ctx, installed.Program)
	if err != nil {
		t.Fatal(err)
	}
	entry := host.entry
	host.snapshot.Installed = func(ctx context.Context, program, schedule sidecar.Id, release string) (*sidecar.ProgramTemplateResult, error) {
		if program != installed.Program || schedule != installed.Schedule || release != preview.Sha256 {
			t.Fatal("receipt rebound")
		}
		result, ok := host.receipts[entry]
		if !ok {
			return nil, nil
		}
		return &result, ctx.Err()
	}
	host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		return sidecar.ProgramTemplateDraftQuote{Model: model, Label: "none", DisclosureId: "inference:example", DisclosureVersion: 3, ExtraNanoUsd: 7}, nil
	}
	host.decisions = map[sidecar.Id][]byte{world.gate.approvalId: bytes.Clone(world.gate.presented[0])}
	world.gate.approvalId = sidecar.NewId()
	world.gate.approved = false
	return world, standing, host, &sidecar.ProgramTemplateRequest{
		Template: "evals", DraftChange: true, ProgramId: &installed.Program, EntryId: &version.EntryId, DraftModel: "none-model",
	}
}

// An eligible tap replaces the definition once. The pending decision,
// later acknowledgment and a restart cannot grant another installation.
func TestProgramTemplateDraftChange(t *testing.T) {
	world, standing, host, request := templateDraftsInstalled(t)
	ctx := t.Context()
	before, err := world.store.Get(ctx, *request.ProgramId)
	if err != nil {
		t.Fatal(err)
	}
	checks := host.checks
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil || !preview.CanInstall || !preview.DraftChange || preview.Drafts == nil || preview.Drafts.ExtraNanoUsd != 7 ||
		len(preview.Files) != 0 || len(preview.Checks) != 0 || preview.Prefix != "" || preview.ScheduleEntryId == nil || *preview.ScheduleEntryId != host.entry {
		t.Fatal("settings preview", err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	if _, err := standing.InstallTemplate(ctx, request, false); err == nil {
		t.Fatal("unconfirmed")
	}
	pending, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || pending.Pending != world.gate.approvalId.String() || !pending.DraftChange || pending.Branch != "" ||
		pending.Schedule != *preview.ScheduleId || len(world.gate.presented) != 2 {
		t.Fatal("settings approval", err)
	}
	card, err := sidecar.ParseProgramScheduleAction(world.gate.presented[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Join(card.Lines(), " ")
	if card.Template == nil || !card.Template.DraftChange || card.Template.Drafts == nil || card.Template.Files != nil || card.Template.Update ||
		strings.Contains(lines, "First run") || !strings.Contains(lines, "No installation") || !strings.Contains(lines, "inference:example version 3") {
		t.Fatal("wrong authority")
	}
	card.Template.Files = []string{"extra"}
	if _, err := sidecar.NewProgramScheduleAction(card, nil); err == nil {
		t.Fatal("file authority added")
	}
	card.Template.Files = nil
	card.Template.Update = true
	if _, err := sidecar.NewProgramScheduleAction(card, nil); err == nil {
		t.Fatal("upgrade authority added")
	}
	after, err := world.store.Get(ctx, pending.Program)
	if err != nil || after.Source != sidecar.RecordSourceApprover || after.Replaces == nil || *after.Replaces != before.EntryId ||
		after.Program.Template.Selection.DraftModel != "none-model" || !after.Program.Template.Selection.DraftChange ||
		!reflect.DeepEqual(after.Program.Template.Selection.Files, before.Program.Template.Selection.Files) {
		t.Fatal("changed more than the drafts", err)
	}
	if _, err := standing.ResumeTemplate(ctx, pending.Schedule, host.entry); err == nil {
		t.Fatal("restarted old installation")
	}
	world.gate.approved = true
	if _, err := standing.InstallTemplate(ctx, request, true); err == nil {
		t.Fatal("retried without pending identity")
	}
	wrong := sidecar.NewId()
	request.Pending = &wrong
	if _, err := standing.InstallTemplate(ctx, request, true); err == nil {
		t.Fatal("wrong pending approval")
	}
	if len(world.schedules(pending.Schedule)) != 1 {
		t.Fatal("unapproved edit ran")
	}
	id := world.gate.approvalId
	request.Pending = &id
	result, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || result.Pending != "" || !result.DraftChange || result.Schedule != pending.Schedule || result.Branch != "" ||
		!bytes.Equal(world.gate.presented[1], world.gate.presented[len(world.gate.presented)-1]) {
		t.Fatal("fresh approval", err)
	}
	bodies := world.schedules(result.Schedule)
	if len(bodies) != 2 || !bytes.Equal(bodies[1].GetReplaces(), host.entry[:]) ||
		bodies[1].GetLastTimeMillis() != bodies[0].GetLastTimeMillis() || bodies[1].GetTrigger() != bodies[0].GetTrigger() || bodies[1].GetZone() != bodies[0].GetZone() {
		t.Fatal("reset schedule")
	}
	entries, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgramSchedule)
	var latest sidecar.Id
	for _, entry := range entries {
		body := &protocol.ProgramScheduleBody{}
		if proto.Unmarshal(entry.Body, body) == nil && bytes.Equal(body.GetApprovalId(), id[:]) {
			latest = entry.EntryId
		}
	}
	if latest == (sidecar.Id{}) {
		t.Fatal("no replacement")
	}
	if _, err := standing.ResumeTemplate(ctx, result.Schedule, latest); err == nil {
		t.Fatal("resumed a settings-only decision")
	}
	if _, err := standing.InstallTemplate(ctx, request, true); err == nil {
		t.Fatal("replayed a spent settings request")
	}
	// Turning drafts off removes the recipient even after the old
	// recipient's quote can no longer be read.
	host.decisions[id] = bytes.Clone(world.gate.presented[1])
	world.gate.approvalId = sidecar.NewId()
	host.snapshot.DraftQuote = nil
	request.DraftModel = ""
	request.Pending = nil
	request.EntryId = &after.EntryId
	request.PreviewSha256 = ""
	off, err := standing.PreviewTemplate(ctx, request)
	if err != nil || !off.CanInstall || off.Drafts != nil {
		t.Fatal("review off", err)
	}
	request.PreviewSha256 = off.PreviewSha256
	result, err = standing.InstallTemplate(ctx, request, true)
	if err != nil || !result.DraftChange || result.Branch != "" || host.opens != 1 || host.deliveries != 1 || host.checks != checks {
		t.Fatal("extra launch", err)
	}
	disabled, err := sidecar.ParseProgramScheduleAction(world.gate.presented[len(world.gate.presented)-1], nil)
	if err != nil || disabled.Template.Drafts != nil || !strings.Contains(strings.Join(disabled.Lines(), " "), "Drafts off") {
		t.Fatal("off not disclosed", err)
	}
}

// A store that gives no answer to one read of an approved change says nothing of the change. Whichever read it is, the
// approval stays the person's, and the same request makes the change once the store answers. It was used up.
func TestProgramTemplateDraftChangeOutlivesASilentStore(t *testing.T) {
	uses := 0
	for at := 1; ; at++ {
		world, standing, _, request := templateDraftsInstalled(t)
		ctx := t.Context()
		preview, err := standing.PreviewTemplate(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		request.PreviewSha256 = preview.PreviewSha256
		if pending, err := standing.InstallTemplate(ctx, request, true); err != nil || pending.Pending == "" {
			t.Fatal("no approval asked", err)
		}
		id := world.gate.approvalId
		request.Pending = &id
		world.gate.approved = true
		presented := len(world.gate.presented)
		away := &testScheduleOvertaken{RecordStreams: world.device.tap.RecordStreams, err: &sidecar.EvsError{Status: http.StatusServiceUnavailable}, at: at}
		world.device.tap.RecordStreams = away
		_, err = standing.InstallTemplate(ctx, request, true)
		if away.count < at {
			if err != nil || uses == 0 {
				t.Fatalf("a change made %d reads, %d of them in the approval's use: %v", away.count, uses, err)
			}
			return
		}
		if err != nil {
			if presented < len(world.gate.presented) {
				uses++
			}
			if result, err := standing.InstallTemplate(ctx, request, true); err != nil || !result.DraftChange || result.Pending != "" {
				t.Errorf("with its store away at read %d the approved change was not made once it was back: %v", at, err)
			}
		}
		if versions := len(world.schedules(*preview.ScheduleId)); versions != 2 {
			t.Errorf("with its store away at read %d the schedule has %d versions", at, versions)
		}
	}
}

// The suite's runner, as another of the member's devices. The answer writes the schedule's next version, which change
// makes of the newest one in the vault.
func templateDraftsRunner(t *testing.T, world *testStandingWorld) func(change func(body *protocol.ProgramScheduleBody)) {
	t.Helper()
	runner := newTestStandingDevice(t, world.records, world.records.device(true))
	return func(change func(body *protocol.ProgramScheduleBody)) {
		t.Helper()
		ctx, reader := t.Context(), runner.record.Reader()
		if err := reader.Sync(ctx, world.records.vaultId); err != nil {
			t.Error(err)
			return
		}
		entries, _ := reader.EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgramSchedule)
		versions, replaced := map[sidecar.Id]*protocol.ProgramScheduleBody{}, []sidecar.Id{}
		for _, entry := range entries {
			body := &protocol.ProgramScheduleBody{}
			if err := proto.Unmarshal(entry.Body, body); err != nil {
				t.Error(err)
				return
			}
			versions[entry.EntryId] = body
			if prior := body.GetReplaces(); len(prior) != 0 {
				replaced = append(replaced, sidecar.Id(prior))
			}
		}
		for _, id := range replaced {
			delete(versions, id)
		}
		if len(versions) != 1 {
			t.Errorf("the schedule has %d newest versions", len(versions))
			return
		}
		for id, body := range versions {
			body.Replaces = id.Bytes()
			change(body)
			refs, err := runner.record.Writer().Append(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindProgramSchedule, Source: sidecar.RecordSourceObserved, NoSession: true, Body: body, LogId: &world.records.vaultId,
			})
			if err == nil {
				err = runner.record.Land(ctx, refs)
			}
			if err != nil {
				t.Error(err)
			}
		}
	}
}

// A run of the suite that begins and ends while the person is asked for a change of its drafts changes nothing of what
// they answer, whichever read of the vault it comes before: their one yes makes the change, after what the runner
// recorded. It was refused, and the change that nobody could approve any more was saved and held every later run.
func TestProgramTemplateDraftChangeStandsPastARun(t *testing.T) {
	reached := 0
	for at := 1; reached == at-1; at++ {
		world, standing, _, request := templateDraftsInstalled(t)
		ctx := t.Context()
		record := templateDraftsRunner(t, world)
		run, installed := sidecar.NewId(), len(world.gate.presented)
		listings := &testScheduleListings{RecordStreams: world.device.tap.RecordStreams}
		listings.between = func(listing int) {
			if listing != at {
				return
			}
			reached = at
			for _, outcome := range []string{sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted} {
				record(func(body *protocol.ProgramScheduleBody) {
					body.LastRunId, body.LastOutcome = run.Bytes(), outcome
					body.LastTimeMillis = world.records.clock.Now().UnixMilli()
				})
			}
		}
		world.device.tap.RecordStreams = listings
		preview, err := standing.PreviewTemplate(ctx, request)
		if err != nil {
			t.Errorf("a run before read %d kept the change from its review: %v", at, err)
			continue
		}
		request.PreviewSha256 = preview.PreviewSha256
		id := world.gate.approvalId
		if pending, err := standing.InstallTemplate(ctx, request, true); err != nil || pending.Pending != id.String() {
			t.Errorf("a run before read %d kept the change from being asked for: %+v, %v", at, pending, err)
			continue
		}
		request.Pending = &id
		world.gate.approved = true
		result, err := standing.InstallTemplate(ctx, request, true)
		world.device.tap.RecordStreams = listings.RecordStreams
		if err != nil || !result.DraftChange || result.Pending != "" {
			t.Errorf("a run before read %d refused the person's yes: %+v, %v", at, result, err)
			continue
		}
		for _, presented := range world.gate.presented[installed:] {
			if !bytes.Equal(presented, world.gate.presented[installed]) {
				t.Errorf("a run before read %d had the person asked for something else", at)
			}
		}
		bodies := world.schedules(*preview.ScheduleId)
		last, versions := bodies[len(bodies)-1], 2
		if reached == at {
			versions = 4
		}
		if len(bodies) != versions || !bytes.Equal(last.GetApprovalId(), id[:]) || last.GetState() != 1 ||
			reached == at && (!bytes.Equal(last.GetLastRunId(), run[:]) || last.GetLastOutcome() != sidecar.ProgramScheduleCompleted) {
			t.Errorf("with a run before read %d the schedule has %d versions and stands at %+v", at, len(bodies), last)
		}
		changed, err := world.store.Get(ctx, *request.ProgramId)
		if err != nil || changed.Replaces == nil || *changed.Replaces != *request.EntryId || changed.Program.Template.Selection.DraftModel != "none-model" {
			t.Errorf("with a run before read %d the program stands at %+v, %v", at, changed, err)
		}
	}
	if reached < 6 {
		t.Errorf("a change of the drafts made %d reads", reached)
	}
}

// What the schedule comes to while a saved change of the drafts waits for the person. A time that came due pauses it for
// want of just this approval, which ends that pause as an update's does. A run under way holds the yes, which stays the
// person's to use, until it ends. What the person took back, or a pause that an approval doesn't end, refuses it unused.
func TestProgramTemplateDraftChangeOnAScheduleThatMoved(t *testing.T) {
	const active, paused, off = 1, 2, 3
	run := sidecar.NewId()
	stopped := func(reason string) func(body *protocol.ProgramScheduleBody) {
		return func(body *protocol.ProgramScheduleBody) {
			body.State, body.LastRunId, body.LastOutcome, body.OffReason = paused, run.Bytes(), sidecar.ProgramScheduleStopped, reason
		}
	}
	for label, step := range map[string]struct {
		moved func(body *protocol.ProgramScheduleBody)
		// what lets the same yes be used after all
		then func(body *protocol.ProgramScheduleBody)
		made bool
	}{
		"paused for its approval": {moved: stopped(sidecar.ProgramScheduleReasonApproval), made: true},
		"running": {moved: func(body *protocol.ProgramScheduleBody) {
			body.LastRunId, body.LastOutcome = run.Bytes(), sidecar.ProgramScheduleRunning
		}, then: func(body *protocol.ProgramScheduleBody) { body.LastOutcome = sidecar.ProgramScheduleCompleted }},
		"paused for its budget": {moved: stopped(sidecar.ProgramScheduleReasonBudget)},
		"turned off":            {moved: func(body *protocol.ProgramScheduleBody) { body.State = off }},
		"narrowed":              {moved: func(body *protocol.ProgramScheduleBody) { body.NarrowedScopeJson = []byte("{}") }},
	} {
		world, standing, _, request := templateDraftsInstalled(t)
		ctx := t.Context()
		record := templateDraftsRunner(t, world)
		preview, err := standing.PreviewTemplate(ctx, request)
		if err != nil {
			t.Fatal(label, err)
		}
		request.PreviewSha256 = preview.PreviewSha256
		id := world.gate.approvalId
		if pending, err := standing.InstallTemplate(ctx, request, true); err != nil || pending.Pending != id.String() {
			t.Fatalf("%s: the change was not asked for: %+v, %v", label, pending, err)
		}
		record(step.moved)
		request.Pending = &id
		world.gate.approved = true
		asked := len(world.gate.presented)
		_, err = standing.InstallTemplate(ctx, request, true)
		if made := err == nil; made != step.made || !made && (!errors.Is(err, sidecar.ErrProgramStandingNotCovered) || len(world.gate.presented) != asked) {
			t.Errorf("%s: the yes came to %v, used %d times", label, err, len(world.gate.presented)-asked)
		}
		if step.then != nil {
			record(step.then)
			if _, err := standing.InstallTemplate(ctx, request, true); err != nil {
				t.Errorf("%s: once that was over the yes came to %v", label, err)
			}
		}
		bodies := world.schedules(*preview.ScheduleId)
		last := bodies[len(bodies)-1]
		if made := bytes.Equal(last.GetApprovalId(), id[:]); made != (step.made || step.then != nil) || made && (last.GetState() != active || !bytes.Equal(last.GetLastRunId(), run[:])) {
			t.Errorf("%s: the schedule stands at %+v", label, last)
		}
	}

	// before the change is asked for, a schedule paused for want of an approval waits for another one than this
	world, standing, _, request := templateDraftsInstalled(t)
	templateDraftsRunner(t, world)(stopped(sidecar.ProgramScheduleReasonApproval))
	if _, err := standing.PreviewTemplate(t.Context(), request); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
		t.Errorf("a paused suite's drafts were reviewed: %v", err)
	}
}

// A program's page as its person's app reads it, over the world's own schedule.
func templateDraftsPage(t *testing.T, world *testStandingWorld, standing *sidecar.ProgramStanding) func(program sidecar.Id) *sidecar.ProgramPage {
	t.Helper()
	schedules := sidecar.NewProgramSchedules(standing, world.records.clock, nil, func(ctx context.Context, id sidecar.Id) ([]byte, error) {
		if action := world.gate.decided[id]; action != nil {
			return bytes.Clone(action), nil
		}
		return nil, sidecar.ErrProgramStandingHistoryUnproved
	})
	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: world.store.List, Schedules: schedules.List, Tagged: func() bool { return false },
	}, sidecar.DefaultProgramSettings())
	if err != nil {
		t.Fatal(err)
	}
	return func(program sidecar.Id) *sidecar.ProgramPage {
		t.Helper()
		page, err := list.Show(t.Context(), program)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
}

// The person says no to a change of the drafts, or lets its time pass, or their app forgets that it asked. Nothing runs
// under it, and the page offers the drafts again, though the runner paused the schedule meanwhile. Whatever they choose
// then, the same model, another one or none, is measured against what they approved last, and their yes to it stands. A
// late yes to the earlier request changes nothing. No review was offered or allowed, and the suite never ran again.
func TestProgramTemplateDraftChangeAfterNoApproval(t *testing.T) {
	for label, end := range map[string]struct {
		refusal error
		due     bool
	}{
		"said no": {refusal: sidecar.ErrApprovalDenied, due: true}, "ran out": {refusal: sidecar.ErrApprovalExpired}, "forgotten": {},
	} {
		for _, models := range [][]string{
			{"none-model", "none-model"}, {"none-model", "example-model"}, {"none-model", ""}, {"none-model", "", ""}, {"none-model", "example-model", "none-model"},
		} {
			if err := templateDraftsAskedAgain(t, end.refusal, end.due, models); err != nil {
				t.Errorf("%s, choices %q: %v", label, models, err)
			}
		}
	}
}

// Asks for each of models in turn, all but the last of which end with refusal, and answers what went wrong. due has a
// time of the schedule come due after the first.
func templateDraftsAskedAgain(t *testing.T, refusal error, due bool, models []string) error {
	t.Helper()
	ctx := t.Context()
	world, standing, host, request := templateDraftsInstalled(t)
	program, installed := *request.ProgramId, world.gate.presented[0]
	quote := host.snapshot.DraftQuote
	host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		if model == "example-model" {
			return sidecar.ProgramTemplateDraftQuote{Model: model, Label: "A1", ExtraNanoUsd: 9}, nil
		}
		return quote(model)
	}
	page, record := templateDraftsPage(t, world, standing), templateDraftsRunner(t, world)
	approved, err := sidecar.ParseProgramScheduleAction(installed, nil)
	if err != nil {
		return err
	}
	var firstId sidecar.Id
	for id := range world.gate.decided {
		firstId = id
	}
	schedule := approved.Schedule.ScheduleId
	held := func() error {
		bodies := world.schedules(schedule)
		start, err := standing.Check(ctx, firstId, installed, bodies[len(bodies)-1])
		if err != nil || start.Verdict == sidecar.ProgramStandingProceed || !bytes.Equal(bodies[len(bodies)-1].GetApprovalId(), firstId[:]) {
			return fmt.Errorf("a run would start with %+v, %v", start, err)
		}
		return nil
	}
	asked := []*sidecar.ProgramTemplateRequest{}
	for i, model := range models {
		offer := page(program).TemplateDrafts
		if offer == nil {
			return fmt.Errorf("the page offers no review for choice %d", i)
		}
		if 0 < i && offer.DraftModel != models[i-1] {
			return fmt.Errorf("the page names the drafts' model %q for choice %d", offer.DraftModel, i)
		}
		request := &sidecar.ProgramTemplateRequest{Template: "evals", DraftChange: true, ProgramId: &offer.ProgramId, EntryId: &offer.EntryId, DraftModel: model}
		preview, err := standing.PreviewTemplate(ctx, request)
		if err != nil {
			return fmt.Errorf("the review of choice %d: %v", i, err)
		}
		if !preview.CanInstall || (preview.Drafts != nil) != (model != "") || *preview.PreviousEntryId != offer.EntryId ||
			preview.RunNanoUsd != approved.RunBudget.Amount || preview.MonthNanoUsd != approved.MonthBudget.Amount {
			return fmt.Errorf("the review of choice %d is %+v", i, preview)
		}
		id := sidecar.NewId()
		world.gate.approvalId, world.gate.approved, world.gate.refusal = id, false, nil
		request.PreviewSha256 = preview.PreviewSha256
		if pending, err := standing.InstallTemplate(ctx, request, true); err != nil || pending.Pending != id.String() {
			return fmt.Errorf("choice %d was not asked for: %+v, %v", i, pending, err)
		}
		if err := held(); err != nil {
			return fmt.Errorf("while choice %d waits %v", i, err)
		}
		request.Pending = &id
		asked = append(asked, request)
		if i == len(models)-1 {
			break
		}
		if world.gate.refusal = refusal; refusal != nil {
			if _, err := standing.InstallTemplate(ctx, request, true); !errors.Is(err, refusal) {
				return fmt.Errorf("choice %d, not approved, came to %v", i, err)
			}
		}
		if due && i == 0 {
			record(func(body *protocol.ProgramScheduleBody) {
				body.State, body.LastOutcome, body.OffReason = 2, sidecar.ProgramScheduleStopped, sidecar.ProgramScheduleReasonApproval
				body.LastRunId, body.LastTimeMillis = sidecar.NewId().Bytes(), world.records.clock.Now().UnixMilli()
			})
		}
		if err := held(); err != nil {
			return fmt.Errorf("after choice %d %v", i, err)
		}
	}

	world.gate.approved, world.gate.refusal = true, nil
	last, id := asked[len(asked)-1], world.gate.approvalId
	before, presented := world.schedules(schedule), len(world.gate.presented)
	for i, request := range asked[:len(asked)-1] {
		world.gate.approvalId = *request.Pending
		if _, err := standing.InstallTemplate(ctx, request, true); !errors.Is(err, sidecar.ErrProgramVersionConflict) || len(world.gate.presented) != presented {
			return fmt.Errorf("a late yes to choice %d came to %v", i, err)
		}
	}
	world.gate.approvalId = id
	result, err := standing.InstallTemplate(ctx, last, true)
	if err != nil || !result.DraftChange || result.Pending != "" || result.Schedule != schedule {
		return fmt.Errorf("the yes came to %+v, %v", result, err)
	}
	action, err := sidecar.ParseProgramScheduleAction(world.gate.presented[len(world.gate.presented)-1], nil)
	if err != nil {
		return err
	}
	if model := models[len(models)-1]; (action.Template.Drafts != nil) != (model != "") || model != "" && action.Template.Drafts.Model != model ||
		action.RunBudget != approved.RunBudget || action.MonthBudget != approved.MonthBudget || !reflect.DeepEqual(action.Scope, approved.Scope) ||
		!reflect.DeepEqual(action.Tools, approved.Tools) || action.Schedule.Trigger != approved.Schedule.Trigger || action.Schedule.RunnerSidecarId != approved.Schedule.RunnerSidecarId {
		return fmt.Errorf("the person was asked for %+v after %+v", action, approved)
	}
	bodies := world.schedules(schedule)
	body, prior := bodies[len(bodies)-1], before[len(before)-1]
	if len(bodies) != len(before)+1 || !bytes.Equal(body.GetApprovalId(), id[:]) || body.GetState() != 1 || body.GetLastTimeMillis() != prior.GetLastTimeMillis() ||
		!bytes.Equal(body.GetLastRunId(), prior.GetLastRunId()) {
		return fmt.Errorf("the schedule stands at %+v after %+v", body, prior)
	}
	current, err := world.store.Get(ctx, program)
	if err != nil || current.Program.Template.Selection.DraftModel != models[len(models)-1] {
		return fmt.Errorf("the program stands at %+v, %v", current, err)
	}
	start, err := standing.Check(ctx, id, world.gate.decided[id], body)
	if err != nil || start.Verdict != sidecar.ProgramStandingProceed || start.Version.EntryId != current.EntryId {
		return fmt.Errorf("the next run answers %+v, %v", start, err)
	}
	if offer := page(program).TemplateDrafts; offer == nil || offer.EntryId != current.EntryId {
		return fmt.Errorf("the page offers %+v once the change stands", offer)
	}
	return nil
}

// Saves what change makes of the suite's version after it, as a definition of its own.
func templateDraftsSaved(t *testing.T, world *testStandingWorld, version *sidecar.ProgramVersion, change func(selected *sidecar.ProgramTemplateSelection)) {
	t.Helper()
	program := *version.Program
	template, selected := *program.Template, *program.Template.Selection
	change(&selected)
	selected.Original, template.Selection, program.Template = "", &selected, &template
	digest := testStandingManifest(t, &program)
	selected.Original = digest.String()
	world.put(&program, &version.EntryId, sidecar.RecordSourceApprover)
}

// A change that nobody approved gives way to a new review of the drafts only on a schedule that still waits for just
// that, and only where the drafts are all that changed since what the person approved.
func TestProgramTemplateDraftChangeAfterNoApprovalRefusals(t *testing.T) {
	const paused, off = 2, 3
	run := sidecar.NewId()
	moved := func(change func(body *protocol.ProgramScheduleBody)) func(t *testing.T, world *testStandingWorld, version *sidecar.ProgramVersion) {
		return func(t *testing.T, world *testStandingWorld, version *sidecar.ProgramVersion) {
			templateDraftsRunner(t, world)(change)
		}
	}
	saved := func(change func(selected *sidecar.ProgramTemplateSelection)) func(t *testing.T, world *testStandingWorld, version *sidecar.ProgramVersion) {
		return func(t *testing.T, world *testStandingWorld, version *sidecar.ProgramVersion) {
			templateDraftsSaved(t, world, version, change)
		}
	}
	for label, step := range map[string]func(t *testing.T, world *testStandingWorld, version *sidecar.ProgramVersion){
		"running": moved(func(body *protocol.ProgramScheduleBody) {
			body.LastRunId, body.LastOutcome = run.Bytes(), sidecar.ProgramScheduleRunning
		}),
		"paused for its budget": moved(func(body *protocol.ProgramScheduleBody) {
			body.State, body.LastOutcome, body.OffReason = paused, sidecar.ProgramScheduleStopped, sidecar.ProgramScheduleReasonBudget
		}),
		"turned off":          moved(func(body *protocol.ProgramScheduleBody) { body.State = off }),
		"narrowed":            moved(func(body *protocol.ProgramScheduleBody) { body.NarrowedScopeJson = []byte("{}") }),
		"other files":         saved(func(selected *sidecar.ProgramTemplateSelection) { selected.Files = []string{"extra"} }),
		"no change of drafts": saved(func(selected *sidecar.ProgramTemplateSelection) { selected.DraftChange = false }),
		"another base":        saved(func(selected *sidecar.ProgramTemplateSelection) { selected.Base = "moved" }),
	} {
		world, standing, _, request := templateDraftsInstalled(t)
		ctx := t.Context()
		preview, err := standing.PreviewTemplate(ctx, request)
		if err != nil {
			t.Fatal(label, err)
		}
		request.PreviewSha256 = preview.PreviewSha256
		if _, err := standing.InstallTemplate(ctx, request, true); err != nil {
			t.Fatal(label, err)
		}
		version, err := world.store.Get(ctx, *request.ProgramId)
		if err != nil {
			t.Fatal(label, err)
		}
		step(t, world, version)
		if version, err = world.store.Get(ctx, *request.ProgramId); err != nil {
			t.Fatal(label, err)
		}
		again := &sidecar.ProgramTemplateRequest{Template: "evals", DraftChange: true, ProgramId: request.ProgramId, EntryId: &version.EntryId}
		if _, err := standing.PreviewTemplate(ctx, again); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
			t.Errorf("%s: the review of the drafts came to %v", label, err)
		}
	}
}

// A template installed on this device's own runner, whose person sets its schedule on the form.
type templateScheduleForm struct {
	*templatePersonalRun
	host  *templateFixture
	sheet *sidecar.ProgramSchedules
}

// Installs the template as its approval does, with the receipt that the runner's record keeps of it.
func newTemplateScheduleForm(t *testing.T, template string) *templateScheduleForm {
	t.Helper()
	form := &templateScheduleForm{}
	form.templatePersonalRun = newTemplatePersonalRunOf(t, true, func(standing *sidecar.ProgramStanding, host *templateFixture, request *sidecar.ProgramTemplateRequest) {
		sidecar.TemplateReviewersForTest(standing, nil, &sidecar.ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1", WorstCaseNanoUsd: 5})
		request.Template, form.host = template, host
	})
	form.host.decisions = form.world.gate.decided
	form.host.snapshot.Installed = func(ctx context.Context, program, schedule sidecar.Id, release string) (*sidecar.ProgramTemplateResult, error) {
		branch, err := sidecar.TemplateInstalledForTest(ctx, form.standing, program, schedule, release)
		if err != nil || branch == "" {
			return nil, err
		}
		return &sidecar.ProgramTemplateResult{Program: program, Schedule: schedule, Branch: branch}, nil
	}
	form.host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		if model == "example-model" {
			return sidecar.ProgramTemplateDraftQuote{Model: model, Label: "A1", ExtraNanoUsd: 9}, nil
		}
		return sidecar.ProgramTemplateDraftQuote{Model: model, Label: "none", DisclosureId: "inference:example", DisclosureVersion: 3, ExtraNanoUsd: 7}, nil
	}
	form.world.standing = form.standing
	form.sheet, _, _ = testScheduleSheetOf(form.world)
	return form
}

// The schedule's newest entry.
func (self *templateScheduleForm) last() *protocol.ProgramScheduleBody {
	entries := self.entries()
	return entries[len(entries)-1]
}

// Turns the schedule off.
func (self *templateScheduleForm) off(t *testing.T) error {
	t.Helper()
	off, err := self.sheet.Unschedule(t.Context(), self.program)
	if err != nil || off.ScheduleId != self.schedule {
		return fmt.Errorf("turned off %+v, %v", off, err)
	}
	if result, err := self.ask(t); !errors.Is(err, sidecar.ErrProgramTemplateNotInstalled) {
		return fmt.Errorf("a schedule that is off ran: %+v, %v", result, err)
	}
	return nil
}

// Sets trigger on the form and answers the card that the person said yes to. That yes is asked for anew, and nothing is
// written before it.
func (self *templateScheduleForm) set(t *testing.T, trigger string) (*sidecar.ProgramStandingApproval, error) {
	t.Helper()
	ctx, gate := t.Context(), self.world.gate
	id, before, asked := sidecar.NewId(), len(self.entries()), len(gate.presented)
	gate.approvalId, gate.approved = id, false
	review, err := self.sheet.ReviewOwn(ctx, self.program, &sidecar.ProgramPageScheduleRequest{Trigger: trigger, Zone: "America/Chicago",
		Runner: self.host.snapshot.RunnerId.String(), RunnerName: self.host.snapshot.Runner, RunBudgetNanoUsd: 1_000_000_000, MonthBudgetNanoUsd: 10_000_000_000})
	if err != nil {
		return nil, fmt.Errorf("the form's review: %w", err)
	}
	pending, err := self.sheet.Schedule(ctx, review.ReviewId)
	if err != nil {
		return nil, fmt.Errorf("saving the form: %w", err)
	}
	if pending.State != sidecar.ProgramPageStatePending || *pending.ApprovalId != id || len(self.entries()) != before || len(gate.presented) != asked+1 {
		return nil, fmt.Errorf("the form was saved with no new approval: %+v", pending)
	}
	gate.approved = true
	filed, err := self.sheet.Schedule(ctx, review.ReviewId)
	if err != nil || filed.State != sidecar.ProgramPageStateFiled {
		return nil, fmt.Errorf("the person's yes to the form came to %+v, %w", filed, err)
	}
	if *filed.ScheduleId != self.schedule {
		return nil, errors.New("the form gave the template another schedule than the one it was installed under")
	}
	if last := self.last(); len(self.entries()) != before+1 || last.GetState() != 1 || last.GetTrigger() != trigger || !bytes.Equal(last.GetApprovalId(), id[:]) {
		return nil, fmt.Errorf("the form left the schedule at %+v", last)
	}
	return sidecar.ParseProgramScheduleAction(gate.presented[len(gate.presented)-1], nil)
}

// Asks for a change of the drafts to model, "" for none, on the schedule as it stands, and makes it where approved.
func (self *templateScheduleForm) draft(t *testing.T, model string, approved bool) error {
	t.Helper()
	ctx, gate, before := t.Context(), self.world.gate, self.last()
	version, err := self.world.store.Get(ctx, self.program)
	if err != nil {
		return err
	}
	request := &sidecar.ProgramTemplateRequest{Template: "evals", DraftChange: true, ProgramId: &self.program, EntryId: &version.EntryId, DraftModel: model}
	preview, err := self.standing.PreviewTemplate(ctx, request)
	if err != nil {
		return fmt.Errorf("the drafts' review: %w", err)
	}
	if !preview.CanInstall || preview.Trigger != before.GetTrigger() || preview.Zone != before.GetZone() || *preview.ScheduleId != self.schedule {
		return fmt.Errorf("the drafts' review is %+v", preview)
	}
	id := sidecar.NewId()
	gate.approvalId, gate.approved = id, false
	request.PreviewSha256 = preview.PreviewSha256
	if pending, err := self.standing.InstallTemplate(ctx, request, true); err != nil || pending.Pending != id.String() {
		return fmt.Errorf("the drafts were not asked for: %+v, %w", pending, err)
	}
	if last := self.last(); !proto.Equal(last, before) {
		return fmt.Errorf("the drafts not yet approved left the schedule at %+v", last)
	}
	if !approved {
		return nil
	}
	request.Pending, gate.approved = &id, true
	if result, err := self.standing.InstallTemplate(ctx, request, true); err != nil || !result.DraftChange || result.Pending != "" {
		return fmt.Errorf("the yes to the drafts came to %+v, %w", result, err)
	}
	if last := self.last(); last.GetTrigger() != before.GetTrigger() || last.GetZone() != before.GetZone() || last.GetState() != 1 || !bytes.Equal(last.GetApprovalId(), id[:]) {
		return fmt.Errorf("the drafts left the schedule at %+v", last)
	}
	return nil
}

// Whether the template runs: when its person asks, and at when, the schedule's own next time. Nothing installs it again.
func (self *templateScheduleForm) goesOn(t *testing.T, when string) error {
	t.Helper()
	ctx := t.Context()
	if result, err := sidecar.InstallTemplateForTest(ctx, self.scheduler, self.schedule); result != nil || err != nil || self.host.opens != 1 {
		return fmt.Errorf("it was installed again: %+v, %v", result, err)
	}
	if result, err := self.ask(t); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		return fmt.Errorf("the person's Run came to %+v, %v", result, err)
	}
	zone, err := time.LoadLocation("America/Chicago")
	if err != nil {
		return err
	}
	next, err := self.scheduler.RunDue(ctx, self.schedule)
	if err != nil || next.Outcome != "" || next.Next.In(zone).Format("Mon 15:04") != when {
		return fmt.Errorf("its next time is %+v, %v, not %s", next, err, when)
	}
	self.world.records.clock.AdvanceTo(next.Next)
	if result, err := self.scheduler.RunDue(ctx, self.schedule); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		return fmt.Errorf("its next time came to %+v, %v", result, err)
	}
	return nil
}

// A template that its person turned off goes on under the schedule it was installed under once they set it on the form
// again. Under any other its runs found no installation: the person's Run said that it isn't installed, and each time of
// the schedule was refused.
func TestProgramTemplateTurnedOnAgainRuns(t *testing.T) {
	for _, template := range []string{"guardrails", "evals"} {
		form := newTemplateScheduleForm(t, template)
		if err := form.off(t); err != nil {
			t.Fatal(template, err)
		}
		if _, err := form.set(t, "weekly tue 07:00"); err != nil {
			t.Errorf("%s: %v", template, err)
			continue
		}
		if err := form.goesOn(t, "Tue 07:00"); err != nil {
			t.Errorf("%s: %v", template, err)
		}
	}
}

// Once the drafts of a suite were changed, or a change of them wasn't approved, the schedule's form still sets another
// time and turns the suite on again, each with an approval of its own that says so. The form refused the suite for good.
func TestProgramTemplateScheduleFormAfterADraftChange(t *testing.T) {
	for label, step := range map[string]struct{ approved, off bool }{
		"another time": {approved: true}, "turned off and on": {approved: true, off: true},
		"another time, the drafts not approved": {}, "turned off and on, the drafts not approved": {off: true},
	} {
		if err := func() error {
			form := newTemplateScheduleForm(t, "evals")
			if err := form.draft(t, "none-model", step.approved); err != nil {
				return err
			}
			if step.off {
				if err := form.off(t); err != nil {
					return err
				}
			}
			card, err := form.set(t, "weekly tue 07:00")
			if err != nil {
				return err
			}
			lines := strings.Join(card.Lines(), "\n")
			if template := card.Template; template == nil || template.Drafts == nil || template.Drafts.Model != "none-model" || len(template.Files) != 0 ||
				!strings.Contains(lines, "Runs weekly tue 07:00 in time zone America/Chicago") || strings.Contains(lines, "Keep this schedule") {
				return fmt.Errorf("the person was asked for\n%s", lines)
			}
			return form.goesOn(t, "Tue 07:00")
		}(); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// Once the person set another time on the schedule's form, or turned the suite on again, the review of its drafts goes by
// the time that they approved there and leaves it as it is. It went by the time chosen at the installation, and refused.
func TestProgramTemplateDraftChangeAfterAnotherTime(t *testing.T) {
	for label, step := range map[string]struct {
		// the drafts before the form, none for no change of them
		before []string
		off    bool
	}{
		"another time": {}, "turned off and on": {off: true},
		"another time after a change": {before: []string{"none-model"}}, "turned off and on after a change": {before: []string{"none-model"}, off: true},
	} {
		if err := func() error {
			form := newTemplateScheduleForm(t, "evals")
			for _, model := range step.before {
				if err := form.draft(t, model, true); err != nil {
					return err
				}
			}
			if step.off {
				if err := form.off(t); err != nil {
					return err
				}
			}
			if _, err := form.set(t, "weekly tue 07:00"); err != nil {
				return err
			}
			for _, model := range []string{"example-model", ""} {
				if err := form.draft(t, model, true); err != nil {
					return fmt.Errorf("drafts by %q: %w", model, err)
				}
			}
			if form.last().GetTrigger() != "weekly tue 07:00" {
				return fmt.Errorf("the drafts moved the schedule to %s", form.last().GetTrigger())
			}
			return form.goesOn(t, "Tue 07:00")
		}(); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// Neither way allows what the person didn't choose there. The review of the drafts still refuses a suite that runs, or
// whose schedule is off, narrowed or paused for its budget, after another time too. The form refuses a suite whose
// drafts were changed and which differs in anything else from the one approved last: its card names no files.
func TestProgramTemplateDraftChangeAfterAnotherTimeRefusals(t *testing.T) {
	const paused, off = 2, 3
	for label, move := range map[string]func(body *protocol.ProgramScheduleBody){
		"paused for its budget": func(body *protocol.ProgramScheduleBody) {
			body.State, body.LastOutcome, body.OffReason = paused, sidecar.ProgramScheduleStopped, sidecar.ProgramScheduleReasonBudget
		},
		"turned off": func(body *protocol.ProgramScheduleBody) { body.State = off },
		"narrowed":   func(body *protocol.ProgramScheduleBody) { body.NarrowedScopeJson = []byte("{}") },
	} {
		form := newTemplateScheduleForm(t, "evals")
		if _, err := form.set(t, "weekly tue 07:00"); err != nil {
			t.Fatal(label, err)
		}
		templateDraftsRunner(t, form.world)(move)
		if err := form.draft(t, "none-model", true); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
			t.Errorf("%s: the review of the drafts came to %v", label, err)
		}
	}
	form := newTemplateScheduleForm(t, "evals")
	if _, err := form.set(t, "weekly tue 07:00"); err != nil {
		t.Fatal(err)
	}
	var during error
	form.templatePersonalRun.runs = func(*sidecar.ProgramScheduledStart) error {
		during = form.draft(t, "none-model", true)
		return nil
	}
	if result, err := form.ask(t); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || !errors.Is(during, sidecar.ErrProgramStandingNotCovered) {
		t.Errorf("during a run the review of the drafts came to %v, and the run to %+v, %v", during, result, err)
	}

	for label, change := range map[string]func(selected *sidecar.ProgramTemplateSelection){
		"other files":  func(selected *sidecar.ProgramTemplateSelection) { selected.Files = []string{"extra"} },
		"another base": func(selected *sidecar.ProgramTemplateSelection) { selected.Base = "moved" },
	} {
		for _, isOff := range []bool{false, true} {
			form := newTemplateScheduleForm(t, "evals")
			if err := form.draft(t, "example-model", true); err != nil {
				t.Fatal(label, err)
			}
			version, err := form.world.store.Get(t.Context(), form.program)
			if err != nil {
				t.Fatal(label, err)
			}
			templateDraftsSaved(t, form.world, version, change)
			if isOff {
				if err := form.off(t); err != nil {
					t.Fatal(label, err)
				}
			}
			asked := len(form.world.gate.presented)
			if card, err := form.set(t, "weekly tue 07:00"); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) || len(form.world.gate.presented) != asked {
				t.Errorf("%s, turned off %t: the form asked for %+v, %v", label, isOff, card, err)
			}
		}
	}
}

// Reject uncertain current control, stale snapshots and changed offers
// before even writing the proposed revision.
func TestProgramTemplateDraftChangeRefusals(t *testing.T) {
	world, standing, host, request := templateDraftsInstalled(t)
	ctx := t.Context()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	refuse := func(label string) {
		t.Helper()
		if _, err := standing.InstallTemplate(ctx, request, true); err == nil {
			t.Fatal(label)
		}
		current, err := world.store.Get(ctx, *preview.ProgramId)
		if err != nil || current.EntryId != *preview.PreviousEntryId || len(world.gate.presented) != 1 || host.opens != 1 {
			t.Fatal(label, err)
		}
	}
	request.Update = true
	refuse("upgrade")
	request.Update = false
	request.DraftChange = false
	refuse("ordinary install")
	request.DraftChange = true
	request.ReviewerModel = "none"
	refuse("reviewer change")
	request.ReviewerModel = ""
	request.Zone = "America/Chicago"
	refuse("schedule edit")
	request.Zone = ""
	wrong := sidecar.NewId()
	request.EntryId = &wrong
	refuse("stale entry")
	request.EntryId = preview.PreviousEntryId
	request.ProgramId = &wrong
	refuse("wrong program")
	request.ProgramId = preview.ProgramId
	host.revoked = true
	refuse("lost decision")
	host.revoked = false
	prior := host.receipts[host.entry]
	delete(host.receipts, host.entry)
	refuse("lost receipt")
	prior.Branch = "forged"
	host.receipts[host.entry] = prior
	refuse("wrong receipt")
	prior.Branch = "ur/evals/install"
	host.receipts[host.entry] = prior
	quote := host.snapshot.DraftQuote
	delta := uint64(1)
	host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		offer, err := quote(model)
		offer.ExtraNanoUsd = delta
		return offer, err
	}
	refuse("changed price")
	delta = ^uint64(0)
	refuse("overflow")
	delta = preview.RunNanoUsd
	refuse("no room for reviewers")
	host.snapshot.DraftQuote = quote
	host.snapshot.Installed = nil
	refuse("no receipt reader")
}

// The installed program page can only offer the personal review. It
// cannot infer authority from a template label, stale outcome or name.
func TestProgramTemplateDraftOwnerPage(t *testing.T) {
	world, _, host, request := templateDraftsInstalled(t)
	ctx := t.Context()
	id := *request.ProgramId
	row := &sidecar.ProgramListSchedule{ProgramId: id, Trigger: "weekly", Runner: host.snapshot.Runner}
	tagged := false
	src := &sidecar.ProgramListSources{
		Definitions: world.store.List,
		Schedules: func(ctx context.Context) ([]*sidecar.ProgramListSchedule, error) {
			return []*sidecar.ProgramListSchedule{row}, ctx.Err()
		},
		Tagged: func() bool { return tagged },
	}
	settings := sidecar.DefaultProgramSettings()
	show := func(want bool) {
		t.Helper()
		list, err := sidecar.NewProgramList(src, settings)
		if err != nil {
			t.Fatal(err)
		}
		page, err := list.Show(ctx, id)
		if err != nil || (page.TemplateDrafts != nil) != want {
			t.Fatal("settings visibility", want, err)
		}
		if want {
			offer := page.TemplateDrafts
			if offer.ProgramId != id || offer.EntryId != *request.EntryId || offer.DraftModel != "" || offer.Repository != "acme/service" || offer.Version == "" {
				t.Fatal("wrong current version")
			}
		}
	}
	show(true)
	tagged = true
	show(false)
	tagged = false
	row.Paused = true
	show(false)
	row.Paused = false
	row.LastOutcome = "running"
	show(false)
	row.LastOutcome = "future"
	show(false)
	row.LastOutcome = "completed"
	show(true)
	row.WaitsOn = "approval"
	show(false)
	src.Schedules = nil
	show(false)
	if host.opens != 1 || len(world.gate.presented) != 1 {
		t.Fatal("page caused an effect")
	}
}
