//go:build !ios_extension && !sidecar_http

// Exercise the owner's T14 settings route against the durable version,
// real approval bytes, selected schedule and the original first receipt.
package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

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
