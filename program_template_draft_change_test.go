//go:build !ios_extension && !sidecar_http

// Exercise the owner's T14 settings route against the durable version,
// real approval bytes, selected schedule and the original first receipt.
package sidecar_test

import (
	"bytes"
	"context"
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
