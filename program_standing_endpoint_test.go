//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The enrolled component reviews a verified definition against the device's
// disclosure policy. Without an approval gate the review cannot create a schedule.
func TestProgramStandingRegisteredEnrolledReview(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	// Keep the record and policy on the same clock inside the test certificate window.
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	device := world.device(true)
	host := sidecar.EnrolledStandingHostForTest(t, device.sidecarId, device.key.Seed(), world.clock)
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(device.tap, func() sidecar.RecordAuthView { return world.auth.Tip() })
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := host.ProgramStore()
	if err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	const model = "directtest-test-model-35b"
	program.Agents[0].Spec.Model = model
	world.clock.Advance(time.Second)
	ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}

	standing, err := host.ProgramStanding()
	if err != nil {
		t.Fatal(err)
	}
	request := &sidecar.ProgramStandingRequest{
		ProgramId: program.Id, Trigger: "weekly mon,tue,wed,thu,fri 07:00", Zone: "UTC",
		RunnerSidecarId: device.sidecarId, RunnerName: "Fixture laptop",
		RunBudgetNanoUsd: 2_000_000_000, MonthBudgetNanoUsd: 40_000_000_000,
	}
	if allowed, err := standing.Review(ctx, request); err == nil || allowed != nil {
		t.Fatal("approved a reviewer without a current offer")
	}
	sidecar.StandingReviewersForTest(standing)
	review, err := standing.Review(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := record.Reader().EntriesOfKinds(world.vaultId, 0, sidecar.RecordKindProgram)
	if len(entries) != 1 || entries[0].State != sidecar.RecordEntryLive || len(entries[0].SignedBytes) == 0 ||
		entries[0].BodyInvalid || ref.Seq != 1 || ref.LogId != world.vaultId ||
		entries[0].Leaf != ref.Leaf || entries[0].EntryId != ref.EntryId || review.Version.EntryId != ref.EntryId ||
		review.Version.WriterSidecarId != device.sidecarId || !bytes.Equal(entries[0].Header.Header.GetWriterSidecarId(), device.sidecarId[:]) {
		t.Fatal("the review did not resolve the enrolled writer's one signed definition")
	}

	action := review.Action.Action
	deviceAction := action.GetDeviceAction()
	only := &protocol.CanonicalAction{Kind: action.GetKind(), Version: action.GetVersion(), DeviceAction: deviceAction}
	digest := sha256.Sum256(deviceAction.GetBody())
	if sidecar.SidecarActionKind(action.GetKind()) != sidecar.SidecarActionProgramSchedule || action.GetVersion() != 5 ||
		!proto.Equal(action, only) || deviceAction.GetTitle() != "Schedule program Example" ||
		deviceAction.GetTool() != sidecar.ProgramScheduleTool || deviceAction.GetTarget() != program.Id.String() ||
		!bytes.Equal(deviceAction.GetBodySha256(), digest[:]) {
		t.Fatal("the canonical action does not bind the reviewed program and body")
	}
	approval, err := sidecar.ParseProgramScheduleAction(review.Action.Bytes, nil)
	if err != nil {
		t.Fatal(err)
	}
	schedule := approval.Schedule
	if schedule.ProgramId != program.Id || schedule.ProgramEntryId != ref.EntryId ||
		schedule.ManifestSha256 != testStandingManifest(t, program) || schedule.RunnerSidecarId != device.sidecarId ||
		schedule.ScheduleId == (sidecar.Id{}) || schedule != review.Approval.Schedule ||
		schedule.Name != program.Name || schedule.RunnerName != request.RunnerName ||
		schedule.Trigger != request.Trigger || schedule.Zone != request.Zone {
		t.Fatal("the action lost its schedule, manifest, program version or runner")
	}
	want := sidecar.ProgramStandingAgent{
		Reviewer: sidecar.ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1"}, Name: "entry", Model: model, Label: "none", DisclosureId: "inference:directtest", DisclosureVersion: 2,
	}
	if len(approval.Agents) != 1 || *approval.Agents[0] != want {
		t.Fatal("the one agent did not bind the signed policy's direct-provider disclosure")
	}
	card := sidecar.RenderStandingReviewForTest(t, host, review)
	if !card.Whole() || card.Template || card.Kind != sidecar.SidecarActionProgramSchedule || card.Uses != 1 {
		t.Fatal("the approver did not see a single-use schedule action")
	}
	var disclosures int
	for _, field := range card.Fields {
		if strings.HasPrefix(field.Name, "disclosure[") {
			disclosures++
			if field.Name != "disclosure[0]" || field.Value != "inference:directtest version 2: Not in a TEE: a test provider reads everything in this conversation." {
				t.Fatalf("unexpected disclosure %q", field.Value)
			}
		}
	}
	if disclosures != 1 {
		t.Fatalf("the card holds %d disclosure lines", disclosures)
	}
	sidecar.RequireStandingReviewOnlyForTest(t, host, ref)
	if filed, err := standing.File(ctx, review); filed != nil || !errors.Is(err, sidecar.ErrSidecarGateDenied) {
		t.Fatalf("file without an approval gate: %+v, %v", filed, err)
	}
	sidecar.RequireStandingReviewOnlyForTest(t, host, ref)

	// Leave the reader grant and cached data intact. A new authorization pin
	// withholding vault consent must independently stop the next review.
	world.clock.Advance(time.Second)
	world.fixture.Repos[world.vaultId].Consented = nil
	world.publish()
	if tip := world.auth.Tip(); !tip.Reads(world.vaultId, device.sidecarId) || tip.Consented(world.vaultId, device.sidecarId) {
		t.Fatal("expected a reader without current vault consent")
	}
	if next, err := standing.Review(ctx, request); next != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Fatalf("review after loss of consent: %+v, %v", next, err)
	}
}

// A person who turns the review of an installed template on or off keeps their install: the version that this puts was sealed
// over the agents as they were, so the next run took the template for one that somebody had changed.
func TestHarnessReviewerSwitchKeepsAnInstalledTemplate(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	// the host's test policy is current inside this window alone
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	device := world.device(true)
	host := sidecar.EnrolledStandingHostForTest(t, device.sidecarId, device.key.Seed(), world.clock)
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(device.tap, func() sidecar.RecordAuthView { return world.auth.Tip() })
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := host.ProgramStore()
	if err != nil {
		t.Fatal(err)
	}
	program := sidecar.InstalledTemplateForTest(t)
	world.clock.Advance(time.Second)
	if err := store.PutLanded(ctx, &sidecar.ProgramPutArgs{Program: program, Source: sidecar.RecordSourceApprover, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	params := &sidecar.HarnessReviewerParams{Model: "none", Program: program.Id.String(), Inspect: true}
	preview, err := host.HarnessReviewerPreview(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	params.Inspect, params.Quote = false, preview.Quote
	if err := host.SetHarnessReviewer(ctx, params, true); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(ctx, program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if reviewer := version.Program.Agents[0].Spec.Reviewer; reviewer == nil || reviewer.On {
		t.Fatalf("the template's agent has the reviewer %+v", reviewer)
	}
	if !sidecar.MatchesInstalledTemplateForTest(version.Program) {
		t.Fatal("the switch left a template that reads as changed by somebody else")
	}
}
