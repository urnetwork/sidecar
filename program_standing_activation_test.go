//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One approved schedule over the Sidecars' own records. Only the authorization
// facts, policy root, clock, storage and stream transport belong to the fixture.
func TestProgramStandingRegisteredEnrolledActivation(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	laptop, phone := world.device(true), world.device(true)
	network := sidecar.NewId()
	auth := world.auth.Tip()
	authority := sidecartest.NewFakeAuthority()
	for _, device := range []*testRecordDevice{laptop, phone} {
		if !auth.Consented(world.vaultId, device.sidecarId) {
			t.Fatal("expected two consented devices")
		}
		authority.AdmitSidecar(&sidecartest.FakeAuthorityAdmission{
			SidecarId: device.sidecarId, MemberId: world.memberId, IdentityPublicKey: auth.IdentityKey(device.sidecarId),
		})
		authority.SetConsented(device.sidecarId, world.memberId, true)
	}
	authority.SetPin(auth.Pin())
	enrolled := func(device *testRecordDevice) (*sidecar.Sidecar, *sidecar.SidecarRecord) {
		t.Helper()
		host := sidecar.EnrolledStandingDeviceForTest(t, network, device.sidecarId, device.key.Seed(), world.clock, authority)
		if identity := host.Identity(); identity == nil || identity.NetworkId != network || identity.SidecarId != device.sidecarId ||
			!bytes.Equal(identity.IdentityPublicKey, auth.IdentityKey(device.sidecarId)) {
			t.Fatal("the bound identity is not this vault writer")
		}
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
		return host, record
	}
	requester, record := enrolled(laptop)
	approver, answers := enrolled(phone)
	sources := sidecar.StandingGateSourcesForTest(t, auth, authority, world.memberId, laptop.sidecarId, phone.sidecarId)
	install := func() (*sidecar.ApprovalGate, func()) {
		t.Helper()
		gate, remove, err := requester.InstallApprovalGateIfAbsent(sources)
		if err != nil || gate == nil || remove == nil {
			t.Fatalf("install native gate: %v", err)
		}
		t.Cleanup(remove)
		if reconciled, err := gate.Reconcile(ctx); err != nil || reconciled != 0 {
			t.Fatalf("unexpected unresolved approvals: %d, %v", reconciled, err)
		}
		return gate, remove
	}
	gate, remove := install()
	store, err := requester.ProgramStore()
	if err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	program.Agents[0].Spec.Model = "directtest-test-model-35b"
	world.clock.Advance(time.Second)
	definition := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{definition}); err != nil {
		t.Fatal(err)
	}
	standing, err := requester.ProgramStanding()
	if err != nil {
		t.Fatal(err)
	}
	review, err := standing.Review(ctx, &sidecar.ProgramStandingRequest{
		ProgramId: program.Id, Trigger: "every weekday at 07:00", Zone: "UTC",
		RunnerSidecarId: laptop.sidecarId, RunnerName: "Fixture laptop",
		RunBudgetNanoUsd: 2_000_000_000, MonthBudgetNanoUsd: 40_000_000_000,
	})
	if err != nil || review == nil || review.Version == nil || review.Version.EntryId != definition.EntryId {
		t.Fatalf("review the signed definition: %v", err)
	}
	var pending *sidecar.ApprovalPendingError
	if filed, err := standing.File(ctx, review); filed != nil || !errors.As(err, &pending) {
		t.Fatalf("expected a pending request: %+v, %v", filed, err)
	}
	approvalId := pending.ApprovalId
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	waiting, err := answers.Approvals().Pending(ctx)
	if err != nil || len(waiting) != 1 || waiting[0].Request == nil || waiting[0].Refused != nil ||
		waiting[0].WriterSidecarId != laptop.sidecarId || waiting[0].LogId != world.vaultId {
		t.Fatalf("phone did not read the signed request: %+v, %v", waiting, err)
	}
	request := waiting[0].Request
	if request.ApprovalId() != approvalId || !bytes.Equal(request.Action.Bytes, review.Action.Bytes) ||
		len(request.Request.GetRunId()) != 0 || len(request.Request.GetAgentId()) != 0 ||
		!bytes.Equal(request.Request.GetRequesterSidecarId(), laptop.sidecarId[:]) {
		t.Fatal("the filed request lost the person's reviewed action")
	}

	local, err := approver.ApprovalApprover()
	if err != nil {
		t.Fatal(err)
	}
	local = local.ForHost(sidecar.ApprovalHostAppLocal)
	items, err := local.Pending(ctx)
	if err != nil || len(items) != 1 || items[0].ApprovalId != approvalId || items[0].EntryId != waiting[0].EntryId ||
		items[0].Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE ||
		!slices.Contains(items[0].Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("phone eligibility: %+v, %v", items, err)
	}
	card := items[0].Render
	if card == nil || !card.Whole() || card.Kind != sidecar.SidecarActionProgramSchedule || card.Template || card.Uses != 1 {
		t.Fatal("the phone did not render the complete single-use schedule")
	}
	var disclosures []string
	for _, field := range card.Fields {
		if strings.HasPrefix(field.Name, "disclosure[") {
			disclosures = append(disclosures, field.Name+" "+field.Value)
		}
	}
	if !slices.Equal(disclosures, []string{"disclosure[0] inference:directtest version 2: Not in a TEE: a test provider reads everything in this conversation."}) {
		t.Fatalf("unexpected disclosures on the phone: %q", disclosures)
	}
	approve := &sidecar.SidecarRequestDecision{Decision: sidecar.SidecarDecisionApprove}
	own, err := requester.ApprovalApprover()
	if err != nil {
		t.Fatal(err)
	}
	if err := own.Decide(ctx, approvalId, approve, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrApprovalOwnRequest) {
		t.Fatalf("requester's own decision without presence: %v", err)
	}
	if err := local.Decide(ctx, approvalId, approve, sidecar.SidecarActUnconfirmed, nil); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("unconfirmed phone decision: %v", err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := answers.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if status, err := requester.ApprovalStatus(ctx, approvalId); err != nil || status == nil || status.State != sidecar.ApprovalStatusPending {
		t.Fatalf("approval advanced without confirmation: %+v, %v", status, err)
	}
	if err := record.Reader().Sync(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	if entries, _ := record.Reader().EntriesOfKinds(world.vaultId, 0, sidecar.RecordKindApprovalDecision,
		sidecar.RecordKindProgramSchedule, sidecar.RecordKindApprovalUse); len(entries) != 0 {
		t.Fatalf("found %d decisions or effects before confirmation", len(entries))
	}

	world.clock.Advance(time.Second)
	if err := local.Decide(ctx, approvalId, approve, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if err := answers.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	decision, err := record.Approvals().Decision(ctx, approvalId)
	if err != nil || decision == nil || !decision.Binds(request) || !proto.Equal(decision.Decision.GetAuthPin(), auth.Pin()) ||
		!bytes.Equal(decision.Signed.GetSignerId(), phone.sidecarId[:]) ||
		decision.Verify(bridge.SignedKeyAlgEd25519, auth.IdentityKey(phone.sidecarId)) != nil {
		t.Fatalf("the signed decision did not bind the displayed request at the current pin: %v", err)
	}
	if err := gate.Inbox().Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if status, err := requester.ApprovalStatus(ctx, approvalId); err != nil || status == nil || status.State != sidecar.ApprovalStatusApproved ||
		status.Uses != 1 || status.UsedCount != 0 || !slices.Equal(status.Channels, []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE}) {
		t.Fatalf("expected one unspent device decision: %+v, %v", status, err)
	}
	world.clock.Advance(time.Second)
	filed, err := standing.File(ctx, review)
	if err != nil || filed == nil || filed.ScheduleId != review.Approval.Schedule.ScheduleId {
		t.Fatalf("spend the phone's decision: %+v, %v", filed, err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// Reopen the gate over its own ledger. A retry must return the original outcome.
	remove()
	install()
	if again, err := standing.File(ctx, review); err != nil || again == nil || *again != *filed {
		t.Fatalf("replayed filing: %+v, %v", again, err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	assertStandingActivation(t, requester, answers, world.vaultId, request, filed, program)
}

// The native ledger and the other device's independent read must agree on the
// one approval, one use and the signed schedule entry that use activated.
func assertStandingActivation(t *testing.T, requester *sidecar.Sidecar, phoneRecord *sidecar.SidecarRecord,
	vault sidecar.Id, request *sidecar.StoredApprovalRequest, filed *sidecar.ProgramStandingFiled, program *sidecar.Program) {
	t.Helper()
	ctx := t.Context()
	approvalId := request.ApprovalId()
	actionId := request.Action.ActionId(approvalId)
	effectKey := sidecar.ApprovalEffectKey(approvalId, actionId)
	payload := request.Action.PayloadSha256()
	status, err := requester.ApprovalStatus(ctx, approvalId)
	if err != nil || status == nil || status.State != sidecar.ApprovalStatusSpent || status.Uses != 1 || status.UsedCount != 1 {
		t.Fatalf("expected one spent use: %+v, %v", status, err)
	}
	ledger, err := requester.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	state, err := ledger.State(approvalId)
	if err != nil || state == nil || !bytes.Equal(state.Request, request.Bytes) || len(state.Decisions) != 1 ||
		len(state.Reserves) != 1 || len(state.Outcomes) != 1 || state.Cancel != nil {
		t.Fatalf("unexpected approval ledger after retry: %v", err)
	}
	reserve, outcome := state.Reserves[0], state.Outcomes[0]
	if reserve.UseIndex != 0 || !bytes.Equal(reserve.ActionId, actionId[:]) || !bytes.Equal(reserve.EffectKey, effectKey[:]) ||
		!bytes.Equal(reserve.PayloadSha256, payload[:]) || !bytes.Equal(reserve.Canonical, request.Action.Bytes) ||
		outcome.State != sidecar.ApprovalOutcomeDone || !bytes.Equal(outcome.ActionId, actionId[:]) ||
		!bytes.Equal(outcome.EffectRef, filed.ScheduleEntryId[:]) {
		t.Fatal("the reservation and final effect do not bind the activated schedule")
	}

	reader := phoneRecord.Reader()
	if err := reader.Sync(ctx, vault); err != nil {
		t.Fatal(err)
	}
	if _, complete := reader.Streams(vault); !complete {
		t.Fatal("the approving device cannot prove the vault complete")
	}
	one := func(kind sidecar.RecordKind) *sidecar.RecordReadEntry {
		t.Helper()
		entries, _ := reader.EntriesOfKinds(vault, 0, kind)
		if len(entries) != 1 || entries[0].State != sidecar.RecordEntryLive || entries[0].BodyInvalid ||
			len(entries[0].SignedBytes) == 0 || !bytes.Equal(entries[0].Header.Header.GetActionId(), actionId[:]) {
			t.Fatalf("expected one signed entry of kind %d for the action", kind)
		}
		return entries[0]
	}
	if !bytes.Equal(one(sidecar.RecordKindApproval).Body, request.Bytes) ||
		!bytes.Equal(one(sidecar.RecordKindApprovalDecision).Body, state.Decisions[0]) {
		t.Fatal("the approval record and the local ledger disagree")
	}
	entry := one(sidecar.RecordKindProgramSchedule)
	header := entry.Header.Header
	body := &protocol.ProgramScheduleBody{}
	manifest := testStandingManifest(t, program)
	if err := proto.Unmarshal(entry.Body, body); err != nil ||
		entry.EntryId != filed.ScheduleEntryId || sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceApprover ||
		!bytes.Equal(header.GetWriterSidecarId(), requester.Identity().SidecarId.Bytes()) ||
		!bytes.Equal(body.GetApprovalId(), approvalId[:]) || !bytes.Equal(body.GetScheduleId(), filed.ScheduleId[:]) ||
		!bytes.Equal(body.GetProgramId(), program.Id[:]) || !bytes.Equal(body.GetManifestSha256(), manifest[:]) ||
		len(body.GetReplaces()) != 0 || body.GetState() != 1 {
		t.Fatalf("the active version does not bind this approval and manifest: %v", err)
	}
	use := &protocol.ApprovalUseBody{}
	if err := proto.Unmarshal(one(sidecar.RecordKindApprovalUse).Body, use); err != nil ||
		use.GetUseIndex() != 0 || use.GetState() != 1 || !bytes.Equal(use.GetApprovalId(), approvalId[:]) ||
		!bytes.Equal(use.GetPayloadSha256(), payload[:]) || !bytes.Equal(use.GetEffectKey(), effectKey[:]) ||
		!bytes.Equal(use.GetEffectRef(), entry.EntryId[:]) {
		t.Fatalf("the recorded use does not name this schedule effect: %v", err)
	}
	standing, err := requester.ProgramStanding()
	if err != nil {
		t.Fatal(err)
	}
	if next, err := standing.Check(ctx, approvalId, request.Action.Bytes, body); err != nil || next == nil || next.Verdict != sidecar.ProgramStandingProceed {
		t.Fatalf("check the approved version: %+v, %v", next, err)
	}
	wider := proto.Clone(body).(*protocol.ProgramScheduleBody)
	wider.Trigger = "hourly"
	if next, err := standing.Check(ctx, approvalId, request.Action.Bytes, wider); err != nil || next == nil || next.Verdict != sidecar.ProgramStandingNotCovered {
		t.Fatalf("the approved version covered a different trigger: %+v, %v", next, err)
	}
}
