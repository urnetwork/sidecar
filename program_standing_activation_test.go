//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// One approved schedule over the Sidecars' own records. Only the authorization
// facts, policy root, clock, storage and stream transport belong to the fixture.
func TestProgramStandingRegisteredEnrolledActivation(t *testing.T) {
	testStandingActivation(t, standingComplete)
}

// The phone must see the exact opt-in before it grants the program this one branch.
// The enrolled scheduler must read the same consent and respect a later narrowing.
func TestProgramFinishStandingActivation(t *testing.T) {
	testStandingActivation(t, standingWithBranch)
}

// A signed schedule outlives an interrupted ledger append. Startup must finish
// that one reservation from the registered lookup, without a second File.
func TestProgramStandingRegisteredEnrolledRecovery(t *testing.T) {
	testStandingActivation(t, standingInterruptedOpen)
}

// The requester syncs a partial outcome to private disk. A new OS backend must
// recover it once. Another reopen must find the completed use already spent.
func TestProgramStandingRegisteredEnrolledTornOutcome(t *testing.T) {
	testStandingActivation(t, standingTornOutcome)
}

// Which part of the native File operation the fixture interrupts.
type standingActivationMode int

const (
	standingComplete standingActivationMode = iota
	standingWithBranch
	standingInterruptedOpen
	standingTornOutcome
)

// Share the exact signed requester, approver and verification path across the three media cases.
func testStandingActivation(t *testing.T, mode standingActivationMode) {
	t.Helper()
	ctx := t.Context()
	world := newTestRecordWorld(t)
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	laptop, phone := world.device(true), world.device(true)
	network := sidecar.NewId()
	current := func() sidecar.RecordAuthView { return world.auth.Tip() }
	var signed *sidecar.ProgramFinishWorldForTest
	if mode == standingWithBranch {
		signed = sidecar.NewProgramFinishWorldForTest(t, world.memberId, world.vaultId, laptop.sidecarId, phone.sidecarId, laptop.key, phone.key, world.clock)
		network = signed.Network()
		current = signed.Auth
	}
	auth := current()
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
	bind := func(device *testRecordDevice, host *sidecar.Sidecar) *sidecar.SidecarRecord {
		t.Helper()
		if identity := host.Identity(); identity == nil || identity.NetworkId != network || identity.SidecarId != device.sidecarId ||
			!bytes.Equal(identity.IdentityPublicKey, auth.IdentityKey(device.sidecarId)) {
			t.Fatal("the bound identity is not this vault writer")
		}
		record, err := host.Record()
		if err != nil {
			t.Fatal(err)
		}
		record.Bind(device.tap, current)
		if err := record.PrepareDirectWrites(ctx); err != nil {
			t.Fatal(err)
		}
		if err := record.DrainSpool(ctx); err != nil {
			t.Fatal(err)
		}
		return record
	}
	enrolled := func(device *testRecordDevice) *sidecar.Sidecar {
		t.Helper()
		return sidecar.EnrolledStandingDeviceForTest(t, network, device.sidecarId, device.key.Seed(), world.clock, authority)
	}
	var restart *sidecar.StandingRestartForTest
	var requester *sidecar.Sidecar
	switch mode {
	case standingComplete, standingWithBranch:
		requester = enrolled(laptop)
	case standingInterruptedOpen:
		restart = sidecar.NewStandingRestartForTest(network)
	case standingTornOutcome:
		restart = sidecar.NewStandingDiskRestartForTest(t, network)
	default:
		t.Fatal("unknown standing approval fixture mode")
	}
	if restart != nil {
		requester = restart.Enroll(t, laptop.sidecarId, laptop.key.Seed(), world.clock, authority)
	}
	record := bind(laptop, requester)
	if signed != nil {
		signed.Bind(t, requester)
	}
	approver := enrolled(phone)
	answers := bind(phone, approver)
	sources := sidecar.StandingGateSourcesForTest(t, auth, authority, world.memberId, laptop.sidecarId, phone.sidecarId)
	install := func(expectedRecoveries int) (*sidecar.ApprovalGate, func()) {
		t.Helper()
		gate, remove, err := requester.InstallApprovalGateIfAbsent(sources)
		if err != nil || gate == nil || remove == nil {
			t.Fatalf("install native gate: %v", err)
		}
		t.Cleanup(remove)
		if reconciled, err := gate.Reconcile(ctx); err != nil || reconciled != expectedRecoveries {
			t.Fatalf("unexpected unresolved approvals: %d, %v", reconciled, err)
		}
		return gate, remove
	}
	gate, remove := install(0)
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
	sidecar.StandingReviewersForTest(standing)
	submission := &sidecar.ProgramStandingRequest{
		ProgramId: program.Id, Trigger: "weekly mon,tue,wed,thu,fri 07:00", Zone: "UTC",
		RunnerSidecarId: laptop.sidecarId, RunnerName: "Fixture laptop",
		RunBudgetNanoUsd: 2_000_000_000, MonthBudgetNanoUsd: 40_000_000_000,
	}
	var grant []sidecar.ProgramStandingFinish
	var gitWorld *evsgit.World
	var bundled, sessions *evsgit.Device
	if mode == standingWithBranch {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		settings := evsgit.DefaultWorldSettings()
		settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
		gitWorld = evsgit.NewMemberWorld(t, settings, network, world.memberId)
		writer := gitWorld.Device("writer", nil)
		bundled = gitWorld.MemberDevice("runner", nil, requester.Identity().ClientId, &sidecartest.FakeGkmSigner{SidecarId: laptop.sidecarId, PrivateKey: laptop.key})
		sessionSettings := *settings
		sessionSettings.RepoKind = protocol.RepoKind_REPO_KIND_VAULT
		sessionWorld := evsgit.NewMemberRepoWorld(t, &sessionSettings, network, world.memberId, world.vaultId)
		sessions = sessionWorld.MemberDevice("session", nil, requester.Identity().ClientId, &sidecartest.FakeGkmSigner{SidecarId: laptop.sidecarId, PrivateKey: laptop.key})
		dir := writer.Clone()
		writer.Commit(dir, "start", map[string]*string{"README.md": evsgit.Text("original\n")})
		if body, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("fixture push: %s", body)
		}
		remote := gitWorldUrl(gitWorld)
		grant = []sidecar.ProgramStandingFinish{{Repository: remote, Destination: remote, Branch: "nightly", Target: string(sidecar.EvsMainRefName), Remote: "origin", Practice: sidecar.ThreadFinishMerge}}
		submission.Tools = []string{sidecar.HarnessToolGit}
		submission.Scope.FinishThreads = slices.Clone(grant)
	}
	review, err := standing.Review(ctx, submission)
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
	if mode == standingWithBranch {
		if review.Approval == nil || !slices.Equal(review.Approval.Scope.FinishThreads, grant) {
			t.Fatal("review omitted or changed the opt-in")
		}
		shown := false
		for _, field := range card.Fields {
			if strings.Contains(field.Value, "Finish this program’s own branch") && strings.Contains(field.Value, "nightly") &&
				strings.Contains(field.Value, grant[0].Destination) && strings.Contains(field.Value, "merge into "+grant[0].Target+" and push") {
				shown = true
			}
		}
		if !shown {
			t.Fatal("the phone omitted the exact branch and effect")
		}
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
		decision.Verify(bridge.SignedKeyAlgSigning, auth.IdentityKey(phone.sidecarId)) != nil {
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
	if restart != nil {
		interruption := restart.InterruptOutcome(approvalId)
		if result, err := standing.File(ctx, review); result != nil || !errors.Is(err, interruption) {
			t.Fatalf("expected the interrupted outcome, got %+v, %v", result, err)
		}
		// Replicate the already signed entry. The phone must observe it before
		// recovery, without a corresponding use or a successful File result.
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		entryId := standingEffectBeforeRecovery(t, answers, world.vaultId, request)
		old := assertStandingUnresolved(t, requester, request)
		remove()
		requester = restart.Reopen(t, requester, world.clock, authority)
		record = bind(laptop, requester)
		fresh := assertStandingUnresolved(t, requester, request)
		if fresh == old {
			t.Fatal("reused the original ledger")
		}
		reopened, removeReopened := install(1)
		if reopened == gate {
			t.Fatal("reused the original approval gate")
		}
		if n, err := reopened.Reconcile(ctx); err != nil || n != 0 {
			t.Fatalf("second reconciliation recorded %d outcomes: %v", n, err)
		}
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		assertStandingActivation(t, requester, answers, world.vaultId, request, review.Approval.Schedule.ScheduleId, entryId, program, grant)
		if mode == standingTornOutcome {
			// The repaired ledger must be complete without another reconciliation.
			removeReopened()
			requester = restart.Reopen(t, requester, world.clock, authority)
			record = bind(laptop, requester)
			ledger, err := requester.ApprovalLedger()
			if err != nil || ledger == nil || ledger == old || ledger == fresh {
				t.Fatalf("open repaired approval ledger: %v", err)
			}
			unresolved, err := ledger.Unresolved()
			if err != nil || len(unresolved) != 0 {
				t.Fatalf("repaired ledger has %d unfinished uses: %v", len(unresolved), err)
			}
			checked, _ := install(0)
			if checked == gate || checked == reopened {
				t.Fatal("reused a gate while verifying the repaired ledger")
			}
			if err := record.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			assertStandingActivation(t, requester, answers, world.vaultId, request, review.Approval.Schedule.ScheduleId, entryId, program, grant)
		}
		return
	}
	filed, err := standing.File(ctx, review)
	if err != nil || filed == nil || filed.ScheduleId != review.Approval.Schedule.ScheduleId {
		t.Fatalf("spend the phone's decision: %+v, %v", filed, err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// Reopen the gate over its own ledger. A retry must return the original outcome.
	remove()
	install(0)
	if again, err := standing.File(ctx, review); err != nil || again == nil || *again != *filed {
		t.Fatalf("replayed filing: %+v, %v", again, err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	assertStandingActivation(t, requester, answers, world.vaultId, request, filed.ScheduleId, filed.ScheduleEntryId, program, grant)
	if signed != nil {
		signed.Check(t, ctx, requester, approvalId, request.Action.Bytes)
		runStandingBranch(t, world, signed, requester, record, gitWorld, bundled, sessions, filed.ScheduleId)
	}
}

// Verify the durable input to startup on both sides of the reopen.
func assertStandingUnresolved(t *testing.T, requester *sidecar.Sidecar, request *sidecar.StoredApprovalRequest) *sidecar.ApprovalLedger {
	t.Helper()
	id := request.ApprovalId()
	action := request.Action.ActionId(id)
	key := sidecar.ApprovalEffectKey(id, action)
	payload := request.Action.PayloadSha256()
	ledger, err := requester.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	state, err := ledger.State(id)
	if err != nil || state == nil || !bytes.Equal(state.Request, request.Bytes) || len(state.Decisions) != 1 ||
		len(state.Reserves) != 1 || len(state.Outcomes) != 0 || state.Cancel != nil {
		t.Fatalf("expected one reserved approval with no outcome: %v", err)
	}
	pending, err := ledger.Unresolved()
	if err != nil || len(pending) != 1 || pending[0].Err != nil || pending[0].ApprovalId != id || pending[0].Uncertain {
		t.Fatalf("the unfinished use was not recoverable: %v", err)
	}
	reserve := pending[0].Reserve
	if reserve == nil || reserve.UseIndex != 0 || !bytes.Equal(reserve.ActionId, action[:]) || !bytes.Equal(reserve.EffectKey, key[:]) ||
		!bytes.Equal(reserve.PayloadSha256, payload[:]) || !bytes.Equal(reserve.Canonical, request.Action.Bytes) {
		t.Fatal("the unfinished reservation did not bind the approved action")
	}
	return ledger
}

func standingEffectBeforeRecovery(t *testing.T, phone *sidecar.SidecarRecord, vault sidecar.Id, request *sidecar.StoredApprovalRequest) sidecar.Id {
	t.Helper()
	reader := phone.Reader()
	if err := reader.Sync(t.Context(), vault); err != nil {
		t.Fatal(err)
	}
	if _, complete := reader.Streams(vault); !complete {
		t.Fatal("incomplete view of the vault before recovery")
	}
	action := request.Action.ActionId(request.ApprovalId())
	entries, _ := reader.EntriesOfKinds(vault, 0, sidecar.RecordKindProgramSchedule, sidecar.RecordKindApprovalUse)
	if len(entries) != 1 || entries[0].Kind() != sidecar.RecordKindProgramSchedule ||
		entries[0].State != sidecar.RecordEntryLive || entries[0].BodyInvalid ||
		len(entries[0].SignedBytes) == 0 || !bytes.Equal(entries[0].Header.Header.GetActionId(), action[:]) {
		t.Fatal("expected one signed effect and no completed use before recovery")
	}
	return entries[0].EntryId
}

// The native ledger and the other device's independent read must agree on the
// one approval, one use and the signed schedule entry that use activated.
func assertStandingActivation(t *testing.T, requester *sidecar.Sidecar, phoneRecord *sidecar.SidecarRecord,
	vault sidecar.Id, request *sidecar.StoredApprovalRequest, scheduleId, entryId sidecar.Id, program *sidecar.Program, grant []sidecar.ProgramStandingFinish) {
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
		t.Fatalf("unexpected approval ledger after activation: %v", err)
	}
	reserve, outcome := state.Reserves[0], state.Outcomes[0]
	if reserve.UseIndex != 0 || !bytes.Equal(reserve.ActionId, actionId[:]) || !bytes.Equal(reserve.EffectKey, effectKey[:]) ||
		!bytes.Equal(reserve.PayloadSha256, payload[:]) || !bytes.Equal(reserve.Canonical, request.Action.Bytes) ||
		outcome.State != sidecar.ApprovalOutcomeDone || !bytes.Equal(outcome.ActionId, actionId[:]) ||
		!bytes.Equal(outcome.EffectRef, entryId[:]) {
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
		entry.EntryId != entryId || sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceApprover ||
		!bytes.Equal(header.GetWriterSidecarId(), requester.Identity().SidecarId.Bytes()) ||
		!bytes.Equal(body.GetApprovalId(), approvalId[:]) || !bytes.Equal(body.GetScheduleId(), scheduleId[:]) ||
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
	sidecar.StandingReviewersForTest(standing)
	if next, err := standing.Check(ctx, approvalId, request.Action.Bytes, body); err != nil || next == nil || next.Verdict != sidecar.ProgramStandingProceed {
		t.Fatalf("check the approved version: %+v, %v", next, err)
	} else if next.Scope == nil || !slices.Equal(next.Scope.Scope.FinishThreads, grant) {
		t.Fatal("the installed approval lost or gained a branch permission")
	}
	wider := proto.Clone(body).(*protocol.ProgramScheduleBody)
	wider.Trigger = "every 2h"
	if next, err := standing.Check(ctx, approvalId, request.Action.Bytes, wider); err != nil || next == nil || next.Verdict != sidecar.ProgramStandingNotCovered {
		t.Fatalf("the approved version covered a different trigger: %+v, %v", next, err)
	}
	// QD-1790: a version narrowing the tools, scope and budgets, which the person's device writes with no approval,
	// runs under the narrower scope; one that widens the approval's never starts a run
	approval, err := sidecar.ParseProgramScheduleAction(request.Action.Bytes, nil)
	if err != nil || len(body.GetNarrowedScopeJson()) != 0 {
		t.Fatalf("the approval's effect wrote a narrowing, or its action does not read: %v", err)
	}
	everything, err := sidecar.NewProgramStandingNarrowed(nil, nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	narrowed := proto.Clone(body).(*protocol.ProgramScheduleBody)
	if narrowed.NarrowedScopeJson, err = everything.Body(approval, nil); err != nil {
		t.Fatal(err)
	}
	next, err := standing.Check(ctx, approvalId, request.Action.Bytes, narrowed)
	if err != nil || next == nil || next.Verdict != sidecar.ProgramStandingProceed || next.Scope == nil ||
		len(next.Scope.Tools) != 0 || len(next.Scope.Scope.FinishThreads) != 0 || next.Scope.RunBudget.Amount != 0 || next.Scope.MonthBudget.Amount != 0 {
		t.Fatalf("the narrowed version: %+v, %v", next, err)
	}
	if scope, err := standing.Scope(approvalId, request.Action.Bytes, narrowed); err != nil || len(scope.Tools) != 0 || len(scope.Scope.FinishThreads) != 0 {
		t.Fatalf("the narrowed version's scope: %+v, %v", scope, err)
	}
	widened := proto.Clone(body).(*protocol.ProgramScheduleBody)
	widened.NarrowedScopeJson = []byte(strings.Replace(string(narrowed.NarrowedScopeJson), `"tools":[]`, `"tools":["zz.widened"]`, 1))
	if next, err := standing.Check(ctx, approvalId, request.Action.Bytes, widened); err != nil || next == nil ||
		next.Verdict != sidecar.ProgramStandingNotCovered || !strings.Contains(next.Reason, "tool zz.widened") {
		t.Fatalf("a narrowing that widens the tools: %+v, %v", next, err)
	}
}

// Execute a pair of approved synthetic occurrences against the real journal,
// Git publication and signed transport, retaining the exact enrolled holder.
func runStandingBranch(t *testing.T, world *testRecordWorld, signed *sidecar.ProgramFinishWorldForTest, core *sidecar.Sidecar, record *sidecar.SidecarRecord, repo *evsgit.World, bundled, sessions *evsgit.Device, schedule sidecar.Id) {
	t.Helper()
	files := sidecartest.NewFakeStore()
	directory, err := files.Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x38}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := sidecar.NewSessionJournal(&sidecar.SessionJournalArgs{Record: record, Store: directory, Redactor: redactor,
		Ingest: sidecar.DefaultSidecarSettings().Ingest, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	threads, err := sidecar.NewThreadStore(record, nil, world.clock)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &sidecar.GitEvsArgs{Evs: bundled.Client}
	signed.Exercise(t, core, journal, threads, schedule, world.vaultId, fixture, sessions.Client,
		func(now time.Time) { world.clock.AdvanceTo(now) })
	_, _, dir, _ := gitWorldClone(t, repo, bundled, "main", "")
	content, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil || string(content) != "verified nightly report\n" {
		t.Fatal("published branch not readable at the approved target", err)
	}
}
