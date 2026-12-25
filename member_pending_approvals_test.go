//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Stores the synthetic alarm projection through the known signed config position.
func persistTestMemberPendingAlarms(t *testing.T, scope *MemberTeamScope, items ...*sidecarApprovalRecord) {
	t.Helper()
	if err := scope.host.persistAlarmRecord(&sidecarAlarmRecord{
		Version: 1, AppliedThrough: scope.state.Pin().GetVersion(), Items: items,
	}); err != nil {
		t.Fatal(err)
	}
}

// Reads the known authority rows, preserves the safety number, and leaves the legacy cleanup preview untouched.
func TestMemberPendingApprovalsShowsAuthorityWithoutOpeningCleanup(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	if err := core.TrustFirstUse(scope.state.genesisChain[:]); err != nil {
		t.Fatal(err)
	}
	device := net.device("pending approval applicant", net.ownerMemberId)
	foreignMemberId := testConfigId("other pending approvals member")
	admissionId := testConfigId("pending admission")
	cleanupId := testConfigId("pending cleanup")
	previewId := testConfigId("previous cleanup preview")
	core.cleanups.previews = map[Id]Id{cleanupId: previewId}
	persistTestMemberPendingAlarms(t, scope,
		&sidecarApprovalRecord{ItemId: admissionId, Kind: SidecarApprovalAdmission, SidecarId: &device.sidecarId,
			MemberId: &net.ownerMemberId, IdentityPublicKey: device.publicKey()},
		&sidecarApprovalRecord{ItemId: testConfigId("foreign pending admission"), Kind: SidecarApprovalAdmission,
			SidecarId: &device.sidecarId, MemberId: &foreignMemberId, IdentityPublicKey: device.publicKey()},
		&sidecarApprovalRecord{ItemId: cleanupId, Kind: SidecarApprovalCleanup},
	)
	pending, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
	if err != nil || pending == nil || !pending.Current() {
		t.Fatalf("the enrolled actor could not read its pending inventory: %v", err)
	}
	if pending.AuthorityStatus != MemberPendingApprovalComplete || pending.RecordStatus != MemberPendingApprovalUnavailable ||
		pending.DirectoryStatus != MemberPendingApprovalNotApplicable || len(pending.Authority) != 2 {
		t.Fatalf("unexpected pending approval coverage: %v, %v, %v", pending.AuthorityStatus, pending.RecordStatus, pending.DirectoryStatus)
	}
	admission, cleanup := pending.Authority[0], pending.Authority[1]
	wantNumber, err := SafetyNumber(scope.state.genesisChain[:], bridge.SigningKeyHash(device.publicKey()))
	if err != nil || admission.ApprovalId != admissionId || admission.SafetyNumber != wantNumber ||
		!slices.Equal(admission.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
		t.Fatal("the native admission card lost its exact safety number or eligibility")
	}
	if cleanup.ApprovalId != cleanupId || !slices.Equal(cleanup.Decisions, []string{SidecarDecisionDeny}) {
		t.Fatal("the inventory granted cleanup revoke before the worker list was reviewed")
	}
	if held, ok := core.cleanupPreview(cleanupId); !ok || held != previewId {
		t.Fatal("the new read changed a legacy cleanup preview")
	}
}

// A repeated active id cannot identify the exact authority card a person saw.
func TestMemberPendingApprovalsRejectsAmbiguousAuthorityRows(t *testing.T) {
	_, _, _, scope := newTestMemberTeamScope(t)
	id := testConfigId("duplicate pending approval")
	first := &sidecarApprovalRecord{ItemId: id, Kind: SidecarApprovalCleanup}
	second := &sidecarApprovalRecord{ItemId: id, Kind: SidecarApprovalRecoveryWindow}
	persistTestMemberPendingAlarms(t, scope, first, second)
	pending, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
	if err != nil || pending == nil || pending.AuthorityStatus != MemberPendingApprovalUnavailable || len(pending.Authority) != 0 {
		t.Fatalf("ambiguous authority rows were exposed: %v", err)
	}
}

// All members see the recovery alarm. Its revoke offer needs another device of the actor's own member.
func TestMemberPendingApprovalsRecoveryRevokeRequiresOwnedTarget(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	foreignMember, foreign := net.consentedMember("pending recovery of another member")
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	persistTestMemberPendingAlarms(t, scope,
		&sidecarApprovalRecord{ItemId: testConfigId("other member recovery alarm"), Kind: SidecarApprovalRecoveryUnseen,
			MemberId: &foreignMember, SidecarId: &foreign.sidecarId, Position: net.n},
		&sidecarApprovalRecord{ItemId: testConfigId("rebind without a signer"), Kind: SidecarApprovalRecoveryRebind,
			MemberId: &net.ownerMemberId, Position: net.n},
	)
	pending, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
	if err != nil || pending == nil || len(pending.Authority) != 2 {
		t.Fatalf("the recovery alarms were unavailable: %v", err)
	}
	for _, row := range pending.Authority {
		if !slices.Equal(row.Decisions, []string{SidecarDecisionDeny}) {
			t.Fatalf("the alarm gave a revoke offer without an owned target: %v", row.Decisions)
		}
	}
}

// A recovery's card says whether this device refuses the recovery, as the pending list does: until the recovered device is
// revoked the log goes no further here, while a recovery that stands stops nothing.
func TestMemberPendingApprovalsSaysWhichRecoveryThisDeviceRefuses(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	member, recovered := net.consentedMember("pending recovery this device refuses")
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	refusedId, standingId := testConfigId("refused recovery"), testConfigId("recovery that stands")
	persistTestMemberPendingAlarms(t, scope,
		&sidecarApprovalRecord{ItemId: refusedId, Kind: SidecarApprovalRecoveryUnseen, MemberId: &member, SidecarId: &recovered.sidecarId,
			Position: net.n, Refused: true},
		&sidecarApprovalRecord{ItemId: standingId, Kind: SidecarApprovalRecoveryUnseen, MemberId: &member, SidecarId: &recovered.sidecarId,
			Position: net.n},
	)
	pending, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
	if err != nil || pending == nil || len(pending.Authority) != 2 {
		t.Fatalf("the recovery alarms were unavailable: %v", err)
	}
	for _, row := range pending.Authority {
		if row.Refused != (row.ApprovalId == refusedId) {
			t.Errorf("the card of %s says that this device refuses the recovery: %t", row.ApprovalId, row.Refused)
		}
	}
}

// A missing or lagging alarm trace is distinct from a complete empty inventory. A live but unbound directory
// likewise remains unavailable.
func TestMemberPendingApprovalsDistinguishesUnavailableFromEmpty(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	repoId := testConfigId("pending approvals live directory")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE,
		&protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY})
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []MemberPendingApprovalStatus{MemberPendingApprovalUnavailable, MemberPendingApprovalComplete} {
		if want == MemberPendingApprovalComplete {
			persistTestMemberPendingAlarms(t, scope)
		}
		pending, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
		if err != nil || pending == nil || pending.AuthorityStatus != want || len(pending.Authority) != 0 ||
			pending.RecordStatus != MemberPendingApprovalUnavailable || pending.DirectoryStatus != MemberPendingApprovalUnavailable {
			t.Fatalf("the source inventory did not preserve %s: %v", want, err)
		}
	}
}

// No card read under the opening actor may leave after another source observes a replaced sign-in or alarm projection.
func TestMemberPendingApprovalsRefusesChangesBetweenSources(t *testing.T) {
	for _, change := range []string{"sign-in", "alarms"} {
		core, _, net, scope := newTestMemberTeamScope(t)
		persistTestMemberPendingAlarms(t, scope)
		checks := 0
		pending, err := scope.ReadPendingApprovals(t.Context(), func() bool {
			checks++
			if checks != 3 {
				return true
			}
			if change == "sign-in" {
				return false
			}
			persistTestMemberPendingAlarms(t, scope, &sidecarApprovalRecord{ItemId: testConfigId("late approval"), Kind: SidecarApprovalCleanup})
			return true
		})
		if pending != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Fatalf("changed %s returned %v, %v", change, pending, err)
		}
		freshScope, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
		if err != nil {
			t.Fatal(err)
		}
		if fresh, err := freshScope.ReadPendingApprovals(t.Context(), func() bool { return true }); err != nil || fresh == nil || !fresh.Current() {
			t.Fatalf("a fresh read failed after changed %s: %v", change, err)
		}
	}
}

// A signed read-only or suspended device may still prove the member for Team reads. Pending approval review needs
// the stronger signed approver standing before it reads a source.
func TestMemberPendingApprovalsRequiresSignedApprovalStanding(t *testing.T) {
	for _, restriction := range []string{"read-only", "suspended"} {
		net := newTestConfigNet(t)
		member, first := net.consentedMember("pending member " + restriction)
		device := net.device("pending restricted device "+restriction, member)
		var capabilities uint32
		if restriction == "read-only" {
			capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}
		net.admitDevice(first, device, capabilities)
		if restriction == "suspended" {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND,
				&bridge.Suspend{Header: net.header(), Subject: device.sidecarId.Bytes(), SuspendId: aclTestSuspendId("pending device")})
		}
		core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, member, device)
		follower := replica.follower
		client := follower.client
		client.cancel()
		follower.sidecar, follower.log = core, core.log
		follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
		client.ctx, client.cancel = context.WithCancel(follower.ctx)
		scope, err := core.CaptureMemberTeamScope(t.Context(), member)
		if restriction == "read-only" && (err != nil || scope == nil) {
			t.Fatalf("the read-only fixture did not prove its member for a Team read: %v", err)
		}
		if err == nil {
			pending, err := scope.ReadPendingApprovals(t.Context(), func() bool { return true })
			if pending != nil || !errors.Is(err, ErrSidecarApprovalNotEligible) {
				t.Fatalf("the %s actor acquired a pending approval review: %v", restriction, err)
			}
		}
	}
}
