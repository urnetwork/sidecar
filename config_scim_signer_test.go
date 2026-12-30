//go:build !ios_extension && !sidecar_http

// TEAM-M6-07's scim_signer: the verifier takes a MemberRevoke of a member outside the AdminSet signed by the standing
// sidecar ServiceSettings.scim_signer names, at every reader and api alike, and refuses it for an AdminSet member, from
// a sidecar it does not name, before the setting and once the indexer is suspended (D-TEAM-25); ConfigScimSigner signs
// the queued removals it may and leaves the rest; and what api serves GET /sidecar/scim-changes by (QD-829) is that
// same rule: the standing scim_signer, and the members outside the AdminSet.

package sidecar

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Names scimSigner in the head's ServiceSettings at configVersion, which a base folding the tip carries into rows.
func (self *testConfigNet) designateScimSigner(scimSigner Id, configVersion uint64) {
	self.t.Helper()
	self.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{ScimSigner: scimSigner.Bytes()}
	if verdict := self.fold(self.owner, self.n, configVersion); !verdict.Accepted() {
		self.t.Fatalf("the base naming the scim_signer: %v", verdict.Refusal)
	}
}

// D-TEAM-25 at the verifier: the indexer scim_signer names, a device of a member with no admin role, removes a member
// outside the AdminSet, and every reader and api reach the same state; before the setting it may not, and it may never
// remove an AdminSet member; a device the setting does not name may not; and a suspended indexer signs nothing that
// counts.
func TestTheScimSignerRemovesMembersOutsideTheAdminSet(t *testing.T) {
	net := newTestConfigNet(t)
	leaver, leaverDevice := net.consentedMember("scim leaver")
	second, _ := net.consentedMember("scim second")
	_, indexer := net.consentedMember("scim indexer member")
	_, other := net.consentedMember("scim other member")
	admin := net.admitAdmin("scim admin")
	revoke := func(memberId Id) *bridge.MemberRevoke {
		return &bridge.MemberRevoke{Header: net.header(), MemberId: memberId.Bytes()}
	}

	net.mustRefuse(indexer, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(leaver), ErrConfigAuthority)
	net.designateScimSigner(indexer.sidecarId, 2)

	revoked := net.mustPost(indexer, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(leaver))
	for _, log := range net.everyReaderAndApi() {
		state := log.State()
		if state.Member(leaver) != nil || state.SidecarRow(leaverDevice.sidecarId).GetRevokedAt() != revoked.Pin.GetVersion() {
			t.Errorf("a reader at %d still holds the removed member", state.Pin().GetVersion())
		}
	}
	net.mustRefuse(indexer, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(admin.memberId), ErrConfigAuthority)
	net.mustRefuse(other, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(second), ErrConfigAuthority)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: indexer.sidecarId.Bytes(), SuspendId: aclTestSuspendId("scim indexer")})
	net.mustRefuse(indexer, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(second), ErrConfigAuthority)
}

// A queue a test scripts.
type testScimChangeSource struct {
	memberIds []Id
	err       error
}

func (self *testScimChangeSource) ScimMemberRevokes(ctx context.Context) ([]Id, error) {
	return slices.Clone(self.memberIds), self.err
}

// QD-829's gate is the verifier's rule: ScimSignerStanding holds for the sidecar scim_signer names and no other, not
// before the setting, and not once that sidecar is suspended or revoked, so api serves the queue to a sidecar whose
// MemberRevokes would count and to none other.
func TestScimSignerStandingIsTheVerifiersRule(t *testing.T) {
	net := newTestConfigNet(t)
	_, indexer := net.consentedMember("standing indexer member")
	_, other := net.consentedMember("standing other member")
	standing := func(device testConfigDevice) bool {
		return net.log.State().ScimSignerStanding(device.sidecarId, time.UnixMilli(net.timeMs))
	}

	if standing(indexer) || standing(other) || standing(net.owner) {
		t.Fatal("a sidecar stands as the scim_signer before the setting names one")
	}
	net.designateScimSigner(indexer.sidecarId, 2)
	if !standing(indexer) || standing(other) || standing(net.owner) {
		t.Fatalf("named: the indexer stands %t, another member's device %t, the owner's %t", standing(indexer), standing(other), standing(net.owner))
	}

	suspendId := aclTestSuspendId("standing indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: indexer.sidecarId.Bytes(), SuspendId: suspendId})
	if standing(indexer) {
		t.Error("a suspended scim_signer stands")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: indexer.sidecarId.Bytes(), SuspendId: suspendId})
	if !standing(indexer) {
		t.Fatal("the unsuspended scim_signer does not stand")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(indexer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if standing(indexer) {
		t.Error("a revoked scim_signer stands")
	}
}

// The members whose queued removals api answers the scim_signer: every member the state holds outside the AdminSet, in
// id order; not an Owner or an Admin, whose removal needs k of n, and not a member already removed.
func TestScimSignerMemberIdsLeaveOutTheAdminSet(t *testing.T) {
	net := newTestConfigNet(t)
	first, _ := net.consentedMember("listed first")
	second, _ := net.consentedMember("listed second")
	removed, _ := net.consentedMember("listed removed")
	admin := net.admitAdmin("listed admin")

	want := []Id{first, second, removed}
	slices.SortFunc(want, Id.Cmp)
	if got := net.log.State().ScimSignerMemberIds(); !slices.Equal(got, want) {
		t.Fatalf("listed %v, want %v", got, want)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: removed.Bytes()})
	got := net.log.State().ScimSignerMemberIds()
	if slices.Contains(got, removed) || slices.Contains(got, admin.memberId) || slices.Contains(got, net.ownerMemberId) || len(got) != 2 {
		t.Errorf("after a removal listed %v", got)
	}
}

// A person the directory's device removed still stands where a base leaves the removal out. The device takes that from the
// base, since the records hold no settings that name the directory's device, and says so with the person and the base's
// signer.
func TestAStartNotesARemovalByTheDirectoryThatTheBaseLeavesOut(t *testing.T) {
	net := newTestConfigNet(t)
	leaver, leaverDevice := net.consentedMember("leaver")
	_, indexer := net.consentedMember("directory member")
	admin := net.admitAdmin("a")
	net.designateScimSigner(indexer.sidecarId, 2)
	standing := net.log.State()
	revoked := net.mustPost(indexer, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: leaver.Bytes()})
	honest := net.log.State()

	twin := *net
	twin.entries = append([][]byte(nil), net.entries...)
	if _, decided, err := twin.startsAtForged(admin, honest.Rows(), honest.threshold); err != nil || len(decided) != 0 {
		t.Errorf("the honest base: %v, %+v", err, decided)
	}
	log, decided, err := net.startsAtForged(admin, standing.Rows(), honest.threshold)
	if err != nil {
		t.Fatal(err)
	}
	if log.State().Member(leaver) == nil || log.State().SidecarRow(leaverDevice.sidecarId).GetRevokedAt() != 0 {
		t.Fatal("the base did not decide")
	}
	if len(decided) != 1 {
		t.Fatalf("noted %d statements", len(decided))
	}
	one := decided[0]
	if one.Took || one.SignedType != uint32(bridge.SignedType_SIGNED_MEMBER_REVOKE) || one.N != revoked.Pin.GetVersion() || one.MemberId == nil || *one.MemberId != leaver ||
		one.SidecarId != nil || one.SignerId == nil || *one.SignerId != indexer.sidecarId || one.BaseN != net.n || one.BaseSignerId != admin.sidecarId {
		t.Errorf("the note: %+v", one)
	}
}
