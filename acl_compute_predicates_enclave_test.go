// Sponsor membership for evs at a signed admission and after a rows-only restore (DESIGN-COMPUTE §16.6, IC-23).

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sponsor's signed admission gives the incarnation its evs membership through a cold restore, from the admission's
// entry time until expiry.
func TestEvsMemberFollowsSignedSponsorAdmission(t *testing.T) {
	net := newTestEnclaveNet(t)
	incarnation := net.incarnation("agents enclave for evs membership")
	admit := net.enclaveAdmission(incarnation, net.member, testConfigId("sponsor enclave for evs membership"))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	indexer := net.incarnation("indexer enclave without evs membership")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.indexerEnclaveAdmission(indexer, testConfigId("indexer without evs membership")))

	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(phase.state.TimeMs())
		if !acl.EvsMember(net.sponsorDevice.sidecarId, net.member, now) ||
			!acl.EvsMember(incarnation.sidecarId, net.member, now) {
			t.Errorf("%s: the sponsor's device and the incarnation must both be evs members", phase.name)
		}
		if acl.EvsMember(incarnation.sidecarId, net.ownerMemberId, now) ||
			acl.EvsMember(indexer.sidecarId, net.member, now) || acl.EvsMember(indexer.sidecarId, net.ownerMemberId, now) {
			t.Errorf("%s: membership extended beyond the agents incarnation's sponsor", phase.name)
		}
		if acl.ConsentedFor(incarnation.sidecarId, net.member) || acl.ConfigSigner(incarnation.sidecarId, net.member) ||
			acl.ApprovalCapable(incarnation.sidecarId) || phase.state.LeafEntitled(incarnation.sidecarId) {
			t.Errorf("%s: evs membership conferred ordinary-device authority", phase.name)
		}
		if acl.EvsMember(incarnation.sidecarId, net.member, time.UnixMilli(admit.GetNotAfter())) {
			t.Errorf("%s: membership survived the incarnation's expiry", phase.name)
		}
		// the signed admission takes effect at its entry's time, never before it
		admittedMs := phase.state.SidecarRow(incarnation.sidecarId).GetAdmittedTimeMs()
		if admittedMs <= 0 || !acl.EvsMember(incarnation.sidecarId, net.member, time.UnixMilli(admittedMs)) ||
			acl.EvsMember(incarnation.sidecarId, net.member, time.UnixMilli(admittedMs-1)) {
			t.Errorf("%s: membership does not start at the admission's entry time %d", phase.name, admittedMs)
		}
		if !acl.EvsMember(net.sponsorDevice.sidecarId, net.member, time.UnixMilli(admittedMs-1)) {
			t.Errorf("%s: the sponsor's own device lost membership before the incarnation's admission", phase.name)
		}
	}
}

// Only a well-formed standing incarnation with a scoped signature from before its admission has evs membership, and
// only inside its admission interval.
func TestEvsMemberRequiresScopedConsent(t *testing.T) {
	type testCase struct {
		name     string
		features AuthFeature
		edit     func(fixture *aclTestFixture, row *bridge.SidecarRow, signer Id)
		want     bool
	}
	cases := []testCase{
		{name: "scoped admission", features: AuthFeatureEnclaves, want: true},
		{name: "enclaves feature off"},
		{name: "in the person's own cloud, with a disk that outlives it", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.Capabilities |= configCapabilityPersistentDisk
		}, want: true},
		{name: "a disk and read_only beside it", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.Capabilities |= configCapabilityPersistentDisk | uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}},
		{name: "no scoped signature", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.AdmissionSigners = nil
		}},
		{name: "another member's signature", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			anotherMember := fixture.member(bridge.MemberRole_MEMBER_ROLE_ADMIN)
			anotherDevice := fixture.invitedDevice(anotherMember)
			row.AdmittedAt = fixture.next()
			row.AdmissionSigners = [][]byte{anotherDevice.Bytes()}
		}},
		{name: "signer consent at the same position", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, signer Id) {
			fixture.admission(signer).Row.AdmittedAt = row.GetAdmittedAt()
		}},
		{name: "the cascade voids the signature", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, signer Id) {
			fixture.view.voidFrom[string(signer.Bytes())] = row.GetAdmittedAt()
		}},
		{name: "the cascade leaves an earlier signature", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, signer Id) {
			fixture.view.voidFrom[string(signer.Bytes())] = row.GetAdmittedAt() + 1
		}, want: true},
		{name: "parked incarnation", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			fixture.view.parked[Id(row.GetSidecarId())] = true
		}},
		{name: "revoked incarnation", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.RevokedAt = fixture.next()
		}},
		{name: "suspended incarnation", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			fixture.rows.Suspensions = []*protocol.AclSuspension{{Subject: row.GetSidecarId()}}
		}},
		{name: "missing sponsor member", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			delete(fixture.view.members, Id(row.GetMemberId()))
		}},
		{name: "member outside the immutable sponsor", features: AuthFeatureEnclaves, edit: func(fixture *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.Sponsor = fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER).Bytes()
		}},
		{name: "the common enclave tag alone", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.TagIds = row.TagIds[:1]
		}},
		{name: "no admission time", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.AdmittedTimeMs = 0
		}},
		{name: "negative admission time", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.AdmittedTimeMs = -1
		}},
		{name: "one millisecond before admission", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.AdmittedTimeMs = aclTestNow.UnixMilli() + 1
		}},
		{name: "one millisecond before expiry", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.AdmittedTimeMs = aclTestNow.UnixMilli() - 1
			row.NotAfter = aclTestNow.UnixMilli() + 1
		}, want: true},
		{name: "at its not_after", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.AdmittedTimeMs = aclTestNow.UnixMilli() - 1
			row.NotAfter = aclTestNow.UnixMilli()
		}},
		{name: "no not_after", features: AuthFeatureEnclaves, edit: func(_ *aclTestFixture, row *bridge.SidecarRow, _ Id) {
			row.NotAfter = 0
		}},
	}
	for _, c := range cases {
		fixture := newAclTestFixture()
		memberId := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
		signerId := fixture.invitedDevice(memberId)
		incarnationId := testPredicateEnclave(fixture, memberId, signerId)
		row := fixture.admission(incarnationId).Row
		row.Sponsor = memberId.Bytes()
		fixture.view.sponsors[incarnationId] = memberId
		vaultId, vault := fixture.repo(protocol.RepoKind_REPO_KIND_VAULT, memberId)
		vault.ConsentedSidecarIds = [][]byte{signerId.Bytes()}
		if c.edit != nil {
			c.edit(fixture, row, signerId)
		}
		acl := testPredicateState(t, fixture, c.features)
		if got := acl.EvsMember(incarnationId, memberId, aclTestNow); got != c.want {
			t.Errorf("%s: evs membership %t, want %t", c.name, got, c.want)
		}
		if acl.ConsentedFor(incarnationId, memberId) {
			t.Errorf("%s: the tagged incarnation counts as a consented device", c.name)
		}
		rights := acl.EvsAccess(AclSidecarSubject(incarnationId), vaultId, AclTokenAudienceEvs, aclTestNow).Rights
		if acl.HoldsSponsorVault(incarnationId, aclTestNow) != c.want ||
			rights.Has(AclEvsRead) != c.want || rights.Has(AclEvsWrite) != c.want || rights.Has(AclEvsAdmin) {
			t.Errorf("%s: vault rights %v, want read and write %t", c.name, rights, c.want)
		}
	}
}

// A live admission alone cannot pick a second vault or supply the signer missing from a vault's consent list.
func TestAgentsEnclaveSponsorVaultSelection(t *testing.T) {
	fixture := newAclTestFixture()
	memberId := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	signerId := fixture.invitedDevice(memberId)
	runnerId := testPredicateEnclave(fixture, memberId, signerId)
	fixture.admission(runnerId).Row.Sponsor = memberId.Bytes()
	fixture.view.sponsors[runnerId] = memberId
	secondId, second := fixture.repo(protocol.RepoKind_REPO_KIND_VAULT, memberId)
	firstId, first := fixture.repo(protocol.RepoKind_REPO_KIND_VAULT, memberId)
	first.Admins = []*protocol.AclRepoAdminRow{{SidecarId: signerId.Bytes(), Signer: signerId.Bytes(), At: fixture.next()}}
	second.Admins = []*protocol.AclRepoAdminRow{{SidecarId: signerId.Bytes(), Signer: signerId.Bytes(), At: fixture.next()}}
	second.ConsentedSidecarIds = [][]byte{signerId.Bytes()}
	check := func(want Id) {
		t.Helper()
		acl := testPredicateState(t, fixture, AuthFeatureEnclaves)
		if !acl.EvsMember(runnerId, memberId, aclTestNow) || acl.HoldsSponsorVault(runnerId, aclTestNow) != (want != (Id{})) {
			t.Fatalf("signed admission and vault grant disagree for %v", want)
		}
		for _, repoId := range []Id{firstId, secondId} {
			rights := acl.EvsAccess(AclSidecarSubject(runnerId), repoId, AclTokenAudienceEvs, aclTestNow).Rights
			if rights.Has(AclEvsWrite) != (repoId == want) || rights.Has(AclEvsRead) != (repoId == want) {
				t.Errorf("got %v on %v, want only %v", rights, repoId, want)
			}
		}
	}
	check(Id{})
	first.ConsentedSidecarIds = [][]byte{runnerId.Bytes()}
	check(Id{})
	first.ConsentedSidecarIds = [][]byte{signerId.Bytes()}
	check(firstId)
	first.Deletion = &protocol.AclRepoDeletionRow{DeletedAt: fixture.next()}
	check(secondId)
	first.Deletion.RestoredAt = fixture.next()
	check(firstId)
	delete(fixture.view.sponsors, runnerId)
	check(Id{})
}
