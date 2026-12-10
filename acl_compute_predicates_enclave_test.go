// Sponsor membership for evs at a signed admission and after a rows-only restore (DESIGN-COMPUTE §16.6, IC-23).

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sponsor's signed admission gives the incarnation its evs membership through a cold restore and until expiry.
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
	}
}

// Only a well-formed standing incarnation with a scoped signature from before its admission has evs membership.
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
	}
	for _, c := range cases {
		fixture := newAclTestFixture()
		memberId := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
		signerId := fixture.invitedDevice(memberId)
		incarnationId := testPredicateEnclave(fixture, memberId, signerId)
		row := fixture.admission(incarnationId).Row
		row.Sponsor = memberId.Bytes()
		if c.edit != nil {
			c.edit(fixture, row, signerId)
		}
		acl := testPredicateState(t, fixture, c.features)
		if got := acl.EvsMember(incarnationId, memberId, aclTestNow); got != c.want {
			t.Errorf("%s: evs membership %t, want %t", c.name, got, c.want)
		}
	}
}
