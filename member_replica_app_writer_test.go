//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An app signs the config its person confirms in it (DESIGN-COMPUTE §15.3, §44.8) while the signed log makes its device
// a config writer, on any store: an owner may have no other device to save on. A plain member's app and a device
// revoked since sign nothing.
func TestMemberReplicaAppSignsConfirmedConfig(t *testing.T) {
	core, replica, net, _ := newTestMemberTeamScope(t)
	if replica.ConfirmedAclConfigRef() != nil {
		t.Fatal("a replica that is no app's and no page's got a config writer")
	}
	app := func(core *Sidecar) {
		t.Helper()
		record, ok := core.networkRecordOf(net.networkId)
		if !ok {
			t.Fatal("the fixture's instance keeps no record of its network")
		}
		record.Child, record.ParentClientId = true, NewId()
		if err := core.instance.RecordNetwork(record); err != nil {
			t.Fatal(err)
		}
	}
	app(core)
	ref, ok := replica.ConfirmedAclConfigRef().(*memberConfigRef)
	if !ok {
		t.Fatal("an app's replica has no confirmed config writer")
	}
	if err := ref.standing(); err != nil {
		t.Fatalf("the owner's app may not sign the network's config: %v", err)
	}

	memberId, device := net.consentedMember("a member with the app")
	memberCore, memberReplica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, memberId, device)
	app(memberCore)
	memberRef := memberReplica.ConfirmedAclConfigRef().(*memberConfigRef)
	// her device may approve, and only an Owner's or Admin's writes the config
	if err := memberRef.standing(); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Fatalf("a plain member's app may sign the network's config: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{memberId.Bytes()},
	})
	if err := memberRef.standing(); err != nil {
		t.Fatalf("the member made an admin may not sign the network's config in the app: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if err := memberRef.standing(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("a revoked admin's app may still sign the network's config: %v", err)
	}
	if err := ref.standing(); err != nil {
		t.Fatalf("the owner's app lost its standing with the admin's: %v", err)
	}
}

// A member device keeps as much of the log as its host class has it keep, so a desktop's restart needs no store (§7.9's
// retain row).
func TestMemberReplicaKeepsTheLogAsItsHostDoes(t *testing.T) {
	for _, retain := range []bool{false, true} {
		settings := DefaultSidecarSettings()
		if settings.RetainFullAuthLog {
			t.Fatal("a phone's default keeps the whole log")
		}
		settings.RetainFullAuthLog = retain
		replica := &MemberReplica{running: &Sidecar{settings: settings}, trustFirstUse: true}
		if kept := replica.followerSettings(); kept.ConfigClient.RetainFullTail != retain || !kept.TrustFirstUse {
			t.Fatalf("a host that keeps the whole log %t follows with %+v", retain, kept.ConfigClient)
		}
	}
}
