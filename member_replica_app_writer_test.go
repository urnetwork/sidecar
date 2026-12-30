//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A config signed in an app, by a device that is a config writer.

import (
	"errors"
	"testing"
	"testing/synctest"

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
	// the one that starts its network runs on the account's client for that time, and its replica outlasts it
	record, _ := core.networkRecordOf(net.networkId)
	record.Child, record.ParentClientId = false, Id{}
	secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	if err := errors.Join(core.instance.RecordNetwork(record), secrets.Put(sidecarNetworkStartName, []byte{sidecarNetworkStartReturns})); err != nil {
		t.Fatal(err)
	}
	if replica.ConfirmedAclConfigRef() == nil {
		t.Fatal("an app that starts its network gets no confirmed config writer")
	}
	if err := secrets.Delete(sidecarNetworkStartName); err != nil {
		t.Fatal(err)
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

// An app that holds its own island, designated as the network's store or not, writes the network's config only while it
// does (DESIGN-COMPUTE §15.3; decision 816):
// one ref refuses a device that joined another's store since, whose network's store is api's, that is no config writer,
// or whose admission is revoked, and writes again on its island.
func TestMemberReplicaIslandSignsOnlyOnItsOwnIsland(t *testing.T) {
	core, replica, net, _ := newTestMemberTeamScope(t)
	island := &QuotaLimits{Tier: storageTierCommunity}
	core.setStorageLimits(island)
	ref, ok := replica.ConfirmedAclConfigRef().(*memberConfigRef)
	if !ok {
		t.Fatal("an app on its own island has no confirmed config writer")
	}
	requireWriter := func(when string) {
		t.Helper()
		if err := ref.standing(); err != nil {
			t.Fatalf("%s, the island's owner may not sign its config: %v", when, err)
		}
	}
	requireWriter("at first")
	holderId := NewId()
	core.setStorageHolderSource(func() (*Id, string, bool) { return &holderId, "indexer", true })
	if err := ref.standing(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("a device that joined the network's store still signs its config: %v", err)
	}
	core.setStorageHolderSource(nil)
	requireWriter("back on its island")
	// the follower keeps this ref over the designation, which is no other store
	ownId := core.Identity().SidecarId
	core.setStorageHolderSource(func() (*Id, string, bool) { return &ownId, "indexer", true })
	if mode := core.StorageMode(); mode != StorageModeNetwork {
		t.Fatalf("the designated island's storage is %s", mode)
	}
	requireWriter("as the network's store")
	if designated, ok := replica.ConfirmedAclConfigRef().(*memberConfigRef); !ok || designated.standing() != nil {
		t.Fatal("an app started as the network's store has no confirmed config writer")
	}
	core.setStorageHolderSource(nil)
	core.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	if err := ref.standing(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("a device whose network's store is api's still signs its config: %v", err)
	}
	core.setStorageLimits(island)
	requireWriter("back on Community")

	memberId, device := net.consentedMember("a member with an island")
	memberCore, memberReplica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, memberId, device)
	memberCore.setStorageLimits(island)
	memberRef, ok := memberReplica.ConfirmedAclConfigRef().(*memberConfigRef)
	if !ok {
		t.Fatal("the member's app on its own island has no confirmed config writer")
	}
	if err := memberRef.standing(); !errors.Is(err, ErrConfigHeadMismatch) {
		t.Fatalf("a plain member's island may sign the network's config: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{memberId.Bytes()},
	})
	if err := memberRef.standing(); err != nil {
		t.Fatalf("the member made an admin may not sign the network's config on her island: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if err := memberRef.standing(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("a revoked admin's island still signs the network's config: %v", err)
	}
	requireWriter("after the admin's revocation")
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

// The replica an app's host opens follows the config with that same measure of the log.
func TestMemberReplicaOpensItsFollowerByItsHostsLog(t *testing.T) {
	for _, retain := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			instance, enrollment := newTestEnrolledInstance(t)
			policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
			local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
			awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
			local.settings.RetainFullAuthLog = retain
			replica, err := local.OpenMemberReplica(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if kept := replica.follower.settings.ConfigClient.RetainFullTail; kept != retain {
				t.Errorf("a host that keeps the whole log %t follows with one that keeps it %t", retain, kept)
			}
		})
	}
}

// An app that a person paired hosts its network's approval gate from the first replica on and goes on hosting it once the
// device uses another store, which opens its replica anew: without it no mail, name or agent's act could be approved there
// until the app started again. A page that only signed in hosts none before or after.
func TestMemberReplicaHostsTheGateAfterAStoreJoin(t *testing.T) {
	for _, browserSignIn := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			instance, enrollment := newTestEnrolledInstance(t)
			policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
			local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
			awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
			record, ok := local.networkRecordOf(enrollment.networkId)
			if !ok {
				t.Fatal("the fixture's instance keeps no record of its network")
			}
			record.Child, record.ParentClientId = true, NewId()
			if err := local.instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			replica, err := local.openMemberReplica(t.Context(), browserSignIn)
			if err != nil {
				t.Fatal(err)
			}
			require := func(when string) {
				t.Helper()
				if hosts := replica.follower.args.HostApprovals; hosts == browserSignIn {
					t.Errorf("a page's sign-in %t: the replica hosts the gate %t %s", browserSignIn, hosts, when)
				}
				if !replica.follower.settings.TrustFirstUse {
					t.Errorf("a page's sign-in %t: the replica takes no first log %s", browserSignIn, when)
				}
			}
			require("at first")
			if err := local.retireMemberReplicaForJoin(replica)(); err != nil {
				t.Fatal(err)
			}
			first := replica
			if replica = local.MemberReplica(); replica == nil || replica == first {
				t.Fatal("no replica of the store that was joined")
			}
			require("after the join")
		})
	}
}
