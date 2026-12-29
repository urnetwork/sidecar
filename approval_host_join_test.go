//go:build !js && !ios_extension

package sidecar

import (
	"testing"
	"testing/synctest"
)

// Owner decision 1423. As a device goes over to another store its replica is closed and opened again, and the next one
// hosts the gate as the one before. An app's trusts the first genesis as a browser's sign-in does, and was opened again as
// one: from its first join on it hosted no gate, so its person's every outward act was refused (HOME-9).
func TestTheGateIsHostedAgainAfterAStoreJoin(t *testing.T) {
	for _, host := range []struct{ child, page bool }{{}, {child: true}, {page: true}} {
		synctest.Test(t, func(t *testing.T) {
			instance, enrollment := newTestEnrolledInstance(t)
			anchor := [32]byte{1}
			if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
				t.Fatal(err)
			}
			policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
			local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
			awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
			record, ok := local.networkRecordOf(enrollment.networkId)
			if !ok {
				t.Fatal("the device has no network record")
			}
			record.Child = host.child
			if err := instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			replica, err := local.openMemberReplicaWithPageWriter(t.Context(), host.page, host.page)
			if err != nil {
				t.Fatal(err)
			}
			if !replica.follower.args.HostApprovals {
				t.Fatalf("%+v: the first replica hosts no gate", host)
			}
			if err := local.retireMemberReplicaForJoin(replica)(); err != nil {
				t.Fatal(err)
			}
			next := local.MemberReplica()
			if next == nil || next == replica {
				t.Fatalf("%+v: no replica was opened again", host)
			}
			if !next.follower.args.HostApprovals || next.trustFirstUse != replica.trustFirstUse || next.pageConfigWrites != host.page {
				t.Errorf("%+v: the next replica hosts the gate %t, trusts the first genesis %t and not %t", host,
					next.follower.args.HostApprovals, next.trustFirstUse, replica.trustFirstUse)
			}
		})
	}
}
