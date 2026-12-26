//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a member's replica hands its group client of its own ReaderKey upkeep.

import (
	"testing"
	"testing/synctest"
)

// A site loss that took a repo's group may have taken gkm's copy of this device's ReaderKey too (LIFE-5, §10.8). The
// replica's upkeep is asked to read it again where the replica follows a re-form, once a LateAskInterval however many of
// the lost site's groups it follows. The app is paused, so the upkeep answers no ask and each one can be counted.
func TestMemberReplicaReformHasItsReaderKeyChecked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		instance, enrollment := newTestEnrolledInstance(t)
		anchor := [32]byte{1}
		if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
			t.Fatal(err)
		}
		policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
		local, _, clock := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
		awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
		replica, err := local.OpenMemberReplica(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		asked := func() int {
			replica.upkeep.stateLock.Lock()
			defer replica.upkeep.stateLock.Unlock()
			return replica.upkeep.readerKeyChecksAsked
		}
		// a repo whose group another device re-formed, its form already verified
		follow := func() {
			t.Helper()
			repoId := NewId()
			pins := &gkmRepoPins{groupId: NewId(), generation: 1}
			if err := replica.group.args.Secrets.Put(gkmRepoRecordName(repoId, "pins"), pins.encode()); err != nil {
				t.Fatal(err)
			}
			form := &gkmVerifiedForm{signedBytes: []byte("a verified form"), groupId: NewId(), previousGroupId: pins.groupId, generation: 1}
			if err := replica.group.movePinsToReform(repoId, form, nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		if count := asked(); count != 0 {
			t.Fatalf("%d checks asked for before any re-form", count)
		}
		follow()
		if count := asked(); count != 1 {
			t.Fatalf("%d checks asked for after the first re-form", count)
		}
		follow()
		follow()
		if count := asked(); count != 1 {
			t.Fatalf("%d checks asked for after three re-forms at once", count)
		}
		clock.Advance(local.settings.Gkm.LateAskInterval)
		follow()
		if count := asked(); count != 2 {
			t.Fatalf("%d checks asked for after a re-form an interval later", count)
		}
	})
}
