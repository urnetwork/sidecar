//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The daemon's Begin supplies a presence callback even for a standing retry. Removal waits for Finish when
// uncovered, and a covered retry with no statement has no evidence to authorize removal.
func TestCloudRevokeStandingRemoteRetryRequiresFinish(t *testing.T) {
	world := newPresenceActTestWorld(t)
	cloudRevokeTestEnroll(t, world.sidecar, world.sidecar.currentIdentity())
	cloudRevokeTestInstallAuthority(t, world.revokeTestWorld)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var calls atomic.Int32
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls.Add(1)
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	begin := world.beginRevoke(t, world.previewOther(t))
	act := world.heldAct(*begin.ActId)
	if act == nil || len(begin.Countersigned) != 0 || calls.Load() != 0 {
		t.Fatal("the standing retry did not wait for its second call")
	}
	world.clock.advance(world.daemon.settings.Local.PresenceActTimeout)
	select {
	case <-act.done:
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the abandoned retry did not end")
	}
	if calls.Load() != 0 {
		t.Fatal("the abandoned retry called the cloud effect")
	}
	begin = world.beginRevoke(t, world.previewOther(t))
	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Position != world.n || calls.Load() != 1 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("confirmed standing retry: %+v, %v with %d cloud calls", reply, rpcErr, calls.Load())
	}

	world.addAppKey(t, bridge.SignedType_SIGNED_KEY_REVOKE)
	plan := world.previewOther(t)
	if !plan.Presence {
		t.Fatal("the covered standing plan has no presence requirement in the fixture")
	}
	begin = world.beginRevoke(t, plan)
	reply = &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Position != world.n || calls.Load() != 1 {
		t.Fatalf("retry without a statement's required presence: %+v, %v with %d cloud calls", reply, rpcErr, calls.Load())
	}
}

// A newly revoked device's cloud effect follows the remote app's verified presence answer and the applied entry.
func TestCloudRevokeRemotePresenceBeforeRemoval(t *testing.T) {
	world := newPresenceActTestWorld(t)
	cloudRevokeTestEnroll(t, world.sidecar, world.sidecar.currentIdentity())
	cloudRevokeTestInstallAuthority(t, world.revokeTestWorld)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	var calls atomic.Int32
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		localCommit: func(sidecarId Id, pin *bridge.AuthPin) {
			cloudRevokeTestApply(world.revokeTestWorld, sidecarId, pin)
		},
		remove: func(attempt CloudRevokeAttempt) error {
			calls.Add(1)
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	begin := world.beginRevoke(t, world.previewOther(t))
	if len(begin.Countersigned) == 0 || calls.Load() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("Begin needs a presence answer before posting or removing cloud access")
	}
	reply := &DaemonDevicesRevokeReply{}
	params := &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, params, reply); rpcErr != nil ||
		reply.Position == 0 || reply.Refusal != nil || calls.Load() != 1 || len(world.deltaApi.postsSoFar()) != 1 {
		t.Fatalf("authenticated finish: %+v, %v with %d cloud calls", reply, rpcErr, calls.Load())
	}
}
