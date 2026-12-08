//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Both phases use current policy, even if the authority installation stayed the same while the app waited or
// while the effect read the local confirmation.
func TestCloudRevokeStandingRetryRechecksPresence(t *testing.T) {
	for _, stage := range []string{"before Finish", "during confirmation read"} {
		world := newPresenceActTestWorld(t)
		cloudRevokeTestEnroll(t, world.sidecar, world.sidecar.currentIdentity())
		cloudRevokeTestInstallAuthority(t, world.revokeTestWorld)
		world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
		if stage == "during confirmation read" {
			world.addAppKey(t)
		}
		var afterBegin atomic.Bool
		var reads, calls atomic.Int32
		t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
			revokeTestEffects: newRevokeTestEffects(),
			confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
				if stage == "during confirmation read" && afterBegin.Load() {
					reads.Add(1)
					world.authority.edit(func() { world.authority.covered[bridge.SignedType_SIGNED_KEY_REVOKE] = true })
				}
				return CloudRevokeAttempt{}, nil
			},
			remove: func(attempt CloudRevokeAttempt) error {
				calls.Add(1)
				return nil
			},
		}))
		begin := world.beginRevoke(t, world.previewOther(t))
		if len(begin.Countersigned) != 0 || calls.Load() != 0 {
			t.Fatalf("%s: retry did not start uncovered", stage)
		}
		if stage == "before Finish" {
			world.addAppKey(t, bridge.SignedType_SIGNED_KEY_REVOKE)
		}
		afterBegin.Store(true)
		reply := &DaemonDevicesRevokeReply{}
		if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
			reply.Position != world.n || calls.Load() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
			t.Fatalf("%s: standing retry answered %+v, %v with %d cloud calls", stage, reply, rpcErr, calls.Load())
		}
		if stage == "during confirmation read" && reads.Load() != 1 {
			t.Fatal("the standing retry never reached the confirmation read")
		}
	}
}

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
			cloudRevokeTestApply(t, world.revokeTestWorld, sidecarId, pin)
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

// The native authority retains its verified state on stop. A refused genesis also ends its authority while
// the synchronous alarm is still running.
func TestCloudRevokeNativeAuthorityRequiresLiveFollower(t *testing.T) {
	for _, scenario := range []string{"closed client", "refused genesis"} {
		world := newCloudRevokeTestWorld(t)
		net := newTestConfigNet(t)
		networkId := net.networkId
		clientCtx, cancelClient := context.WithCancel(t.Context())
		defer cancelClient()
		followerCtx, cancelFollower := context.WithCancel(t.Context())
		defer cancelFollower()
		client := &ConfigClient{args: &ConfigClientArgs{NetworkId: networkId}, ctx: clientCtx, cancel: cancelClient}
		client.configLog.Store(net.log)
		state := client.State()
		follower := &SidecarConfigFollower{
			sidecar: world.sidecar, client: client, networkId: &networkId, ctx: followerCtx, cancel: cancelFollower,
			state: NewMonitorValue(SidecarConfigFollowerStanding), log: world.sidecar.log,
		}
		world.sidecar.configFollower.Store(follower)
		if !world.sidecar.cloudRevokeConfigLive(client, state, networkId) {
			t.Fatalf("%s: fixture did not start with live authority", scenario)
		}
		switch scenario {
		case "closed client":
			client.Close()
		case "refused genesis":
			var observed bool
			t.Cleanup(world.sidecar.AddEventCallback(func(event SidecarEvent) {
				if event.Kind != SidecarEventHeadAlarm {
					return
				}
				observed = true
				if client.ctx.Err() != nil || follower.state.Value() != SidecarConfigFollowerStanding {
					t.Fatal("alarm did not run in the pre-close refusal window")
				}
				if world.sidecar.cloudRevokeConfigLive(client, state, networkId) {
					t.Fatal("refused genesis retained cloud authority during its alarm")
				}
			}))
			follower.refuseGenesis([32]byte{1}, [32]byte{2})
			if !observed {
				t.Fatal("refused genesis did not emit the alarm")
			}
		}
		if client.State() != state || client.Fork() != nil {
			t.Fatalf("%s: fixture lost the retained state that requires a separate liveness check", scenario)
		}
		if world.sidecar.cloudRevokeConfigLive(client, state, networkId) {
			t.Fatalf("%s: cloud authority outlived its follower", scenario)
		}
	}
}
