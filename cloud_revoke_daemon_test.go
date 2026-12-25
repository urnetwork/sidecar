//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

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
		if !world.sidecar.cloudRevokeConfigLive(client, state, networkId, follower, nil) {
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
				if world.sidecar.cloudRevokeConfigLive(client, state, networkId, follower, nil) {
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
		if world.sidecar.cloudRevokeConfigLive(client, state, networkId, follower, nil) {
			t.Fatalf("%s: cloud authority outlived its follower", scenario)
		}
	}
}

func newNativeCloudRevokeTestWorld(t *testing.T) (*revokeTestWorld, *ConfigClient, *bridge.AuthPin) {
	t.Helper()
	world, client, pin, _ := newNativeCloudRevokeTestLog(t)
	return world, client, pin
}

// That world with the network whose log its client reads, for a test that moves the log on.
func newNativeCloudRevokeTestLog(t *testing.T) (*revokeTestWorld, *ConfigClient, *bridge.AuthPin, *testConfigNet) {
	t.Helper()
	world := newCloudRevokeTestWorld(t)
	net := newTestConfigNet(t)
	target := net.device("cloud revocation target", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	landed := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(target, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	unusedSeed, clientSeed := testBindingSeeds()
	clear(unusedSeed)
	keys := &sidecarIdentityKeys{identitySeed: net.owner.key.Seed(), clientKeySeed: clientSeed}
	defer keys.erase()
	core := world.sidecar
	identity := cloudRevokeTestWriteBinding(t, core, &SidecarIdentity{
		NetworkId: net.networkId, SidecarId: net.owner.sidecarId, ClientId: NewId(), Generation: 1,
	}, keys)
	cloudRevokeTestEnroll(t, core, identity)
	world.otherId, world.memberId = target.sidecarId, target.memberId
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	// Authority installation subscribes to entries on this client while the fixture keeps the verified log fixed.
	client := &ConfigClient{
		args:      &ConfigClientArgs{NetworkId: net.networkId},
		ctx:       ctx,
		cancel:    cancel,
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](),
	}
	client.configLog.Store(net.log)
	t.Cleanup(core.InstallAuthority(client.Authority()))
	return world, client, landed.Pin, net
}

// ConfigClient.Authority also supports direct installation, with no managed follower.
func TestCloudRevokeLiveDirectlyInstalledAuthority(t *testing.T) {
	world, client, pin := newNativeCloudRevokeTestWorld(t)
	core := world.sidecar
	var calls []CloudRevokeAttempt
	t.Cleanup(core.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls = append(calls, attempt)
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := core.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].RevokedAt != pin.GetVersion() {
		t.Fatalf("standalone authority did not authorize the verified retry: %+v", calls)
	}
	client.Close()
	plan = cloudRevokeTestPreview(t, world, true)
	if _, err := core.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil || len(calls) != 1 {
		t.Fatalf("closed standalone authority: %v with %d cloud calls", err, len(calls))
	}
}

// The case: acknowledged during local commit.
func TestCloudRevokeKeepsTimelyApplyAcrossDeadlineAcknowledgedDuringLocalCommit(t *testing.T) {
	cloudRevokeTestTimelyApplyAcrossDeadline(t, "acknowledged during local commit")
}

// The case: applied before lost reply.
func TestCloudRevokeKeepsTimelyApplyAcrossDeadlineAppliedBeforeLostReply(t *testing.T) {
	cloudRevokeTestTimelyApplyAcrossDeadline(t, "applied before lost reply")
}

// The signed deadline bounds acceptance of the entry. The issuing call can use a timely exact apply when
// its synchronous local commit or its post reply takes longer.
// Each case runs past the deadline at one point of the issuing call.
func cloudRevokeTestTimelyApplyAcrossDeadline(t *testing.T, scenario string) {
	world := newCloudRevokeTestWorld(t)
	core := world.sidecar
	clock := newPresenceActTestClock()
	core.clock = clock
	core.settings.StatementTimeout = 2 * time.Minute
	advancePastDeadline := func() { clock.advance(core.settings.StatementTimeout + time.Second) }
	attempts := make(chan CloudRevokeAttempt, 1)
	local := newRevokeTestEffects()
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: local,
		remove: func(attempt CloudRevokeAttempt) error {
			attempts <- attempt
			return nil
		},
	}
	var applied *bridge.AuthPin
	if scenario == "acknowledged during local commit" {
		effects.localCommit = func(sidecarId Id, pin *bridge.AuthPin) {
			applied = pin
			cloudRevokeTestApply(t, world, sidecarId, pin)
			advancePastDeadline()
		}
	} else {
		world.deltaApi.answers = []string{"lost"}
		api, err := newSidecarApi(core.settings, &cloudRevokeTestTransport{
			delta: world.deltaApi,
			before: func() {
				posts := world.posted(t)
				entry := world.apply(func(entry *SidecarAuthorityEntry) {
					world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
					cloudRevokeTestEffect(entry, posts[0], world.selfId)
				})
				applied = entry.Pin
				advancePastDeadline()
			},
		}, world.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		api.SetByJwt("a-synthetic-token-for-the-timely-apply-fixture")
		core.sidecarApi = api
	}
	t.Cleanup(core.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	_, err := core.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if (scenario == "acknowledged during local commit" && err != nil) ||
		(scenario == "applied before lost reply" && !errors.Is(err, ErrSidecarActPending)) {
		t.Fatalf("unexpected post result: %v", err)
	}
	select {
	case attempt := <-attempts:
		if applied == nil || attempt.SidecarId != world.otherId || attempt.RevokedAt != applied.GetVersion() {
			t.Fatalf("cleanup used the wrong entry: %+v", attempt)
		}
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the timely exact apply was lost at the deadline")
	}
	core.revokePlans.stateLock.Lock()
	remaining := len(core.revokeWatches.watches)
	core.revokePlans.stateLock.Unlock()
	if calls, _ := local.snapshot(); remaining != 0 || !slices.Equal(calls, []string{"commit", "track"}) {
		t.Fatalf("timely apply left %d subscriptions and local effects %v", remaining, calls)
	}
}

// An old direct watch can have no follower events after its authority is detached. Its signed deadline still
// retires it in an idle instance.
func TestCloudRevokeDetachedWatchExpiresWithoutAnApply(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	clock := newPresenceActTestClock()
	world.sidecar.clock = clock
	world.sidecar.settings.StatementTimeout = time.Minute
	var calls int
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.sidecar.InstallAuthority(nil))
	watchCount := func() int {
		world.sidecar.revokePlans.stateLock.Lock()
		defer world.sidecar.revokePlans.stateLock.Unlock()
		return len(world.sidecar.revokeWatches.watches)
	}
	clock.advance(time.Minute - time.Second)
	if watchCount() != 1 {
		t.Fatal("watch did not survive until its signed deadline")
	}
	clock.advance(time.Second)
	if watchCount() != 0 || calls != 0 {
		t.Fatalf("expired watch retained %d watches and made %d cloud calls", watchCount(), calls)
	}
}
