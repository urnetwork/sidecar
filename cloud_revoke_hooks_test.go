//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A client can close while the revocation is queued to take the still-standing follower's lock.
func TestCloudRevokeNativeAuthorityRechecksAfterFollowerLockWait(t *testing.T) {
	core := newCloudRevokeTestWorld(t).sidecar
	net := newTestConfigNet(t)
	networkId := net.networkId
	clientCtx, cancelClient := context.WithCancel(t.Context())
	t.Cleanup(cancelClient)
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: networkId}, ctx: clientCtx, cancel: cancelClient}
	client.configLog.Store(net.log)
	state := client.State()
	follower := &SidecarConfigFollower{
		sidecar: core, client: client, networkId: &networkId, ctx: t.Context(),
		state: NewMonitorValue(SidecarConfigFollowerStanding), log: core.log,
	}
	core.configFollower.Store(follower)
	if !core.cloudRevokeConfigLive(client, state, networkId) {
		t.Fatal("the fixture did not start with a live client")
	}
	reached := make(chan struct{}, 1)
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if name == "identity.revoke.cloud.follower.before" && key == networkId.String() {
			reached <- struct{}{}
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	follower.stateLock.Lock()
	var unlock sync.Once
	defer unlock.Do(follower.stateLock.Unlock)
	result := make(chan bool, 1)
	go func() { result <- core.cloudRevokeConfigLive(client, state, networkId) }()
	wait := cloudRevokeTestWait(t)
	select {
	case <-reached:
	case <-wait.Done():
		t.Fatal("the check did not reach the follower's held lock")
	}
	client.Close()
	unlock.Do(follower.stateLock.Unlock)
	select {
	case live := <-result:
		if live {
			t.Fatal("the closed client passed the queued follower check")
		}
	case <-wait.Done():
		t.Fatal("the liveness check did not finish after the lock was released")
	}
}

// Pair has written the next signed binding at this barrier but has yet to commit the network row. A standing
// cloud retry cannot use the old cached enrollment during that interval.
func TestCloudRevokeStandingRetryRefusedWhilePairWritesBinding(t *testing.T) {
	pair := newPairTestWorld(t)
	identity := pair.sidecar.currentIdentity()
	if err := pair.sidecar.CloseAndWait(cloudRevokeTestWait(t)); err != nil {
		t.Fatal(err)
	}
	// Keep a real enrolled store and the stock Pair path. Leave the reconciler stopped so only Pair can
	// move the binding during the test.
	core := newSidecarBase(nil, pair.sidecar.settings)
	core.instance, core.ctx = pair.instance, t.Context()
	networkId := identity.NetworkId
	core.networkId, core.identity = &networkId, identity
	core.coreSecrets = core.instance.secrets(networkId, sidecarCoreSecretsNamespace)
	if !core.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!core.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: identity.Generation}) {
		t.Fatal("could not restore the first enrollment in the fixture")
	}
	byJwt, err := loadSidecarByJwt(core.coreSecrets)
	if err != nil {
		t.Fatal(err)
	}
	api, err := newSidecarApi(core.settings, pair.api, core.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(byJwt)
	core.sidecarApi = api
	original := core.cloudRevokeEnrollment()
	if original.identity == nil {
		t.Fatal("the pairing fixture has no committed enrollment")
	}
	base := newTestActAuthority()
	world := &revokeTestWorld{
		sidecar: core, authority: newRevokeTestAuthority(base),
		selfId: original.identity.SidecarId, otherId: NewId(), memberId: NewId(), n: base.Pin().GetVersion(),
	}
	world.admit(world.selfId, world.memberId, 3)
	world.admit(world.otherId, world.memberId, 7)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	world.authority.edit(func() { world.authority.consents[[2]Id{world.selfId, world.memberId}] = true })
	cloudRevokeTestInstallAuthority(t, world)
	var calls atomic.Int32
	t.Cleanup(core.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls.Add(1)
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	reached, release := make(chan struct{}, 1), make(chan struct{})
	var releaseOnce sync.Once
	releasePair := func() { releaseOnce.Do(func() { close(release) }) }
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if name == "keys.record_network.before" && key == original.identity.NetworkId.String() {
			reached <- struct{}{}
			<-release
		}
	}})
	t.Cleanup(func() {
		releasePair()
		SetTestHooks(nil)
	})
	wait := cloudRevokeTestWait(t)
	pairDone := make(chan error, 1)
	token := testPairChildToken(original.identity.NetworkId, NewId(), true)
	go func() { pairDone <- core.Pair(wait, token) }()
	select {
	case <-reached:
	case err := <-pairDone:
		t.Fatalf("Pair completed before the network-record barrier: %v", err)
	case <-wait.Done():
		t.Fatal("Pair did not reach the network-record barrier")
	}
	if !original.matches(core.cloudRevokeEnrollment()) || core.BoundGeneration() != original.identity.Generation+1 {
		t.Fatal("the fixture did not keep the old cache beside the next signed keychain binding")
	}
	revokeDone := make(chan error, 1)
	go func() {
		_, err := core.RevokeDevicePlan(wait, plan.PlanId, nil, SidecarActConfirmed, nil)
		revokeDone <- err
	}()
	select {
	case err := <-revokeDone:
		if err != nil || calls.Load() != 0 {
			t.Fatalf("standing retry during Pair: %v with %d cloud calls", err, calls.Load())
		}
	case <-wait.Done():
		t.Fatal("the cloud retry did not refuse while Pair owned enrollment")
	}
	releasePair()
	select {
	case err := <-pairDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-wait.Done():
		t.Fatal("Pair did not finish after the barrier was released")
	}
}
