//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The authority can withdraw standing without a reinstall while the final admission verifies the keychain.
func TestCloudRevokeRechecksAlternateAuthorityAtFinalAdmission(t *testing.T) {
	suspendSigner := func(world *revokeTestWorld) {
		world.authority.edit(func() { world.authority.suspended[world.selfId] = true })
	}
	for _, scenario := range []struct {
		name        string
		readReceipt bool
		change      func(*revokeTestWorld)
		wantCalls   int32
	}{
		{name: "unchanged snapshot", wantCalls: 1},
		{name: "signer suspended", change: suspendSigner},
		{name: "target revocation changes", change: func(world *revokeTestWorld) {
			world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt-- })
		}},
		{name: "retry requires presence", change: func(world *revokeTestWorld) {
			world.authority.edit(func() {
				world.authority.liveKeys = []*bridge.KeyRow{{Signer: world.selfId.Bytes(), Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE}}
				world.authority.covered[bridge.SignedType_SIGNED_KEY_REVOKE] = true
			})
		}},
		{name: "signer suspended during receipt recheck", readReceipt: true, change: suspendSigner},
	} {
		func() {
			world := newCloudRevokeTestWorld(t)
			core := world.sidecar
			world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
			networkId := core.currentIdentity().NetworkId
			authority, version := core.revokeAuthority()
			var checking atomic.Bool
			var calls atomic.Int32
			effects := &cloudRevokeTestEffects{
				revokeTestEffects: newRevokeTestEffects(),
				remove: func(CloudRevokeAttempt) error {
					calls.Add(1)
					return nil
				},
			}
			if scenario.readReceipt {
				effects.confirmation = func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
					checking.Store(true)
					return attempt, nil
				}
			}
			t.Cleanup(core.InstallRevokeEffects(effects))
			var plan *DeviceRevokePlan
			if !scenario.readReceipt {
				plan = cloudRevokeTestPreview(t, world, true)
			}
			wait := cloudRevokeTestWait(t)
			atBinding, advance := make(chan struct{}, 1), make(chan struct{})
			var release sync.Once
			resume := func() { release.Do(func() { close(advance) }) }
			defer resume()
			SetTestHooks(&TestHooks{Barrier: func(name, key string) {
				if name == "identity.revoke.cloud.before" && key == world.otherId.String() {
					checking.Store(true)
				}
				if name == "identity.revoke.cloud.binding.before" && key == networkId.String() && checking.CompareAndSwap(true, false) {
					atBinding <- struct{}{}
					select {
					case <-advance:
					case <-wait.Done():
					}
				}
			}})
			defer SetTestHooks(nil)
			type result struct {
				plan       *DeviceRevokePlan
				revocation *DeviceRevocation
				err        error
			}
			done := make(chan result, 1)
			go func() {
				if scenario.readReceipt {
					preview, err := core.PreviewDeviceRevoke(wait, world.otherId, DeviceRevokeLost, time.Time{}, 0)
					done <- result{plan: preview, err: err}
				} else {
					revocation, err := core.RevokeDevicePlan(wait, plan.PlanId, nil, SidecarActConfirmed, nil)
					done <- result{revocation: revocation, err: err}
				}
			}()
			select {
			case <-atBinding:
			case answer := <-done:
				t.Fatalf("%s: operation completed before the final binding check: %+v", scenario.name, answer)
			case <-wait.Done():
				t.Fatalf("%s: operation did not reach the final binding check", scenario.name)
			}
			if scenario.change != nil {
				scenario.change(world)
			}
			if current, currentVersion := core.revokeAuthority(); current != authority || currentVersion != version || current.Pin().GetVersion() != world.n {
				t.Fatalf("%s: fixture changed the installed authority or its pin", scenario.name)
			}
			resume()
			select {
			case answer := <-done:
				if answer.err != nil || calls.Load() != scenario.wantCalls {
					t.Fatalf("%s: operation returned %v and made %d removal calls, want %d", scenario.name, answer.err, calls.Load(), scenario.wantCalls)
				}
				if scenario.readReceipt {
					if answer.plan == nil || !slices.ContainsFunc(answer.plan.Items, func(item DeviceRevokeItem) bool {
						return item.Kind == DeviceRevokeKindCloudAccess && item.Position == world.n
					}) {
						t.Fatalf("%s: the stale authority hid cloud access: %+v", scenario.name, answer.plan)
					}
				} else if answer.revocation == nil || answer.revocation.Entry.GetVersion() != world.n {
					t.Fatalf("%s: the standing revocation changed: %+v", scenario.name, answer.revocation)
				}
			case <-wait.Done():
				t.Fatalf("%s: operation did not finish after the authority check resumed", scenario.name)
			}
		}()
	}
}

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
	if !core.cloudRevokeConfigLive(client, state, networkId, follower, true) {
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
	go func() { result <- core.cloudRevokeConfigLive(client, state, networkId, follower, true) }()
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

// The case: instance locks.
func TestCloudRevokeRechecksOwnerAndEffectAfterNativeWaitInstanceLocks(t *testing.T) {
	cloudRevokeTestRecheckAfterNativeWait(t, "instance locks")
}

// The case: network row changes.
func TestCloudRevokeRechecksOwnerAndEffectAfterNativeWaitNetworkRowChanges(t *testing.T) {
	cloudRevokeTestRecheckAfterNativeWait(t, "network row changes")
}

// The case: binding changes.
func TestCloudRevokeRechecksOwnerAndEffectAfterNativeWaitBindingChanges(t *testing.T) {
	cloudRevokeTestRecheckAfterNativeWait(t, "binding changes")
}

// The case: adapter changes during receipt.
func TestCloudRevokeRechecksOwnerAndEffectAfterNativeWaitAdapterChangesDuringReceipt(t *testing.T) {
	cloudRevokeTestRecheckAfterNativeWait(t, "adapter changes during receipt")
}

// Each case changes one owner or effect fact while the final check waits on the follower lock, and expects no provider call.
func cloudRevokeTestRecheckAfterNativeWait(t *testing.T, scenario string) {
	world, client, pin := newNativeCloudRevokeTestWorld(t)
	core := world.sidecar
	original := core.cloudRevokeEnrollment()
	networkId := client.NetworkId()
	follower := &SidecarConfigFollower{
		sidecar: core, client: client, networkId: &networkId, ctx: t.Context(),
		state: NewMonitorValue(SidecarConfigFollowerStanding), log: core.log,
	}
	core.configFollower.Store(follower)
	wait := cloudRevokeTestWait(t)
	beforeFinal, advance, atFollower := make(chan struct{}, 1), make(chan struct{}), make(chan struct{}, 1)
	var checking atomic.Bool
	ready := func() {
		select {
		case beforeFinal <- struct{}{}:
		case <-wait.Done():
		}
		select {
		case <-advance:
		case <-wait.Done():
		}
	}
	var calls atomic.Int32
	remove := func(CloudRevokeAttempt) error {
		calls.Add(1)
		return nil
	}
	effects := &cloudRevokeTestEffects{revokeTestEffects: newRevokeTestEffects(), remove: remove}
	readingReceipt := scenario == "adapter changes during receipt"
	if readingReceipt {
		effects.confirmation = func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			ready()
			return attempt, nil
		}
	}
	t.Cleanup(core.InstallRevokeEffects(effects))
	var plan *DeviceRevokePlan
	if !readingReceipt {
		plan = cloudRevokeTestPreview(t, world, true)
	}
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if !readingReceipt && name == "identity.revoke.cloud.before" && key == world.otherId.String() {
			ready()
		}
		if checking.Load() && name == "identity.revoke.cloud.follower.before" && key == networkId.String() {
			select {
			case atFollower <- struct{}{}:
			case <-wait.Done():
			}
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	type result struct {
		plan       *DeviceRevokePlan
		revocation *DeviceRevocation
		err        error
	}
	done := make(chan result, 1)
	go func() {
		if readingReceipt {
			preview, err := core.PreviewDeviceRevoke(wait, world.otherId, DeviceRevokeLost, time.Time{}, 0)
			done <- result{plan: preview, err: err}
		} else {
			revocation, err := core.RevokeDevicePlan(wait, plan.PlanId, nil, SidecarActConfirmed, nil)
			done <- result{revocation: revocation, err: err}
		}
	}()
	select {
	case <-beforeFinal:
	case answer := <-done:
		t.Fatalf("operation did not reach the final check: %+v", answer)
	case <-wait.Done():
		t.Fatal("operation did not reach the final check")
	}
	follower.stateLock.Lock()
	var unlock sync.Once
	defer unlock.Do(follower.stateLock.Unlock)
	checking.Store(true)
	close(advance)
	select {
	case <-atFollower:
	case <-wait.Done():
		t.Fatal("final check did not reach the held follower lock")
	}
	switch scenario {
	case "instance locks":
		core.instance.Lock()
	case "network row changes":
		next := original.record
		next.ClientId = NewId()
		next.Generation++
		if err := core.instance.RecordNetwork(next); err != nil {
			t.Fatal(err)
		}
	case "binding changes":
		secrets := core.instance.secrets(networkId, sidecarCoreSecretsNamespace)
		binding, err := loadSidecarIdentity(secrets)
		if err != nil {
			t.Fatal(err)
		}
		defer binding.keys.erase()
		next := original.identity.clone()
		next.ClientId = NewId()
		next.Generation++
		cloudRevokeTestWriteBinding(t, core, next, binding.keys)
	case "adapter changes during receipt":
		t.Cleanup(core.InstallRevokeEffects(&cloudRevokeTestEffects{revokeTestEffects: newRevokeTestEffects(), remove: remove}))
	}
	if !original.matchesBinding(core.currentIdentity()) {
		t.Fatal("the host cache reconciled during the fixture")
	}
	unlock.Do(follower.stateLock.Unlock)
	select {
	case answer := <-done:
		if answer.err != nil || calls.Load() != 0 {
			t.Fatalf("operation returned %v with %d provider calls", answer.err, calls.Load())
		}
		checking.Store(false)
		if readingReceipt {
			open := false
			if answer.plan == nil {
				t.Fatal("receipt check returned no preview")
			}
			for _, item := range answer.plan.Items {
				if item.Kind == DeviceRevokeKindCloudAccess && item.Position == pin.GetVersion() {
					open = true
				}
			}
			if !open {
				t.Fatal("the retired adapter's receipt hid the open item")
			}
		} else {
			if answer.revocation == nil || answer.revocation.Entry.GetVersion() != pin.GetVersion() {
				t.Fatalf("the standing result changed: %+v", answer.revocation)
			}
			cloudRevokeTestPreview(t, world, true)
		}
	case <-wait.Done():
		t.Fatal("operation did not finish after the mutation")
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

// A reader can sample the selected device after the watch took its snapshot. It does not consume the
// authorization. A suspension while waiting for that same reader does.
func TestCloudRevokeWaitsForStateReader(t *testing.T) {
	cloudRevokeTestStateReader(t, false)
}

// A new authority judgment still refuses the attempt after the device lock becomes available.
func TestCloudRevokeRefusesSuspensionWhileWaitingForStateReader(t *testing.T) {
	cloudRevokeTestStateReader(t, true)
}

// Hold the sidecar state lock between the binding read and the last provider admission. The old path
// returns from runCloudRevoke without invoking the provider. No elapsed time decides the ordering.
func cloudRevokeTestStateReader(t *testing.T, suspend bool) {
	t.Helper()
	world := newCloudRevokeTestWorld(t)
	core := world.sidecar
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var attempts []CloudRevokeAttempt
	t.Cleanup(core.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			attempts = append(attempts, attempt)
			return nil
		},
	}))
	identity, authority, scope, err := core.deviceRevokeState()
	if err != nil {
		t.Fatal(err)
	}
	cloud := deviceCloudRevoke{scope: scope, targetId: world.otherId, memberId: world.memberId}
	atBinding, resume, waiting, done := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	wait := cloudRevokeTestWait(t)
	final := false
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		switch {
		case name == "identity.revoke.cloud.before" && key == world.otherId.String():
			final = true
		case name == "identity.revoke.cloud.binding.before" && key == identity.NetworkId.String() && final:
			close(atBinding)
			select {
			case <-resume:
			case <-wait.Done():
			}
		case name == "identity.revoke.cloud.state.wait" && key == identity.NetworkId.String() && final:
			close(waiting)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	go func() {
		defer close(done)
		core.runCloudRevoke(wait, cloud, authority.Pin())
	}()
	select {
	case <-atBinding:
	case <-done:
		t.Fatal("the applied revocation never reached the final provider check")
	case <-wait.Done():
		t.Fatal("the applied revocation stalled before the binding check")
	}
	func() {
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		close(resume)
		select {
		case <-waiting:
		case <-done:
			t.Fatal("a state reader consumed the applied revocation before provider cleanup")
		case <-wait.Done():
			t.Fatal("the provider admission did not reach the state reader")
		}
		if suspend {
			world.authority.edit(func() { world.authority.suspended[world.selfId] = true })
		}
	}()
	select {
	case <-done:
	case <-wait.Done():
		t.Fatal("provider cleanup did not finish after the reader released the state")
	}
	want := []CloudRevokeAttempt{{NetworkId: identity.NetworkId, SidecarId: world.otherId, RevokedAt: world.n}}
	if suspend {
		want = nil
	}
	if !slices.Equal(attempts, want) {
		t.Fatalf("after the state reader, cleanup attempts %v, want %v", attempts, want)
	}
}
