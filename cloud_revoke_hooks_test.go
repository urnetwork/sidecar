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
	if !core.cloudRevokeConfigLive(client, state, networkId, follower, nil) {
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
	go func() { result <- core.cloudRevokeConfigLive(client, state, networkId, follower, nil) }()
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
			// the check may pass here again after a wait for another lock
			select {
			case atFollower <- struct{}{}:
			default:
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
	// the check runs again after a wait for another lock, and stops at each place once
	var binding, state sync.Once
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		switch {
		case name == "identity.revoke.cloud.before" && key == world.otherId.String():
			final = true
		case name == "identity.revoke.cloud.binding.before" && key == identity.NetworkId.String() && final:
			binding.Do(func() {
				close(atBinding)
				select {
				case <-resume:
				case <-wait.Done():
				}
			})
		case name == "identity.revoke.cloud.state.wait" && key == identity.NetworkId.String() && final:
			state.Do(func() { close(waiting) })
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

// Runs the cleanup of the revocation landed at landing to its last check, with every fact read and none of the check's
// locks taken, and there runs cross: what other work of the device does at that moment. Where cross answers a release it
// holds a lock of the check, which must wait for it, and release runs once it does. end ends the cleanup's own context.
// Answers what the provider was asked to remove.
func cloudRevokeTestCross(t *testing.T, world *revokeTestWorld, landing *bridge.AuthPin, what string, cross func(end context.CancelFunc) (release func())) []CloudRevokeAttempt {
	t.Helper()
	core := world.sidecar
	var attempts []CloudRevokeAttempt
	t.Cleanup(core.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			attempts = append(attempts, attempt)
			return nil
		},
	}))
	identity, _, scope, err := core.deviceRevokeState()
	if err != nil {
		t.Fatal(err)
	}
	cloud := deviceCloudRevoke{scope: scope, targetId: world.otherId, memberId: world.memberId}
	wait, end := context.WithCancel(cloudRevokeTestWait(t))
	defer end()
	atBinding, bind, atState, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	stop := func(reached chan struct{}, next chan struct{}) {
		close(reached)
		select {
		case <-next:
		case <-wait.Done():
		}
	}
	final := false
	var binding, state sync.Once
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		switch {
		case name == "identity.revoke.cloud.before" && key == world.otherId.String():
			final = true
		case name == "identity.revoke.cloud.binding.before" && key == identity.NetworkId.String() && final:
			binding.Do(func() { stop(atBinding, bind) })
		case name == "identity.revoke.cloud.state.wait" && key == identity.NetworkId.String() && final:
			state.Do(func() { stop(atState, resume) })
		}
	}})
	defer SetTestHooks(nil)
	go func() {
		defer close(done)
		core.runCloudRevoke(wait, cloud, landing)
	}()
	reach := func(reached <-chan struct{}) {
		t.Helper()
		select {
		case <-reached:
		case <-done:
			t.Fatalf("%s: the cleanup ended before its last check", what)
		case <-wait.Done():
			t.Fatalf("%s: the cleanup did not come to its last check", what)
		}
	}
	reach(atBinding)
	func() {
		// held until the check waits for it, and let go before cross takes a lock that comes ahead of it
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		close(bind)
		reach(atState)
	}()
	release := cross(end)
	close(resume)
	if release != nil {
		let := sync.OnceFunc(release)
		defer let()
		awaitTestParked(t, what, "select", "sidecar.recordLockContext < sidecar.(*Sidecar).cloudRevokeVerified", done)
		let()
	}
	awaitTestState(t, what+": the cleanup's end", func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})
	return attempts
}

// What the cleanup of the revocation of world's other device landed at landing asks of the provider, once.
func cloudRevokeTestAttempts(world *revokeTestWorld, landing *bridge.AuthPin) []CloudRevokeAttempt {
	return []CloudRevokeAttempt{{
		NetworkId: world.sidecar.currentIdentity().NetworkId, SidecarId: world.otherId, RevokedAt: landing.GetVersion(),
	}}
}

// The world whose other device stands revoked at the pin of its authority, the landing it answers.
func newStandingCloudRevokeTestWorld(t *testing.T) (*revokeTestWorld, *bridge.AuthPin) {
	t.Helper()
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	return world, world.authority.Pin()
}

// A landed revocation has one check, so other work of the device that holds a lock of it for a moment, as a reader of
// the keychain does at every entry, delays the cleanup and never ends it.
func TestCloudRevokeWaitsOutEachLockOtherWorkHolds(t *testing.T) {
	opened := func(core *Sidecar) *keychain {
		_, opened := core.instance.cloudRevokeNetwork(core.currentIdentity().NetworkId)
		return opened
	}
	for _, held := range []struct {
		name string
		lock func(core *Sidecar) sync.Locker
	}{
		{name: "an enrollment's lock", lock: func(core *Sidecar) sync.Locker { return &core.enrollLock }},
		{name: "the instance's lock", lock: func(core *Sidecar) sync.Locker { return &core.instance.operationLock }},
		{name: "a keychain writer's lock", lock: func(core *Sidecar) sync.Locker { return opened(core).persistLock }},
		{name: "a keychain reader's lock", lock: func(core *Sidecar) sync.Locker { return &opened(core).stateLock }},
		{name: "the authority's lock", lock: func(core *Sidecar) sync.Locker { return &core.authorities.stateLock }},
		{name: "the revoke plans' lock", lock: func(core *Sidecar) sync.Locker { return &core.revokePlans.stateLock }},
	} {
		world, landing := newStandingCloudRevokeTestWorld(t)
		lock := held.lock(world.sidecar)
		attempts := cloudRevokeTestCross(t, world, landing, held.name, func(context.CancelFunc) func() {
			lock.Lock()
			return lock.Unlock
		})
		if want := cloudRevokeTestAttempts(world, landing); !slices.Equal(attempts, want) {
			t.Fatalf("%s: cleanup attempts %v, want %v", held.name, attempts, want)
		}
	}
}

// The verified log's own lock and its follower's are waited out in the same way.
func TestCloudRevokeWaitsOutTheLogsAndItsFollowersLock(t *testing.T) {
	for _, name := range []string{"the follower's lock", "the log's lock"} {
		world, client, landing, net := newNativeCloudRevokeTestLog(t)
		networkId := client.NetworkId()
		follower := &SidecarConfigFollower{
			sidecar: world.sidecar, client: client, networkId: &networkId, ctx: t.Context(),
			state: NewMonitorValue(SidecarConfigFollowerStanding), log: world.sidecar.log,
		}
		world.sidecar.configFollower.Store(follower)
		lock := &follower.stateLock
		if name == "the log's lock" {
			lock = &net.log.stateLock
		}
		attempts := cloudRevokeTestCross(t, world, landing, name, func(context.CancelFunc) func() {
			lock.Lock()
			return lock.Unlock
		})
		if want := cloudRevokeTestAttempts(world, landing); !slices.Equal(attempts, want) {
			t.Fatalf("%s: cleanup attempts %v, want %v", name, attempts, want)
		}
	}
}

// What the holder of a lock changed is read after the wait: a signer suspended meanwhile and an enrollment that ended
// remove nothing.
func TestCloudRevokeReadsItsFactsAnewAfterAWait(t *testing.T) {
	for _, change := range []struct {
		name  string
		apply func(world *revokeTestWorld)
	}{
		{name: "the signer is suspended", apply: func(world *revokeTestWorld) {
			world.authority.edit(func() { world.authority.suspended[world.selfId] = true })
		}},
		{name: "the enrollment ends", apply: func(world *revokeTestWorld) {
			next := world.sidecar.cloudRevokeEnrollment().record
			next.ClientId = NewId()
			next.Generation++
			if err := world.sidecar.instance.RecordNetwork(next); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		world, landing := newStandingCloudRevokeTestWorld(t)
		lock := &world.sidecar.enrollLock
		attempts := cloudRevokeTestCross(t, world, landing, change.name, func(context.CancelFunc) func() {
			lock.Lock()
			change.apply(world)
			return lock.Unlock
		})
		if len(attempts) != 0 {
			t.Fatalf("%s while the check waited, and cleanup ran: %v", change.name, attempts)
		}
	}
}

// The wait ends with the cleanup's context, and leaves the lock to its holder and to whoever comes next.
func TestCloudRevokeEndsItsWaitWithItsContext(t *testing.T) {
	world, landing := newStandingCloudRevokeTestWorld(t)
	lock := &world.sidecar.enrollLock
	unlock := sync.OnceFunc(lock.Unlock)
	attempts := cloudRevokeTestCross(t, world, landing, "a lock that is never let go", func(end context.CancelFunc) func() {
		lock.Lock()
		t.Cleanup(unlock)
		return end
	})
	if len(attempts) != 0 {
		t.Fatalf("the cleanup's context ended, and cleanup ran: %v", attempts)
	}
	unlock()
	awaitTestState(t, "the lock free again", func() bool {
		if !lock.TryLock() {
			return false
		}
		lock.Unlock()
		return true
	})
}

// An entry that lands between the check's read of the log and its last look at it, one that says nothing of this
// revocation, has the check read the log anew: cleanup runs, once.
func TestCloudRevokeReadsTheLogAnewWhereItMovedOn(t *testing.T) {
	world, client, landing, net := newNativeCloudRevokeTestLog(t)
	attempts := cloudRevokeTestCross(t, world, landing, "a later entry", func(context.CancelFunc) func() {
		read := client.State()
		net.admitDevice(net.owner, net.device("a device admitted later", net.ownerMemberId), 0)
		if client.State() == read {
			t.Fatal("the fixture's log did not move on")
		}
		return nil
	})
	if want := cloudRevokeTestAttempts(world, landing); !slices.Equal(attempts, want) {
		t.Fatalf("cleanup attempts %v, want %v", attempts, want)
	}
}
