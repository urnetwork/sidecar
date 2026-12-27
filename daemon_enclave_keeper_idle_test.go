//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !ios_extension && !sidecar_http && !sidecar_page

// An enclave's keeper holds its daemon's keychain open and the daemon
// up. A daemon that keeps nothing locks and idles out as ever.
package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A computer nobody uses goes on keeping an enclave that names it: its
// keychain stays open and its daemon up. A read that fails changes
// nothing. An enclave that names another device or none holds nothing.
func TestEnclaveKeeperDaemonStaysAwake(t *testing.T) {
	world, lifecycle, directory := testEnclaveHousekeeping(t)
	instance, instanceClock, _ := autoLockInstance(t)
	clock := newTokenTestClock()
	clock.now = instanceClock.now()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock, settings.AutoSpawned = clock, true
	})
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Enclave = DefaultEnclaveSettings()
	settings.Enclave.Client.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		return nil, nil, ErrEnclaveNoProvider
	}
	deviceInstance, enrollment := newTestEnrolledInstance(t)
	device := newTestRunningSidecar(t, deviceInstance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, device, func(status SidecarStatus) bool { return status.State != SidecarStateLocked })
	if err := started.daemon.AddSidecar(enrollment.networkId, device); err != nil {
		t.Fatal(err)
	}
	keeper, _ := started.daemon.enclaveKeepers[enrollment.networkId].(*daemonEnclaveKeeper)
	if keeper == nil {
		t.Fatal("the daemon keeps no enclave")
	}
	started.daemon.ServeKeychain(instance, "")
	pass := func() error {
		return lifecycle.Housekeep(keeper.housekeeping(t.Context(), func() bool { return true }, nil))
	}
	nameKeeper := func(id *Id) {
		t.Helper()
		read, err := world.keeper.Store.Read(t.Context(), world.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		file := *read.File
		file.Keeper = id
		if _, err := world.keeper.Store.Write(t.Context(), read, &file); err != nil {
			t.Fatal(err)
		}
	}
	// eleven minutes in which nobody asks the daemon anything
	requireAwake := func(when string, want bool) {
		t.Helper()
		instanceClock.advance(11 * time.Minute)
		clock.Advance(11 * time.Minute)
		fireTimer(instanceClock)
		if exits := started.daemon.ShouldIdleExit(); exits == want {
			t.Fatalf("%s the idle daemon exits: %v", when, exits)
		}
		if want {
			awaitHeldOpen(t, instance, instanceClock, "an enclave's keeper")
			return
		}
		awaitState(t, instance, SidecarInstanceLocked)
		if !instance.Reopen() {
			t.Fatal("the keychain does not open again")
		}
		awaitTimer(t, instanceClock)
	}
	self, err := world.keeper.Store.args.Self()
	if err != nil {
		t.Fatal(err)
	}

	// while the daemon is not idle yet, since one that keeps nothing exits as soon as it is
	other := testConfigId("another keeper")
	for _, named := range []*Id{&other, &self, nil, &self} {
		nameKeeper(named)
		if err := pass(); err != nil || keeper.Active() != (named == &self) {
			t.Fatalf("an enclave that names %v as its keeper: active %v, %v", named, keeper.Active(), err)
		}
	}
	requireAwake("named as the keeper,", true)
	directory.head++
	if pass() == nil {
		t.Fatal("a torn directory was read")
	}
	directory.head--
	requireAwake("after a read that failed,", true)
	nameKeeper(nil)
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	requireAwake("with no keeper named,", false)
}

// Being offline leaves a keeper as it was, since the enclave still names
// it. A verified state in which it is suspended ends its keeping.
func TestEnclaveKeeperDaemonEndsWithItsStanding(t *testing.T) {
	world := newTestEnclaveAdmitWorld(t, false, 0)
	t.Cleanup(world.sidecar.InstallAuthority(&testCloudEnclaveAuthority{testActAuthority: newTestActAuthority(), net: world.net}))
	identity := world.sidecar.currentIdentity()
	keeper := &daemonEnclaveKeeper{daemon: &Daemon{}, device: world.sidecar, network: world.net.log.State().NetworkId(), ctx: t.Context()}
	keeper.keeps.Store(true)
	if keeper.current(t.Context(), identity) {
		t.Fatal("a device no daemon hosts runs a pass")
	}
	keeper.pass(t.Context(), identity)
	if !keeper.Active() {
		t.Fatal("a pass that could not run ended the keeping")
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: world.net.header(), Subject: identity.SidecarId.Bytes(), SuspendId: aclTestSuspendId("the keeper"),
	})
	keeper.pass(t.Context(), identity)
	if keeper.Active() {
		t.Fatal("a suspended device goes on keeping")
	}
}

// A computer that starts again with no network, as after a power cut,
// goes on keeping by what its last pass read, which stands in its
// keychain. One that kept nothing then keeps nothing.
func TestEnclaveKeeperDaemonRemembersItsKeeping(t *testing.T) {
	started := startTestDaemon(t, nil)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Enclave = DefaultEnclaveSettings()
	settings.Enclave.Client.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		return nil, nil, ErrEnclaveNoProvider
	}
	instance, enrollment := newTestEnrolledInstance(t)
	device := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, device, func(status SidecarStatus) bool { return status.State != SidecarStateLocked })
	// the keeper of a daemon that starts, its generation begun and no
	// pass of it able to read anything
	restart := func() *daemonEnclaveKeeper {
		t.Helper()
		started.daemon.RemoveSidecar(enrollment.networkId)
		if err := started.daemon.AddSidecar(enrollment.networkId, device); err != nil {
			t.Fatal(err)
		}
		keeper, _ := started.daemon.enclaveKeepers[enrollment.networkId].(*daemonEnclaveKeeper)
		if keeper == nil {
			t.Fatal("the daemon keeps no enclave")
		}
		if err := keeper.Attach(&SidecarEnv{
			Ctx: t.Context(), Identity: device.currentIdentity(), Secrets: instance.secrets(enrollment.networkId, keeper.Name()),
		}); err != nil {
			t.Fatal(err)
		}
		return keeper
	}
	if restart().Active() {
		t.Fatal("a device no pass ever ran on keeps an enclave")
	}
	for _, keeps := range []bool{true, false, true, true, false} {
		var kept []*EnclaveKept
		if keeps {
			kept = []*EnclaveKept{{EnclaveId: testConfigId("the enclave"), Name: "build"}}
		}
		restart().setKept(kept)
		keeper := restart()
		if keeper.Active() != keeps {
			t.Fatalf("started again after a pass that read %v, the keeper is active: %v", keeps, !keeps)
		}
		if names := keeper.remembered(); len(names) != len(kept) || keeps && (names[0].Name != "build" || names[0].NetworkId != enrollment.networkId) {
			t.Fatalf("started again, it remembers %d enclaves of %d", len(names), len(kept))
		}
	}
	// what a daemon of an earlier release recorded names nothing
	if err := instance.secrets(enrollment.networkId, restart().Name()).Put(daemonEnclaveKeeperRecordName, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if keeper := restart(); !keeper.Active() || len(keeper.remembered()) != 0 {
		t.Fatal("an earlier release's record was dropped")
	}
}
