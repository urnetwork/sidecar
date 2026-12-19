//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Exercise the daemon registration lifetime and one pass through a
// signed vault. The synthetic provider never owns a real endpoint.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A hosted but unenrolled Sidecar cannot open the host. Removing the
// network cancels the old registration even if the caller keeps the
// same Sidecar open and registers it for a later generation.
func TestEnclaveKeeperDaemonRemoval(t *testing.T) {
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Enclave = DefaultEnclaveSettings()
	var opened atomic.Int32
	settings.Enclave.Client.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		opened.Add(1)
		return nil, nil, ErrEnclaveNoProvider
	}
	device := newTestRunningSidecar(t, instance, nil, settings)
	d := &Daemon{ctx: t.Context()}
	network := NewId()
	if err := d.AddSidecar(network, device); err != nil {
		t.Fatal(err)
	}
	first, _ := d.enclaveKeepers[network].(*daemonEnclaveKeeper)
	if first == nil {
		t.Fatal("configured host did not register")
	}
	fake := &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	if first.Attach(&SidecarEnv{Ctx: t.Context(), Identity: fake}) == nil {
		t.Fatal("another network attached")
	}
	fake.NetworkId = network
	first.pass(t.Context(), fake)
	if opened.Load() != 0 {
		t.Fatal("opened without enrollment")
	}
	if d.RemoveSidecar(network) != device || first.ctx.Err() == nil || device.isClosed() {
		t.Fatal("removal lifetime")
	}
	if err := d.AddSidecar(network, device); err != nil {
		t.Fatal(err)
	}
	defer d.RemoveSidecar(network)
	if d.enclaveKeepers[network] == first || first.current(t.Context(), fake) || first.Attach(&SidecarEnv{Ctx: t.Context(), Identity: fake}) == nil {
		t.Fatal("stale registration")
	}
	second, _ := d.enclaveKeepers[network].(*daemonEnclaveKeeper)
	d.stopEnclaveKeepers()
	current, hosted := d.SidecarForNetwork(network)
	if second == nil || second.ctx.Err() == nil || !hosted || current != device || len(d.enclaveKeepers) != 0 || device.isClosed() {
		t.Fatal("shutdown detached the wrong device")
	}
}

// A local directory snapshot stands for one complete history read.
// Nothing is inferred when the head changes during the pass.
func testEnclaveHousekeeping(t *testing.T) (*testKeeperWorld, *EnclaveLifecycle, *testEnclaveDirectory) {
	t.Helper()
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	store := world.keeper.Store
	place, err := store.place()
	if err != nil {
		t.Fatal(err)
	}
	entry := &EvsListEntry{Name: []byte(strings.TrimPrefix(EnclaveSettingsPath(world.enclaveId), enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
	directory := &testEnclaveDirectory{testEnclaveVault: place.vault.(*testEnclaveVault), listing: &EvsListing{HeadVersion: 9, Entries: []*EvsListEntry{entry}}, head: 9}
	store.args.Vault = func(id Id) MemberHarnessConfigVault {
		if id != place.vaultId {
			return nil
		}
		return directory
	}
	return world, &EnclaveLifecycle{Keeper: world.keeper, Store: store, Sidecar: &Sidecar{}}, directory
}

// Revoke a proven lost target exactly once. A second observation after
// that revocation may authorize its explicit keeper's start. Never
// repeat either effect on an uncertain answer in a later pass.
func TestEnclaveKeeperDaemonPass(t *testing.T) {
	world, lifecycle, dir := testEnclaveHousekeeping(t)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.ProviderLost = true
	host := &daemonEnclaveKeeper{}
	live := true
	proof := &enclaveHousekeepProof{live: func() bool { return live }, claim: host.claim}
	ctx := context.WithValue(t.Context(), enclaveHousekeepKey{}, proof)
	if lifecycle.Housekeep(t.Context()) == nil {
		t.Fatal("missing generation proof")
	}
	dir.head++
	if lifecycle.Housekeep(ctx) == nil || len(world.effects) != 0 {
		t.Fatal("stale listing")
	}
	dir.head--
	original := world.keeper.Observe
	world.keeper.Observe = func(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
		live = false
		return original(ctx, target)
	}
	if lifecycle.Housekeep(ctx) == nil || len(world.effects) != 0 {
		t.Fatal("lost host during status check")
	}
	live = true
	world.keeper.Observe = original
	world.keeper.StartNext = func(context.Context, EnclaveLifecycleTarget, bool) error {
		world.effects = append(world.effects, "start")
		return ErrEnclaveLaunchPending
	}
	for range 2 {
		if err := lifecycle.Housekeep(ctx); !errors.Is(err, ErrEnclaveLaunchPending) || !slices.Equal(world.effects, []string{"revoke", "start"}) {
			t.Fatal("unconfirmed dispatch", world.effects, err)
		}
	}
	world.facts.Revoked = false
	if err := lifecycle.Housekeep(ctx); !errors.Is(err, ErrEnclaveLaunchPending) || len(world.effects) != 2 {
		t.Fatal("duplicate loss effect", err)
	}
}

// Suppress both repeated claims and identity substitution, while
// allowing each new signed incarnation one fresh claim of its own.
func TestEnclaveKeeperDaemonClaims(t *testing.T) {
	host := &daemonEnclaveKeeper{}
	target := EnclaveLifecycleTarget{EnclaveId: NewId(), SidecarId: NewId(), Incarnation: 3}
	if !host.claim(target, true) || !host.claim(target, false) || host.claim(target, true) || host.claim(target, false) {
		t.Fatal("replayed operation")
	}
	next := target
	next.SidecarId = NewId()
	if host.claim(next, false) {
		t.Fatal("same-incarnation substitution")
	}
	next.Incarnation++
	if !host.claim(next, false) || host.claim(target, false) {
		t.Fatal("generation rollback")
	}
}

// A missing provider on one approved target cannot starve another
// target whose signed loss, revocation and explicit keeper are current.
func TestEnclaveKeeperDaemonIndependentTargets(t *testing.T) {
	world, lifecycle, directory := testEnclaveHousekeeping(t)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.ProviderLost = true
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	_, args := testEnclaveBootstrap(t)
	args.EnclaveId = NewId()
	guest := NewId()
	file.EnclaveId, file.Name = args.EnclaveId, "other"
	file.Incarnations[0].SidecarId = &guest
	settings := lifecycle.Store.settings
	bootstrap, err := NewEnclaveBootstrap(args, settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	file.Incarnations[0].Bootstrap = bootstrap
	data, err := MarshalEnclaveSettingsFile(file, settings)
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	directory.put(path, directory.writer, data)
	entry := &EvsListEntry{Name: []byte(strings.TrimPrefix(path, enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
	directory.listing.Entries = append([]*EvsListEntry{entry}, directory.listing.Entries...)
	original := world.keeper.Observe
	var unavailable int
	world.keeper.Observe = func(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
		if target.EnclaveId == file.EnclaveId {
			unavailable++
			return nil, ErrEnclaveNoProvider
		}
		return original(ctx, target)
	}
	host := &daemonEnclaveKeeper{}
	proof := &enclaveHousekeepProof{live: func() bool { return true }, claim: host.claim}
	ctx := context.WithValue(t.Context(), enclaveHousekeepKey{}, proof)
	if err := lifecycle.Housekeep(ctx); !errors.Is(err, ErrEnclaveNoProvider) || unavailable != 1 || !slices.Equal(world.effects, []string{"revoke", "start"}) {
		t.Fatal("independent targets", world.effects, unavailable, err)
	}
}
