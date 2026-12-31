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

// A start that surely started nothing is asked for again at the next
// pass, before the room was asked for as after the broker refused it for
// the moment. One whose answer is not known never is.
func TestEnclaveKeeperDaemonStartsAgainWhereNothingStarted(t *testing.T) {
	world, lifecycle, _ := testEnclaveHousekeeping(t)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.ProviderLost, world.facts.Revoked = true, true
	host := &daemonEnclaveKeeper{}
	ctx := host.housekeeping(t.Context(), func() bool { return true }, nil)
	starts := []error{
		&enclaveStartUnaskedError{cause: ErrEnclaveSettingsUnavailable},
		&EnclaveCapacityError{refused: &ComputeServiceError{Code: "capacity"}},
		&EnclaveLimitError{Reason: EnclaveLimitReasonEnclaves, refused: &ComputeServiceError{Code: "rate_limited", Reason: EnclaveLimitReasonEnclaves}},
		ErrEnclaveLaunchPending,
	}
	asked := 0
	world.keeper.StartNext = func(context.Context, EnclaveLifecycleTarget, bool) error {
		asked++
		return starts[asked-1]
	}
	for i, want := range starts {
		if err := lifecycle.Housekeep(ctx); !errors.Is(err, want) || asked != i+1 {
			t.Fatalf("pass %d after a start that answered %v: %v, %d starts", i+1, starts[max(i-1, 0)], err, asked)
		}
	}
	if err := lifecycle.Housekeep(ctx); !errors.Is(err, ErrEnclaveLaunchPending) || asked != len(starts) {
		t.Fatalf("after a start whose answer is not known: %v, %d starts", err, asked)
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

// A pass closes what each enclave's launches left (§11.7), those that never ran among them, and leaves a room's end to
// the keeper first, which records a loss it can prove. One enclave's failure holds back no other's.
func TestEnclaveKeeperDaemonClosesCutOffLaunches(t *testing.T) {
	world, lifecycle, directory := testEnclaveHousekeeping(t)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepCreate)
	_, args := testEnclaveBootstrap(t)
	args.EnclaveId = NewId()
	file.EnclaveId, file.Name = args.EnclaveId, "never ran"
	bootstrap, err := NewEnclaveBootstrap(args, lifecycle.Store.settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	file.Incarnations[0].Bootstrap = bootstrap
	data, err := MarshalEnclaveSettingsFile(file, lifecycle.Store.settings)
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	directory.put(path, directory.writer, data)
	directory.listing.Entries = append(directory.listing.Entries,
		&EvsListEntry{Name: []byte(strings.TrimPrefix(path, enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	names := map[Id]string{world.enclaveId: "ran", file.EnclaveId: "never ran"}
	observe, away := world.keeper.Observe, errors.New("the synthetic broker is away")
	calls := []string{}
	world.keeper.Observe = func(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
		calls = append(calls, "keep "+names[target.EnclaveId])
		return observe(ctx, target)
	}
	lifecycle.finish = func(ctx context.Context, id Id) error {
		calls = append(calls, "finish "+names[id])
		return away
	}
	lifecycle.revokeEnded = func(ctx context.Context, id Id) error {
		calls = append(calls, "revoke "+names[id])
		return nil
	}
	host, live := &daemonEnclaveKeeper{}, true
	ctx := context.WithValue(t.Context(), enclaveHousekeepKey{}, &enclaveHousekeepProof{live: func() bool { return live }, claim: host.claim})
	want := []string{"finish ran", "finish never ran", "keep ran", "revoke ran", "revoke never ran"}
	if err := lifecycle.Housekeep(ctx); !errors.Is(err, away) || !slices.Equal(calls, want) {
		t.Errorf("the pass did %v, %v", calls, err)
	}
	live, calls = false, nil
	if err := lifecycle.Housekeep(ctx); !errors.Is(err, ErrSidecarGateDenied) || len(calls) != 0 {
		t.Errorf("a pass without its host did %v, %v", calls, err)
	}
}

// A start that failed is made again by a later pass, once for each that failed. One whose answer is not known is not,
// and a start that is under way is no fault of the pass.
func TestEnclaveKeeperDaemonMakesAFailedStartAgain(t *testing.T) {
	world, lifecycle, _ := testEnclaveHousekeeping(t)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.ProviderLost, world.facts.Revoked = true, true
	host := &daemonEnclaveKeeper{}
	ctx := host.housekeeping(t.Context(), func() bool { return true }, nil)
	asked, unproven := 0, &EnclaveUnprovenStartError{Try: 1, TryMaxCount: 3, cause: ErrEnclaveEvidenceInvalid}
	world.keeper.StartNext = func(context.Context, EnclaveLifecycleTarget, bool) error {
		asked++
		if asked == 3 {
			return ErrEnclaveLaunchPending
		}
		world.startFailed(t, EnclaveStartKeeper)
		// the settings name the incarnation before it, which the source shows as stopped
		world.facts.View.State, world.facts.ProviderLost = protocol.EnclaveState_ENCLAVE_STATE_STOPPED, false
		return unproven
	}
	for i, want := range []error{unproven, unproven, ErrEnclaveLaunchPending} {
		if err := lifecycle.Housekeep(ctx); !errors.Is(err, want) || asked != i+1 {
			t.Fatalf("pass %d: %v, %d starts", i+1, err, asked)
		}
	}
	if err := lifecycle.Housekeep(ctx); !errors.Is(err, ErrEnclaveLaunchPending) || asked != 3 {
		t.Fatalf("after a start whose answer is not known: %v, %d starts", err, asked)
	}
	// the broker holds the newest start and it is on its way
	world.facts.View.State, world.facts.View.Incarnation = protocol.EnclaveState_ENCLAVE_STATE_CREATING, world.facts.View.Incarnation+2
	if err := lifecycle.Housekeep(ctx); err != nil || asked != 3 {
		t.Fatalf("while a start is under way: %v, %d starts", err, asked)
	}
}
