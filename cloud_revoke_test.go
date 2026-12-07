//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

type cloudRevokeTestEffects struct {
	*revokeTestEffects
	localCommit  func(Id, *bridge.AuthPin)
	confirmation func(CloudRevokeAttempt) (CloudRevokeAttempt, error)
	remove       func(CloudRevokeAttempt) error
}

func (self *cloudRevokeTestEffects) CommitRevocation(ctx context.Context, sidecarId Id, entry *bridge.AuthPin) error {
	err := self.revokeTestEffects.CommitRevocation(ctx, sidecarId, entry)
	if self.localCommit != nil {
		self.localCommit(sidecarId, entry)
	}
	return err
}

func (self *cloudRevokeTestEffects) ConfirmedCloudRevocation(ctx context.Context, attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
	if self.confirmation == nil {
		return CloudRevokeAttempt{}, nil
	}
	return self.confirmation(attempt)
}

func (self *cloudRevokeTestEffects) RevokeCloudAccess(ctx context.Context, attempt CloudRevokeAttempt) error {
	return self.remove(attempt)
}

func cloudRevokeTestEnroll(t *testing.T, sidecar *Sidecar, identity *SidecarIdentity) {
	sidecar.stateLock.Lock()
	defer sidecar.stateLock.Unlock()
	if sidecar.ctx == nil {
		sidecar.ctx = t.Context()
	}
	networkId := identity.NetworkId
	sidecar.networkId = &networkId
	sidecar.identity = identity
}

type cloudRevokeTestAuthority struct {
	*revokeTestAuthority
	networkId Id
}

func (self *cloudRevokeTestAuthority) NetworkId() Id {
	return self.networkId
}

func cloudRevokeTestInstallAuthority(t *testing.T, world *revokeTestWorld) {
	t.Helper()
	t.Cleanup(world.sidecar.InstallAuthority(&cloudRevokeTestAuthority{
		revokeTestAuthority: world.authority, networkId: world.sidecar.currentIdentity().NetworkId,
	}))
}

func newCloudRevokeTestWorld(t *testing.T) *revokeTestWorld {
	t.Helper()
	world := newRevokeTestWorld(t)
	cloudRevokeTestEnroll(t, world.sidecar, world.sidecar.currentIdentity())
	cloudRevokeTestInstallAuthority(t, world)
	return world
}

// The fake post provides an acknowledgement. The fake follower separately applies its exact pin and target row.
func cloudRevokeTestApply(world *revokeTestWorld, sidecarId Id, pin *bridge.AuthPin) {
	world.editRow(sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = pin.GetVersion() })
	world.authority.apply(&SidecarAuthorityEntry{Pin: pin, Applied: true})
}

func cloudRevokeTestWait(t *testing.T) context.Context {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	if testDeadline, ok := t.Deadline(); ok && testDeadline.Before(deadline) {
		deadline = testDeadline
	}
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	t.Cleanup(cancel)
	return ctx
}

func cloudRevokeTestPreview(t *testing.T, world *revokeTestWorld, open bool) *DeviceRevokePlan {
	t.Helper()
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, item := range plan.Items {
		if item.Kind != DeviceRevokeKindCloudAccess {
			continue
		}
		if found || item.Effect != DeviceRevokeEffectStands || item.Name != "Cloud access open" || !bytes.Equal(item.Id, world.otherId.Bytes()) {
			t.Fatalf("cloud access item: %+v", item)
		}
		found = true
	}
	if found != open {
		t.Fatalf("cloud access item present = %t, want %t", found, open)
	}
	return plan
}

// The existing confirmed device act hands a landed revocation to the cloud effect after local commit and tracking.
func TestCloudRevokeRemovesIdentityInSameAct(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	initial := cloudRevokeTestPreview(t, world, false)
	stacks := []map[Id]bool{
		{world.otherId: true, world.selfId: true},
		{world.otherId: true, world.selfId: true},
	}
	localEffects := newRevokeTestEffects()
	var receipt CloudRevokeAttempt
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: localEffects,
		localCommit:       func(sidecarId Id, pin *bridge.AuthPin) { cloudRevokeTestApply(world, sidecarId, pin) },
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			return receipt, nil
		},
		remove: func(attempt CloudRevokeAttempt) error {
			posts := world.posted(t)
			if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
				t.Fatalf("cloud effect before a device revocation: %d posts", len(posts))
			}
			calls, positions := localEffects.snapshot()
			if !slices.Equal(calls, []string{"commit", "track"}) || !slices.Equal(positions, []uint64{attempt.RevokedAt}) {
				t.Fatalf("cloud effect before local effects: %v at %v", calls, positions)
			}
			for _, devices := range stacks {
				delete(devices, attempt.SidecarId)
			}
			receipt = attempt
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	if plan.PlanId != initial.PlanId {
		t.Fatal("cloud status changed the plan id")
	}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActMcp, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed call reached revocation: %v", err)
	}
	if receipt != (CloudRevokeAttempt{}) || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("an unconfirmed call ran effects or posted a statement")
	}
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil {
		t.Fatalf("revocation = %+v, %v", revocation, err)
	}
	want := CloudRevokeAttempt{
		NetworkId: world.sidecar.currentIdentity().NetworkId, SidecarId: world.otherId, RevokedAt: revocation.Entry.GetVersion(),
	}
	if receipt != want {
		t.Fatalf("effect attempt = %+v, want %+v", receipt, want)
	}
	for _, devices := range stacks {
		if devices[world.otherId] || !devices[world.selfId] {
			t.Fatalf("wrong identities remain in a stack: %v", devices)
		}
	}
	cloudRevokeTestPreview(t, world, false)
}

// A failure or an acknowledgement without current evidence keeps cloud access open. The standing entry allows a
// confirmed retry of the same attempt and skips calls after the exact durable confirmation is available.
func TestCloudRevokeCloudAccessOpenUntilConfirmed(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var attempts []CloudRevokeAttempt
	var receipt CloudRevokeAttempt
	var receiptErr error
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		localCommit:       func(sidecarId Id, pin *bridge.AuthPin) { cloudRevokeTestApply(world, sidecarId, pin) },
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			return receipt, receiptErr
		},
		remove: func(attempt CloudRevokeAttempt) error {
			attempts = append(attempts, attempt)
			if len(attempts) == 1 {
				return errors.New("synthetic incomplete removal")
			}
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil || len(attempts) != 1 {
		t.Fatalf("the local revocation did not stand beside the cloud failure: %+v, %v, %v", revocation, err, attempts)
	}
	attempt := attempts[0]
	retry := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), retry.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(attempts, []CloudRevokeAttempt{attempt, attempt}) || len(world.deltaApi.postsSoFar()) != 1 {
		t.Fatalf("retry did not reuse the standing revocation: %v, %d posts", attempts, len(world.deltaApi.postsSoFar()))
	}
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receipt.RevokedAt++
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receipt.NetworkId = NewId()
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receipt.SidecarId = NewId()
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receiptErr = errors.New("synthetic inventory unavailable")
	cloudRevokeTestPreview(t, world, true)
	receiptErr = nil
	retry = cloudRevokeTestPreview(t, world, false)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), retry.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 || len(world.deltaApi.postsSoFar()) != 1 {
		t.Fatal("the confirmed attempt ran again")
	}
}

// A confirmation read from an effect that was replaced during the read cannot clear the row.
func TestCloudRevokeReplacedEffectLeavesAccessOpen(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	replacement := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			return attempt, nil
		},
	}
	var uninstallReplacement func()
	old := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			uninstallReplacement = world.sidecar.InstallRevokeEffects(replacement)
			t.Cleanup(uninstallReplacement)
			return attempt, nil
		},
	}
	uninstall := world.sidecar.InstallRevokeEffects(old)
	t.Cleanup(uninstall)
	cloudRevokeTestPreview(t, world, true)
	uninstall()
	cloudRevokeTestPreview(t, world, false)
	uninstallReplacement()
	cloudRevokeTestPreview(t, world, true)
}

// A second confirmed retry arriving while the first effect runs has no new cloud request or local post to make.
func TestCloudRevokeCoalescesOverlappingRetry(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var calls int
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			if calls != 1 {
				t.Fatalf("overlapping cloud call: %+v", attempt)
			}
			second := cloudRevokeTestPreview(t, world, true)
			if _, err := world.sidecar.RevokeDevicePlan(t.Context(), second.PlanId, nil, SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("overlapping retry made %d cloud calls and %d posts", calls, len(world.deltaApi.postsSoFar()))
	}
}

// A pending post runs the effect only when the existing revoke watch receives the applied entry.
func TestCloudRevokeWaitsForAppliedRevocation(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	attempts := make(chan CloudRevokeAttempt, 1)
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			attempts <- attempt
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	world.deltaApi.answers = []string{"lost"}
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrSidecarActPending) || revocation == nil || !revocation.Pending || revocation.Entry != nil {
		t.Fatalf("revocation with a lost reply: %+v, %v", revocation, err)
	}
	select {
	case attempt := <-attempts:
		t.Fatalf("pending revocation ran the cloud effect: %+v", attempt)
	default:
	}
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	posts := world.posted(t)
	if len(posts) != 2 || !proto.Equal(posts[0], posts[1]) {
		t.Fatalf("lost post had %d copies or changed on retry", len(posts))
	}
	applied := world.apply(func(entry *SidecarAuthorityEntry) {
		world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
		entry.Signed = posts[0]
		entry.Effects = []*SidecarAuthorityEffect{{
			Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: posts[0].GetBody(),
			Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: world.selfId}},
		}}
	})
	select {
	case attempt := <-attempts:
		if attempt.SidecarId != world.otherId || attempt.RevokedAt != applied.Pin.GetVersion() {
			t.Fatalf("the effect did not use the applied entry: %+v", attempt)
		}
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the applied revocation did not run the cloud effect")
	}
	cloudRevokeTestPreview(t, world, true)
}

// A post's acknowledgement cannot authorize cloud cleanup without the original authority's matching standing row.
func TestCloudRevokeRequiresVerifiedStandingTarget(t *testing.T) {
	for _, scenario := range []string{"no authority", "no target", "different standing position", "unapplied acknowledgement", "different verified pin"} {
		world := newCloudRevokeTestWorld(t)
		var calls int
		effects := &cloudRevokeTestEffects{
			revokeTestEffects: newRevokeTestEffects(),
			localCommit: func(sidecarId Id, pin *bridge.AuthPin) {
				switch scenario {
				case "no authority":
					t.Cleanup(world.sidecar.InstallAuthority(nil))
				case "no target":
					world.authority.edit(func() { delete(world.authority.sidecars, sidecarId) })
					world.authority.apply(&SidecarAuthorityEntry{Pin: pin, Applied: true})
				case "different standing position":
					cloudRevokeTestApply(world, sidecarId, pin)
					world.editRow(sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt-- })
				case "different verified pin":
					otherPin := &bridge.AuthPin{Version: pin.GetVersion(), Chain: countingBytes(0x50, 32)}
					cloudRevokeTestApply(world, sidecarId, otherPin)
				}
			},
			remove: func(attempt CloudRevokeAttempt) error {
				calls++
				return nil
			},
		}
		t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
		plan := cloudRevokeTestPreview(t, world, true)
		revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
		if err != nil || revocation == nil || revocation.Entry == nil || calls != 0 {
			t.Fatalf("%s: revocation = %+v, %v with %d cloud calls", scenario, revocation, err, calls)
		}
	}
}

// Re-enrolling the same handle while the local callbacks run neither moves the old action nor carries the old
// network's cloud status into the new enrollment.
func TestCloudRevokeRePairKeepsOriginalScope(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var oldCalls, newCalls int
	var newNetworkId Id
	replacement := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			newCalls++
			if attempt.NetworkId != newNetworkId || attempt.SidecarId != world.otherId {
				t.Fatalf("replacement effect received %+v", attempt)
			}
			return nil
		},
	}
	original := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		localCommit: func(sidecarId Id, pin *bridge.AuthPin) {
			identity := world.sidecar.currentIdentity()
			identity.NetworkId, identity.ClientId = NewId(), NewId()
			identity.Generation++
			newNetworkId = identity.NetworkId
			cloudRevokeTestEnroll(t, world.sidecar, identity)
			world.authority = newRevokeTestAuthority(newTestActAuthority())
			world.admit(world.selfId, world.memberId, 3)
			world.admit(world.otherId, world.memberId, 7)
			world.authority.edit(func() { world.authority.consents[[2]Id{world.selfId, world.memberId}] = true })
			replacementPin := &bridge.AuthPin{Version: pin.GetVersion() + 1, Chain: countingBytes(0x70, 32)}
			cloudRevokeTestApply(world, sidecarId, replacementPin)
			cloudRevokeTestInstallAuthority(t, world)
			cloudRevokeTestPreview(t, world, false)
			t.Cleanup(world.sidecar.InstallRevokeEffects(replacement))
		},
		remove: func(attempt CloudRevokeAttempt) error {
			oldCalls++
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(original))
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if oldCalls != 0 || newCalls != 0 {
		t.Fatalf("the old action ran after re-pairing: old calls %d, new calls %d", oldCalls, newCalls)
	}
	plan = cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil || newCalls != 1 {
		t.Fatalf("a newly confirmed standing retry made %d calls: %v", newCalls, err)
	}
}

// A watcher captures the original confirmed statement. A later enrollment cannot use even that exact applied
// statement as its own authority to remove cloud access.
func TestCloudRevokeDelayedEffectKeepsOriginalScope(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var calls int
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	world.deltaApi.answers = []string{"lost"}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("expected the original act to be pending: %v", err)
	}
	watches := func() []*sidecarRevokeWatch {
		world.sidecar.revokePlans.stateLock.Lock()
		defer world.sidecar.revokePlans.stateLock.Unlock()
		return slices.Clone(world.sidecar.revokeWatches.watches)
	}()
	posts := world.posted(t)
	if len(watches) != 1 || len(posts) != 1 {
		t.Fatalf("pending act left %d watches and %d posts", len(watches), len(posts))
	}
	entry := &SidecarAuthorityEntry{
		Pin: &bridge.AuthPin{Version: world.n + 1, Chain: countingBytes(0x24, 32)}, Applied: true, Signed: posts[0],
	}
	effect := &SidecarAuthorityEffect{
		Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: posts[0].GetBody(),
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: world.selfId}},
	}
	authority := world.sidecar.authority()
	unrelated := *effect
	statement := &bridge.SidecarRevoke{}
	postedBody(t, posts[0], statement)
	statement.Header.Nonce[0] ^= 0x80
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	unrelated.Body = body
	if got := watches[0].cloud.applied(authority, entry, &unrelated); got.scope.enrollment != nil {
		t.Fatal("watch accepted a different statement")
	}

	cloud := watches[0].cloud.applied(authority, entry, effect)
	if cloud.scope.enrollment == nil {
		t.Fatal("watch lost the exact statement's original enrollment")
	}
	identity := world.sidecar.currentIdentity()
	identity.NetworkId, identity.ClientId = NewId(), NewId()
	identity.Generation++
	cloudRevokeTestEnroll(t, world.sidecar, identity)
	t.Cleanup(world.sidecar.InstallAuthority(nil))
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	world.sidecar.runRevokeEffects(t.Context(), world.otherId, entry.Pin, cloud)
	if calls != 0 {
		t.Fatal("a late callback dispatched to the replacement enrollment")
	}
}
