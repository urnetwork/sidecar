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
	confirmation func(CloudRevokeAttempt) (CloudRevokeAttempt, error)
	remove       func(CloudRevokeAttempt) error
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
	world := newRevokeTestWorld(t)
	initial := cloudRevokeTestPreview(t, world, false)
	stacks := []map[Id]bool{
		{world.otherId: true, world.selfId: true},
		{world.otherId: true, world.selfId: true},
	}
	localEffects := newRevokeTestEffects()
	var receipt CloudRevokeAttempt
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: localEffects,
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
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = want.RevokedAt })
	cloudRevokeTestPreview(t, world, false)
}

// A failure or an acknowledgement without current evidence keeps cloud access open. The standing entry allows a
// confirmed retry of the same attempt and skips calls after the exact durable confirmation is available.
func TestCloudRevokeCloudAccessOpenUntilConfirmed(t *testing.T) {
	world := newRevokeTestWorld(t)
	var attempts []CloudRevokeAttempt
	var receipt CloudRevokeAttempt
	var receiptErr error
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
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
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = revocation.Entry.GetVersion() })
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
	world := newRevokeTestWorld(t)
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
	world := newRevokeTestWorld(t)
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
	world := newRevokeTestWorld(t)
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
	body, err := proto.Marshal(&bridge.SidecarRevoke{
		SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if err != nil {
		t.Fatal(err)
	}
	applied := world.apply(func(entry *SidecarAuthorityEntry) {
		world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
		entry.Effects = []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: body}}
	})
	attempt := <-attempts
	if attempt.SidecarId != world.otherId || attempt.RevokedAt != applied.Pin.GetVersion() {
		t.Fatalf("the effect did not use the applied entry: %+v", attempt)
	}
	cloudRevokeTestPreview(t, world, true)
}
