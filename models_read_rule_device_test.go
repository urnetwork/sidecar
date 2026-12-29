//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a device itself answers of the floor: its network's installed policy and its person's own settings, read anew for
// each read of an agent and for each task the person sends to an attached session (DESIGN-COMPUTE §47.6; D-FL-1, D-FL-2).
package sidecar

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// TEE only turned on refuses the next task before its disclosure is looked at, and names the rule to an agent's next read.
// Settings that do not read, another network and a device without a policy are refused, and never read as no floor.
func TestDeviceFloorIsReadForEachReadAndEachAttachedTask(t *testing.T) {
	ctx := t.Context()
	fixture := newTestConnectionServiceWorld(t)
	core := fixture.core
	networkId := core.Identity().NetworkId
	// a choice with no notice: one that the floor lets through ends at the disclosure
	choice := &AttachedModelChoice{Binary: "claude"}
	set := func(file string) {
		member := newTestMemberConfigWorld(t)
		member.vault.put(member.laptop, []byte(file))
		models := &sidecarModels{sidecar: core, settings: member.settings, infer: member.infer, store: member.store}
		core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
			{registration: &sidecarComputeRegistration{name: sidecarModelsComponentName}, component: models},
		}})
	}

	set(`{"version":1,"models":{}}`)
	if rule, err := core.McpModelFloor(ctx, networkId); rule != "" || err != nil {
		t.Fatalf("no floor reads %q, %v", rule, err)
	}
	if err := core.reviewAttached(ctx, choice, nil); !errors.Is(err, errAttachedDisclosure) {
		t.Fatalf("a task under no floor: %v", err)
	}
	if rule, err := core.McpModelFloor(ctx, NewId()); rule != "" || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("another network's floor reads %q, %v", rule, err)
	}

	set(`{"version":1,"models":{"tee_only":true}}`)
	if rule, err := core.McpModelFloor(ctx, networkId); rule != ComputeModelRuleTeeOnly || err != nil {
		t.Fatalf("TEE only reads %q, %v", rule, err)
	}
	var refusal *AttachedModelRefusal
	if err := core.reviewAttached(ctx, choice, nil); !errors.As(err, &refusal) || refusal.rule != ComputeModelRuleTeeOnly {
		t.Fatalf("a task under TEE only: %v", err)
	}

	set(`{"version":1,"models":{"tee_only":"on"}}`)
	if rule, err := core.McpModelFloor(ctx, networkId); rule != "" || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("settings that do not read give %q, %v", rule, err)
	}
	if err := core.reviewAttached(ctx, choice, nil); !errors.Is(err, ErrComputeModelRefused) {
		t.Fatalf("a task under settings that do not read: %v", err)
	}

	set(`{"version":1,"models":{}}`)
	fixture.replica.follower.aclEngine = nil
	if rule, err := core.McpModelFloor(ctx, networkId); rule != "" || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("a device without a policy reads %q, %v", rule, err)
	}
	if err := core.reviewAttached(ctx, choice, nil); err == nil || errors.Is(err, errAttachedDisclosure) {
		t.Fatalf("a task on a device without a policy: %v", err)
	}
}

// DESIGN 16.7 and DESIGN-COMPUTE 7.10: a restore needs no network, so it asks first whether the person's store answers
// at all. A holder that is away, a store whose front alone answers and one that says nothing in the time a turn gives it
// are away. Settings that read, that are refused or that don't read are an answer, whatever rule it leaves.
func TestDeviceTellsAStoreThatIsAwayFromOneThatRefuses(t *testing.T) {
	ctx := t.Context()
	core := newTestConnectionServiceWorld(t).core
	networkId := core.Identity().NetworkId
	member := newTestMemberConfigWorld(t)
	vault := &testHeldVault{testMemberConfigVault: member.vault, waiting: make(chan struct{}, 8)}
	args := *member.storeOf(t, member.phone).args
	args.Vault = func(repoId Id) MemberHarnessConfigVault { return vault }
	store, err := NewMemberHarnessConfig(&args)
	if err != nil {
		t.Fatal(err)
	}
	// the limit alone is short: nothing but it ends the read of a store that says nothing
	settings := DefaultModelsKeySettings()
	settings.ConfigOfflineAfter = 50 * time.Millisecond
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: sidecarModelsComponentName},
		component:    &sidecarModels{sidecar: core, settings: settings, infer: member.infer, store: store},
	}}})

	member.vault.put(member.laptop, []byte(`{"version":1,"models":{"tee_only":true}}`))
	if core.McpModelFloorAway(ctx, networkId) {
		t.Error("a store that answers with TEE only is away")
	}
	for name, answer := range map[string]struct {
		err  error
		away bool
	}{
		"the holder is off":       {err: fmt.Errorf("read: %w", &EvsHolderOfflineError{Err: ErrStorageHolderOffline}), away: true},
		"the hosted store's down": {err: &EvsError{Status: 503}, away: true},
		"this device is revoked":  {err: ErrEvsUnauthorized},
		"a read is forbidden":     {err: &EvsError{Status: 403}},
		"an old head":             {err: ErrEvsChainBroken},
	} {
		vault.err = answer.err
		if away := core.McpModelFloorAway(ctx, networkId); away != answer.away {
			t.Errorf("%s: away is %t", name, away)
		}
	}
	vault.err, vault.hang = nil, true
	if !core.McpModelFloorAway(ctx, networkId) {
		t.Error("a store that says nothing is there")
	}
	if core.McpModelFloorAway(ctx, NewId()) {
		t.Error("another network's store is away")
	}
}
