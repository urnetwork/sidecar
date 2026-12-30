//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a device itself answers of the floor: its network's installed policy and its person's own settings, read anew for
// each read of an agent and for each task the person sends to an attached session (DESIGN-COMPUTE §47.6; D-FL-1, D-FL-2).
package sidecar

import (
	"errors"
	"testing"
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
	if rule, err := core.McpRestoreFloor(ctx, networkId); rule != ComputeModelRuleTeeOnly || err != nil {
		t.Fatalf("TEE only reads %q for a restore, %v", rule, err)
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
	if rule, err := core.McpRestoreFloor(ctx, networkId); rule != "" || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("a device without a policy reads %q for a restore, %v", rule, err)
	}
	if err := core.reviewAttached(ctx, choice, nil); err == nil || errors.Is(err, errAttachedDisclosure) {
		t.Fatalf("a task on a device without a policy: %v", err)
	}
}
