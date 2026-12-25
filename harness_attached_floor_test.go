//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The attached dispatch and independent Finish receipt both recheck the active read floor.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A verified checkout reservation must expire on a change of authority, before any observer effect.
func TestAttachedFinishFloorChange(t *testing.T) {
	ctx := t.Context()
	d, observer, target := newTestAttachedFinish(t, true)
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	before, err := d.host.reserveFinish(ctx, target)
	if err != nil || before.current(ctx) != nil {
		t.Fatalf("admitted checkout: %v", err)
	}
	key.Key.TeeOnly = true
	if before.begin(ctx) == nil || observer.begun != 0 || observer.closed != 1 || len(d.host.finishing) != 0 {
		t.Fatal("an old inspection started a task under the floor")
	}
	if receipt, err := d.host.reserveFinish(ctx, target); err == nil || receipt != nil {
		t.Fatal("an attached receipt was issued under the floor")
	}
	key.Key.TeeOnly = false
	if before.begin(ctx) == nil {
		t.Fatal("a retired checkout was revived")
	}
	after, err := d.host.reserveFinish(ctx, target)
	if err != nil || after.begin(ctx) != nil || observer.begun != 1 {
		t.Fatalf("independent checkout: %v", err)
	}
	after.close()
	d.host.eligible = nil
	if receipt, err := d.host.reserveFinish(ctx, target); err == nil || receipt != nil {
		t.Fatal("an attached receipt was issued without an eligibility source")
	}
}

// A recording callback may outlive the last admission. The permission
// to seal provenance does not let new work through a changed floor.
func TestAttachedPolicyChangesDuringRecording(t *testing.T) {
	d := newTestAttachedDispatch(t)
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	d.session.hook.RecordStart = func(ctx context.Context, origin AttachedTaskOrigin) error {
		key.Key.TeeOnly = true
		return nil
	}
	if d.next(t, true) != nil || !key.Key.TeeOnly || len(d.session.tasks) != 0 {
		t.Fatal("a new receipt bypassed policy")
	}
	card := d.card(t)
	if card.started || card.State != "failed" || !strings.HasPrefix(card.Reason, "model_refused: Not private is off") {
		t.Fatalf("wrong final state %s: %q", card.State, card.Reason)
	}
}

// A phone has submitted a request through a real signed thread. The laptop
// changes policy independently before the daemon can hand off any text.
func TestAttachedQueuedFloorChange(t *testing.T) {
	testAttachedQueuedFloorChange(t, "ready", ComputeModelRuleTeeOnly)
}

// Enforce a stricter team floor when the session becomes ready.
func TestAttachedQueuedFloorChangeReadyFloor(t *testing.T) {
	testAttachedQueuedFloorChange(t, "ready", ComputeModelRuleFloor)
}

// Enforce a provider restriction when the session becomes ready.
func TestAttachedQueuedFloorChangeReadyProvider(t *testing.T) {
	testAttachedQueuedFloorChange(t, "ready", ComputeModelRuleProvider)
}

// Enforce an empty allowlist when the session becomes ready.
func TestAttachedQueuedFloorChangeReadyAllow(t *testing.T) {
	testAttachedQueuedFloorChange(t, "ready", ComputeModelRuleAllow)
}

// Enforce a TEE-only key on advertisement refresh.
func TestAttachedQueuedFloorChangeRefreshTeeOnly(t *testing.T) {
	testAttachedQueuedFloorChange(t, "refresh", ComputeModelRuleTeeOnly)
}

// Enforce a stricter team floor on advertisement refresh.
func TestAttachedQueuedFloorChangeRefreshFloor(t *testing.T) {
	testAttachedQueuedFloorChange(t, "refresh", ComputeModelRuleFloor)
}

// Enforce a provider restriction on advertisement refresh.
func TestAttachedQueuedFloorChangeRefreshProvider(t *testing.T) {
	testAttachedQueuedFloorChange(t, "refresh", ComputeModelRuleProvider)
}

// Enforce an empty allowlist on advertisement refresh.
func TestAttachedQueuedFloorChangeRefreshAllow(t *testing.T) {
	testAttachedQueuedFloorChange(t, "refresh", ComputeModelRuleAllow)
}

// Enforce a TEE-only key at route lookup.
func TestAttachedQueuedFloorChangeRouteTeeOnly(t *testing.T) {
	testAttachedQueuedFloorChange(t, "route", ComputeModelRuleTeeOnly)
}

// Enforce a stricter team floor at route lookup.
func TestAttachedQueuedFloorChangeRouteFloor(t *testing.T) {
	testAttachedQueuedFloorChange(t, "route", ComputeModelRuleFloor)
}

// Enforce a provider restriction at route lookup.
func TestAttachedQueuedFloorChangeRouteProvider(t *testing.T) {
	testAttachedQueuedFloorChange(t, "route", ComputeModelRuleProvider)
}

// Enforce an empty allowlist at route lookup.
func TestAttachedQueuedFloorChangeRouteAllow(t *testing.T) {
	testAttachedQueuedFloorChange(t, "route", ComputeModelRuleAllow)
}

// Enforce a TEE-only key on an older device.
func TestAttachedQueuedFloorChangeOlderDeviceTeeOnly(t *testing.T) {
	testAttachedQueuedFloorChange(t, "older device", ComputeModelRuleTeeOnly)
}

// Enforce a stricter team floor on an older device.
func TestAttachedQueuedFloorChangeOlderDeviceFloor(t *testing.T) {
	testAttachedQueuedFloorChange(t, "older device", ComputeModelRuleFloor)
}

// Enforce a provider restriction on an older device.
func TestAttachedQueuedFloorChangeOlderDeviceProvider(t *testing.T) {
	testAttachedQueuedFloorChange(t, "older device", ComputeModelRuleProvider)
}

// Enforce an empty allowlist on an older device.
func TestAttachedQueuedFloorChangeOlderDeviceAllow(t *testing.T) {
	testAttachedQueuedFloorChange(t, "older device", ComputeModelRuleAllow)
}

// Ensure a newly blocked task releases its place and reports only the applicable rule.
func testAttachedQueuedFloorChange(t *testing.T, first string, rule ComputeModelRule) {
	t.Helper()
	d := newTestAttachedDispatch(t)
	network := DefaultComputeNetworkModels()
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		return NewComputeModelGate(network, key, nil).allowsAttached(relay.Binary)
	}
	if first != "older device" {
		if d.next(t, false) != nil || d.card(t).Position != 1 {
			t.Fatal("the allowed request did not reach the queue")
		}
	}
	var explanation string
	switch rule {
	case ComputeModelRuleTeeOnly:
		key.Key.TeeOnly = true
		explanation = "Not private is off"
	case ComputeModelRuleFloor:
		key.Key.TeeOnly = true
		network.Floor = ComputeLabelAp
		explanation = "Your team allows models in a TEE or on your device"
	case ComputeModelRuleProvider:
		network.Providers = []string{"harness:codex"}
		explanation = "Your team doesn't allow Claude Code"
	case ComputeModelRuleAllow:
		key.Key.Allow = []string{}
		explanation = "Check your allowed models"
	}
	switch first {
	case "refresh":
		if err := d.host.publish(t.Context()); err != nil {
			t.Fatal(err)
		}
	case "route":
		if route, err := d.host.Route(t.Context(), d.relay, "session"); route != nil || !errors.Is(err, ErrComputeModelRefused) {
			t.Fatalf("incorrect withdrawal at route lookup: %v, %v", route, err)
		}
	default:
		if d.next(t, true) != nil {
			t.Fatal("the session took a blocked task")
		}
	}
	if len(d.origins) != 0 || len(d.session.tasks) != 0 {
		t.Fatal("a refused task crossed into the session or retained its reservation")
	}
	card := d.card(t)
	if card.State != "failed" || !strings.HasPrefix(card.Reason, "model_refused: ") ||
		!strings.Contains(card.Reason, explanation) || strings.Contains(card.Reason, "read the project") {
		t.Fatalf("incorrect terminal refusal %q (%s)", card.Reason, card.State)
	}
}
