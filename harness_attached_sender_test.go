//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Join the sender's signed T34 preferences to the device offer reader.
// No task, approval or real relay should be necessary for listing.
package sidecar

import (
	"errors"
	"testing"
)

// Register the sender in the same synthetic member as the device publishing
// the session. Its configuration is read by the actual member replica.
func testAttachedSender(t *testing.T, sender *Sidecar) *attachedVault {
	t.Helper()
	env := newTestAgentThreadEnv(t)
	senderId := sender.Identity().SidecarId
	env.world.stateLock.Lock()
	env.world.members[senderId] = env.world.member
	env.world.consented[senderId] = true
	env.world.stateLock.Unlock()
	reader := testAttachedVault(t, env.world.client(senderId))
	writer := testAttachedVault(t, env.laptop)
	if err := writer.publish(t.Context(), "laptop", []*attachedSession{testAttachedSession()}); err != nil {
		t.Fatal(err)
	}
	return reader
}

// A confirmed edit changes the proof of the same offer. The old selection
// must fail without choosing a different effort or a fallback default.
func TestAttachedSenderReadsSignedDefaults(t *testing.T) {
	ctx := t.Context()
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"parallel_defaults":{"hedge":"on","when_busy":"queue"}}`)
	vault := testAttachedSender(t, world.core)
	initial, err := world.core.HarnessInstructions(ctx)
	if err != nil || initial.Parallel == nil || initial.Parallel.WhenBusy != HarnessWhenBusyQueue {
		t.Fatalf("initial preferences %v, %v", initial, err)
	}
	choices, err := world.core.attachedChoices(ctx, vault)
	if err != nil || len(choices) != 2 || choices[0].busyChoice("") != "queue" || choices[0].busyChoice("auto") != "auto" {
		t.Fatalf("initial choices %v, %v", choices, err)
	}
	selection := &attachedStart{Offer: choices[0].Id}
	if rows, err := selection.match(choices); err != nil || len(rows) != 1 || rows[0] != choices[0] {
		t.Fatalf("reviewed selection %v, %v", rows, err)
	}
	next := *initial.Parallel
	next.WhenBusy = HarnessWhenBusyNew
	if err := world.core.SetHarnessParallelDefaults(ctx, testMemberConfigConfirmed, initial.VaultId, *initial.Parallel, next); err != nil {
		t.Fatal(err)
	}
	current, err := world.core.attachedChoices(ctx, vault)
	if err != nil || len(current) != 2 || current[0].busyChoice("") != "new_session" || current[0].busyChoice("queue") != "queue" || current[0].Id == choices[0].Id {
		t.Fatalf("current choices %v, %v", current, err)
	}
	if rows, err := selection.match(current); rows != nil || !errors.Is(err, errAttachedStale) {
		t.Fatalf("stale selection %v, %v", rows, err)
	}
	if cards, err := vault.cards(ctx, nil); err != nil || len(cards) != 0 || len(server.postedStatements) != 1 {
		t.Fatalf("selection wrote a task or repeated the edit: %v %v %d", cards, err, len(server.postedStatements))
	}
}

// An invalid value is different from an omitted preference. It cannot
// select Auto, make a task or be replaced by an implicit write.
func TestAttachedSenderRefusesUnreadableDefaults(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"parallel_defaults":{"hedge":"on","when_busy":"new"}}`)
	vault := testAttachedSender(t, world.core)
	choices, err := world.core.attachedChoices(t.Context(), vault)
	if choices != nil || !errors.Is(err, errHarnessParallelDefaults) {
		t.Fatalf("unreadable preferences %v, %v", choices, err)
	}
	if cards, err := vault.cards(t.Context(), nil); err != nil || len(cards) != 0 || len(server.postedStatements) != 0 {
		t.Fatalf("refusal had an effect: %v %v %d", cards, err, len(server.postedStatements))
	}
}
