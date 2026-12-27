//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The attached dispatch and independent Finish receipt both recheck the active read floor.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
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

// A policy that turns on while the session works on a run leaves the harness its
// turn and ends the run's thread, so the asker reads why it stopped, and so does
// one who had asked it to stop. No later turn answers for that run, and the
// session, still open, takes a new one once the policy allows it.
func TestAttachedStartedFloorChange(t *testing.T) {
	ctx := t.Context()
	for _, first := range []string{"refresh", "route"} {
		for _, stopping := range []bool{false, true} {
			d := newTestAttachedDispatch(t)
			key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
			d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
				return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
			}
			request := *d.sent.Message.Run
			task := d.next(t, true)
			if task == nil || d.card(t).State != "started" {
				t.Fatal("the allowed run did not start")
			}
			if stopping {
				if _, err := d.sender.postPerson(ctx, "", d.card(t), &AgentAttachedRun{Op: "stop"}); err != nil {
					t.Fatal(err)
				}
			}
			key.Key.TeeOnly = true
			if first == "refresh" {
				if err := d.host.publish(ctx); err != nil {
					t.Fatal(err)
				}
			} else if route, err := d.host.Route(ctx, d.relay, "session"); route != nil || !errors.Is(err, ErrComputeModelRefused) {
				t.Fatalf("incorrect route under the floor: %v, %v", route, err)
			}
			card := d.card(t)
			if card.State != "stopped" || !strings.HasPrefix(card.Stopped, "model_refused: Not private is off") || card.Result != "" || card.Stoppable {
				t.Fatalf("%s, stop asked %t: the run the policy ended reads %+v", first, stopping, card)
			}
			if d.host.sessions["session"] != d.session || len(d.session.tasks) != 0 {
				t.Fatalf("%s, stop asked %t: the open session was lost or still holds %d runs", first, stopping, len(d.session.tasks))
			}
			key.Key.TeeOnly = false
			if err := d.host.Complete(ctx, d.relay, "session", "hook", task.Thread, "a later turn", "done", ""); err == nil {
				t.Fatal("a later turn answered for the ended run")
			}
			if _, err := d.sender.postPerson(ctx, "fix", nil, &request); err != nil {
				t.Fatal(err)
			}
			if again := d.next(t, true); again == nil || again.Thread == task.Thread || len(d.origins) != 2 {
				t.Fatalf("%s, stop asked %t: the open session took no new run: %+v", first, stopping, again)
			}
		}
	}
}

// A policy can also turn on while the start receipt is written. No task text
// leaves, and the card, which already reads started, says why the run ended.
func TestAttachedPolicyChangesDuringStart(t *testing.T) {
	d := newTestAttachedDispatch(t)
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		if d.card(t).started {
			key.Key.TeeOnly = true
		}
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	if task := d.next(t, true); task != nil || !key.Key.TeeOnly || len(d.session.tasks) != 0 {
		t.Fatalf("the floor let a task through or kept its reservation: %+v", task)
	}
	if card := d.card(t); card.State != "stopped" || !strings.HasPrefix(card.Stopped, "model_refused: Not private is off") {
		t.Fatalf("the run that never left reads %+v", card)
	}
}

// The app-server's run ends the same way, whether the policy is met before the
// adapter's pass or in the middle of it. The terminal keeps its turn and the
// session stays open. Once that turn is over the session has the person's own
// model back, and its next run answers with its own words alone.
func TestAttachedCodexStartedFloorChange(t *testing.T) {
	ctx := t.Context()
	for _, during := range []bool{false, true} {
		d, peer, queue := testAttachedCodexHost(t, true)
		key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
		d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
			return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
		}
		poll := func(count int) {
			for range count {
				d.host.pollDelivery(ctx, d.host.sessions["session"])
			}
		}
		event := func(method string, value string) AttachedCodexEvent {
			return AttachedCodexEvent{Thread: "session", Turn: "local-turn", Method: method, Value: value}
		}
		request := *d.sent.Message.Run
		poll(2)
		if len(d.origins) != 1 || d.card(t).State != "started" {
			t.Fatal("the allowed run did not start")
		}
		peer.settings.Idle = false
		peer.events = []AttachedCodexEvent{event("item/agentMessage/delta", "before the policy")}
		if during {
			peer.polled = func() { key.Key.TeeOnly = true }
		} else {
			key.Key.TeeOnly = true
		}
		poll(1)
		peer.polled = nil
		if card := d.card(t); card.State != "stopped" || !strings.HasPrefix(card.Stopped, "model_refused: Not private is off") || card.Result != "" {
			t.Fatalf("during the pass %t: the run the policy ended reads %+v", during, card)
		}
		// the turn goes on with the run's model, which its hooks report
		hook := &AttachedHarnessHook{NetworkId: d.relay.NetworkId, Binary: "codex", Session: "session", Version: d.relay.Version,
			Process: d.relay.Process, Model: "selected", RecordStart: d.session.hook.RecordStart}
		if err := d.host.Observe(ctx, d.relay, hook); err != nil {
			t.Fatal(err)
		}
		if row := d.host.sessions["session"]; row == nil || row.hook.Model != "original" || row.session.Path != "app-server" || len(row.tasks) != 0 {
			t.Fatalf("during the pass %t: the open session was lost or changed: %+v", during, row)
		}
		key.Key.TeeOnly = false
		sent, err := d.sender.postPerson(ctx, "fix", nil, &request)
		if err != nil {
			t.Fatal(err)
		}
		d.sent = sent
		peer.events = []AttachedCodexEvent{event("item/agentMessage/delta", "the ended run's words"), event("thread/status/changed", "idle")}
		poll(3)
		if card := d.card(t); card.State != "queued" || card.Position != 1 || len(d.origins) != 1 {
			t.Fatalf("during the pass %t: a run behind the terminal's turn reads %+v", during, card)
		}
		// one pass restores the model, one publishes the idle session, one starts the run
		peer.settings.Idle = true
		poll(3)
		if len(d.origins) != 2 || d.card(t).State != "started" ||
			!slices.Equal(peer.methods, []string{"model/list", "turn/start", "thread/settings/update", "turn/start"}) || peer.params[2]["model"] != "original" {
			t.Fatalf("during the pass %t: the open session took no new run: %+v, %v", during, d.card(t), peer.methods)
		}
		peer.events = []AttachedCodexEvent{event("item/agentMessage/delta", "its own words"), event("thread/status/changed", "idle")}
		poll(2)
		if card := d.card(t); card.State != "finished" || card.Result != "its own words" || len(queue.sent) != 0 {
			t.Fatalf("during the pass %t: the next run reads %+v", during, card)
		}
	}
}

// Every rule's refusal fits a run's stop reason and reads as a stop.
func TestAttachedPolicyStopReason(t *testing.T) {
	settings := DefaultSkillSettings()
	text := ""
	for _, binary := range []string{"claude", "codex", "grok", "agy", "gemini", "copilot"} {
		for _, rule := range []ComputeModelRule{ComputeModelRuleFloor, ComputeModelRuleTeeOnly, ComputeModelRuleProvider, ComputeModelRuleAllow} {
			reason := (&AttachedModelRefusal{binary: binary, rule: rule}).Error()
			if run := (&AgentAttachedRun{Op: "result", Text: &text, StopReason: reason}); !run.valid(settings) || !attachedPolicyStop(reason) {
				t.Errorf("%s under %s cannot end a run with %q", binary, rule, reason)
			}
		}
	}
}

// A session opened while a policy refuses its model still says what it can
// run, so the picker can show why it is closed (FL-1), an older device's task
// gets its refusal in the thread (FL-2), and the session takes a task once the
// policy allows it, with no restart (FL-3).
func TestAttachedOfferUnderFloor(t *testing.T) {
	ctx := t.Context()
	_, a, b := testAttachedClaimPair(t)
	var blocked atomic.Bool
	blocked.Store(true)
	a.host.eligible = func(_ context.Context, _ *attachedVault, relay *AttachedHarnessRelay) error {
		key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: blocked.Load()}}
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatalf("a session opened under the floor was not attached: %v", err)
	}
	send := func() *AgentSendResult {
		t.Helper()
		choice := a.host.sessions["session"].session.Models[0]
		sent, err := b.vault.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(a.vault.place.sidecarId) + "/session",
			Model: "harness/claude/" + choice.Id, Effort: choice.Efforts[0], Task: "read the project", WhenBusy: "auto"})
		if err != nil {
			t.Fatal(err)
		}
		return sent
	}
	refused := send()
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); task != nil || err != nil {
		t.Fatalf("the floor let a task through: %+v, %v", task, err)
	}
	thread, err := b.vault.agents.Thread(ctx, refused.RepoId, refused.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	card, err := b.vault.card(ctx, thread, nil)
	if err != nil || len(thread.Messages) != 2 || card.State != "failed" || !strings.HasPrefix(card.Reason, "model_refused: Not private is off") {
		t.Fatalf("the refusal was not the thread's one answer: %+v, %v", card, err)
	}
	offers, err := a.vault.offers(ctx)
	if err != nil || len(offers) != 1 || offers[0].session.Session != "session" {
		t.Fatalf("the refused session left the person's list: %+v, %v", offers, err)
	}
	blocked.Store(false)
	send()
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); err != nil || task == nil {
		t.Fatalf("the session took no task after the floor was lifted: %v", err)
	}
}

// Each hook event of a session asks for its route. A policy that refuses the
// session changes nothing in its offer, so asking writes the offer only when a
// waiting task was refused with it (FL-1).
func TestAttachedRouteUnderFloorKeepsOffer(t *testing.T) {
	ctx := t.Context()
	_, a, b := testAttachedClaimPair(t)
	var blocked atomic.Bool
	a.host.eligible = func(_ context.Context, _ *attachedVault, relay *AttachedHarnessRelay) error {
		key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: blocked.Load()}}
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	choice := a.host.sessions["session"].session.Models[0]
	if _, err := b.vault.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(a.vault.place.sidecarId) + "/session",
		Model: "harness/claude/" + choice.Id, Effort: choice.Efforts[0], Task: "read the project", WhenBusy: "queue"}); err != nil {
		t.Fatal(err)
	}
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", false); task != nil || err != nil {
		t.Fatalf("the busy session did not queue the task: %+v, %v", task, err)
	}
	blocked.Store(true)
	repo := a.vault.repo.(*testAttachedVaultRepo)
	before := repo.writeCount
	for i := range 3 {
		if _, err := a.host.Route(ctx, a.relay, "session"); !attachedPolicyRefusal("claude", err) {
			t.Fatalf("the refused session's route: %v", err)
		}
		// the first refuses the waiting task, which the offer counts
		if repo.writeCount != before+1 {
			t.Fatalf("%d asks wrote the offer %d times", i+1, repo.writeCount-before)
		}
	}
	offers, err := a.vault.offers(ctx)
	if err != nil || len(offers) != 1 || offers[0].session.Queued != 0 {
		t.Fatalf("the refused session's offer: %+v, %v", offers, err)
	}
}

// Losing the binding itself, here to a gateway grant, still ends the offer.
func TestAttachedOfferEndsWithBinding(t *testing.T) {
	ctx := t.Context()
	_, a, _ := testAttachedClaimPair(t)
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	lease := a.host.sessions["session"].claim.lease
	a.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error { return errAttachedStale }
	a.hook.Start = false
	if err := a.host.Observe(ctx, a.relay, a.hook); !errors.Is(err, errAttachedStale) {
		t.Fatalf("a withdrawn binding was observed: %v", err)
	}
	offers, err := a.vault.offers(ctx)
	if err != nil || len(offers) != 0 || len(a.host.sessions) != 0 || lease.live() {
		t.Fatalf("a withdrawn binding kept %d offers and its claim (%t): %v", len(offers), lease.live(), err)
	}
}
