//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercise the receiving host from its registered session poller through
// the real signed inbox, queue, model choice, dispatch and result.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// Only the synthetic peer controls availability and the event order.
type testAttachedCodexPeer struct {
	*testAttachedCodex
	*testAttachedApproval
	settings     AttachedCodexSettings
	events       []AttachedCodexEvent
	refuseModels bool
	uncertain    bool
	// Whether its connection is gone, which the next poll meets.
	lost bool
	// Runs as the pass reads its next event.
	polled func()
}

// The original settings belong to the terminal rather than the run.
func (self *testAttachedCodexPeer) Settings(ctx context.Context) (AttachedCodexSettings, error) {
	return self.settings, ctx.Err()
}

// Return the next recorded event immediately, or nil when the queue is empty.
func (self *testAttachedCodexPeer) Poll(ctx context.Context) (*AttachedCodexEvent, error) {
	if self.polled != nil {
		self.polled()
	}
	if self.lost {
		return nil, errors.New("synthetic disconnect")
	}
	if len(self.events) == 0 {
		return nil, ctx.Err()
	}
	event := self.events[0]
	self.events = self.events[1:]
	return &event, ctx.Err()
}

// A documented refusal and a lost turn response have distinct outcomes.
func (self *testAttachedCodexPeer) Exchange(ctx context.Context, data []byte) ([]byte, error) {
	var request struct{ Method string }
	if err := json.Unmarshal(data, &request); err != nil {
		return nil, err
	}
	reply, err := self.testAttachedCodex.Exchange(ctx, data)
	if request.Method == "model/list" && self.refuseModels {
		return nil, ErrAttachedCodexCurrentModel
	}
	if request.Method == "turn/start" && self.uncertain {
		return nil, errors.New("synthetic disconnect")
	}
	return reply, err
}

// Start on the documented app-server path with an independently passing
// queue. The request, disclosure and model authority use signed fixtures.
func testAttachedCodexHost(t *testing.T, alternate bool) (*testAttachedDispatch, *testAttachedCodexPeer, *testAttachedCommand) {
	t.Helper()
	row := testAttachedSession()
	row.Harness, row.Version, row.Path = "codex", "0.172.0", "app-server"
	row.Models = []*attachedModel{{Id: "original", Name: "Original", By: "current", Efforts: []string{"medium"}}}
	if alternate {
		row.Models = []*attachedModel{{Id: "selected", Name: "Selected", By: "turn", Efforts: []string{"ultra"}}}
	}
	d := testAttachedDispatchFor(t, row)
	for _, pin := range d.local.paths.Paths {
		if pin.Binary == row.Harness && pin.Version == row.Version && pin.Path == "queue" {
			pin.State = "pass"
		}
	}
	clock := newHarnessTestClock()
	clock.now = d.host.clock.Now()
	d.host.clock = clock
	d.host.register = func(context.Context, *attachedVault, *AttachedHarnessRelay, *AttachedHarnessHook) (AgentName, error) {
		return row.Agent, nil
	}
	d.relay.Process = ProcessIdentity{Pid: 9, StartMillis: 14}
	d.relay.Client, d.relay.Agent = "codex-mcp-client", "fix"
	peer := &testAttachedCodexPeer{testAttachedCodex: &testAttachedCodex{process: d.relay.Process}, testAttachedApproval: &testAttachedApproval{},
		settings: AttachedCodexSettings{Session: row.Session, Model: "original", Effort: "medium", CanRestore: true, Idle: true}}
	queue := &testAttachedCommand{process: d.relay.Process, path: filepath.Join(t.TempDir(), "codex")}
	hook := &AttachedHarnessHook{NetworkId: d.relay.NetworkId, Binary: row.Harness, Session: row.Session, Version: row.Version,
		Process: d.relay.Process, Project: "project", Model: "original", Effort: "medium", Permission: "ask", Idle: true,
		Paths: []string{"app-server", "queue", "hook"}, FirstCapture: true, RecordStart: d.session.hook.RecordStart}
	delete(d.host.sessions, row.Session)
	if err := d.host.Observe(t.Context(), d.relay, hook); err == nil {
		t.Fatal("unverified first capture")
	}
	hook.Codex = &AttachedCodexDelivery{App: peer, Queue: queue}
	if err := d.host.Observe(t.Context(), d.relay, hook); err != nil {
		t.Fatal(err)
	}
	d.session = d.host.sessions[row.Session]
	return d, peer, queue
}

// The first poll negotiates models and publishes the exact effort.
// A busy terminal remains untouched until its idle state returns.
func TestAttachedCodexDeliveryPoll(t *testing.T) {
	d, peer, queue := testAttachedCodexHost(t, true)
	ctx := t.Context()
	poll := func() { d.host.pollDelivery(ctx, d.host.sessions["session"]) }
	poll()
	offers, err := d.local.offers(ctx)
	if err != nil || len(offers) != 1 || len(offers[0].session.Models) != 1 || offers[0].session.Models[0].By != "turn" ||
		offers[0].session.Models[0].Id != "selected" || len(d.origins) != 0 {
		t.Fatal("missing live model offer", err)
	}
	peer.settings.Idle = false
	poll()
	if len(d.origins) != 0 {
		t.Fatal("task entered a busy turn")
	}
	peer.settings.Idle = true
	poll()
	poll()
	if len(d.origins) != 1 || !slices.Equal(peer.methods, []string{"model/list", "turn/start"}) || peer.params[1]["effort"] != "ultra" {
		t.Fatal("turn missing", peer.methods)
	}
	peer.events = []AttachedCodexEvent{
		{Thread: "session", Turn: "local-turn", Method: "item/agentMessage/delta", Value: "synthetic answer"},
		{Thread: "session", Turn: "local-turn", Method: "usageLimitExceeded"},
		{Thread: "session", Turn: "local-turn", Method: "thread/status/changed", Value: "idle"},
	}
	poll()
	poll()
	poll()
	card := d.card(t)
	if !card.finished() || card.Reason != "usageLimitExceeded" || card.Result != "synthetic answer" || len(queue.sent) != 0 ||
		!slices.Equal(peer.methods, []string{"model/list", "turn/start", "thread/settings/update"}) || peer.params[2]["model"] != "original" {
		t.Fatal("turn did not restore or finish", peer.methods)
	}
}

// Unknown protocol can choose the confirmed queue only before delivery.
// A missing queue proof leaves only the independently passing hook.
func TestAttachedCodexDeliveryFallback(t *testing.T) {
	for _, allowQueue := range []bool{true, false} {
		d, peer, queue := testAttachedCodexHost(t, false)
		peer.unknown = true
		if !allowQueue {
			queue.process.StartMillis++
		}
		d.host.pollDelivery(t.Context(), d.session)
		current := d.host.sessions["session"]
		want := "hook"
		if allowQueue {
			want = "queue"
		}
		if current == nil || current.session.Path != want || current.session.Models[0].By != "current" || len(d.origins) != 0 {
			t.Fatal("wrong pre-admission fallback")
		}
		d.host.pollDelivery(t.Context(), current)
		d.host.pollDelivery(t.Context(), current)
		if allowQueue {
			if len(queue.sent) != 1 || len(d.origins) != 1 || !slices.Equal(queue.sent[0], []string{"queue", "--resume", "session", "--", "read the project"}) {
				t.Fatal("wrong queue submission", queue.sent)
			}
		} else if len(queue.sent) != 0 || len(d.origins) != 0 {
			t.Fatal("invalid queue consumed the task")
		}
	}
}

// The queue of one session, which runs asked each time its program is looked up.
type testAttachedAskedCommand struct {
	*testAttachedCommand
	askedCount int
	asked      func(count int)
}

func (self *testAttachedAskedCommand) VerifiedPath(ctx context.Context, process ProcessIdentity, binary string) (string, error) {
	self.askedCount += 1
	self.asked(self.askedCount)
	return self.testAttachedCommand.VerifiedPath(ctx, process, binary)
}

// A policy that turns on just before a run goes to the queue leaves nothing uncertain: the session stays open, and takes
// the next run once the policy is off.
func TestAttachedCodexQueuePolicyKeepsTheSession(t *testing.T) {
	d, peer, queue := testAttachedCodexHost(t, false)
	ctx := t.Context()
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	d.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	request := *d.sent.Message.Run
	peer.unknown = true
	poll := func() { d.host.pollDelivery(ctx, d.host.sessions["session"]) }
	poll()
	row := d.host.sessions["session"]
	if row == nil || row.session.Path != "queue" {
		t.Fatalf("the session went over to no queue: %+v", row)
	}
	// looked up once as the pass begins, then once more by the submission
	asked := &testAttachedAskedCommand{testAttachedCommand: queue, asked: func(count int) { key.Key.TeeOnly = key.Key.TeeOnly || count == 2 }}
	row.codex.delivery.Queue = asked
	poll()
	if asked.askedCount != 2 || !key.Key.TeeOnly {
		t.Fatalf("the program was looked up %d times", asked.askedCount)
	}
	if now := d.host.sessions["session"]; now != row || len(queue.sent) != 0 || len(d.origins) != 0 {
		t.Fatalf("the policy ended the open session: %+v, %d runs sent", now, len(queue.sent))
	}
	key.Key.TeeOnly = false
	sent, err := d.sender.postPerson(ctx, "fix", nil, &request)
	if err != nil {
		t.Fatal(err)
	}
	d.sent = sent
	poll()
	poll()
	if len(queue.sent) != 1 || len(d.origins) != 1 {
		t.Fatalf("the session took %d runs once the policy was off, card %+v", len(queue.sent), d.card(t))
	}
}

// A refusal to list models leaves this session on its own settings.
// A disconnect after turn/start cannot send the same task to the queue.
func TestAttachedCodexDeliveryUncertain(t *testing.T) {
	d, peer, queue := testAttachedCodexHost(t, false)
	peer.refuseModels = true
	peer.uncertain = true
	d.host.pollDelivery(t.Context(), d.session)
	current := d.host.sessions["session"]
	if current == nil || current.session.Path != "app-server" || current.session.Models[0].By != "current" {
		t.Fatal("lost the current model")
	}
	d.host.pollDelivery(t.Context(), current)
	d.host.pollDelivery(t.Context(), current)
	if d.host.sessions["session"] != nil || len(queue.sent) != 0 || len(d.origins) != 1 || !d.card(t).finished() ||
		!slices.Equal(peer.methods, []string{"model/list", "turn/start"}) || peer.params[1]["model"] != nil || peer.params[1]["effort"] != nil {
		t.Fatal("unconfirmed handoff reached another path", peer.methods)
	}
}

// A transport lost under a running turn ends that run, and the one that waited
// behind it is refused, so neither asker waits on a session that is over.
func TestAttachedCodexDeliveryLost(t *testing.T) {
	d, peer, queue := testAttachedCodexHost(t, true)
	ctx := t.Context()
	poll := func() { d.host.pollDelivery(ctx, d.host.sessions["session"]) }
	poll()
	poll()
	if len(d.origins) != 1 {
		t.Fatal("the first run did not start", peer.methods)
	}
	worked := d.sent
	waited, err := d.sender.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(d.local.place.sidecarId) + "/session",
		Model: "harness/codex/selected", Effort: "ultra", Task: "read the project again", WhenBusy: "queue"})
	if err != nil {
		t.Fatal(err)
	}
	poll()
	if held := d.host.sessions["session"].tasks; len(held) != 2 {
		t.Fatalf("the session holds %d runs, not the running one and the one behind it", len(held))
	}
	peer.lost = true
	poll()
	if d.host.sessions["session"] != nil || len(d.host.ended) != 0 || len(queue.sent) != 0 || len(d.origins) != 1 {
		t.Fatalf("the lost session stands %t, %d ends wait, %d runs went to the queue, %d started",
			d.host.sessions["session"] != nil, len(d.host.ended), len(queue.sent), len(d.origins))
	}
	d.sent = worked
	if card := d.card(t); !card.finished() || card.Stopped != "delivery_unknown" {
		t.Errorf("the running run reads %+v", card)
	}
	d.sent = waited
	if card := d.card(t); card.State != "failed" || card.Reason != "session_closed: The session closed before it reached this task." {
		t.Errorf("the waiting run reads %+v", card)
	}
}
