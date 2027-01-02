//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercise the signed local queue with a synthetic App. No conversation,
// installation or executable from the machine is opened.

package sidecar

import (
	"slices"
	"testing"
)

// Confirm a path in this test vault alone. Pin the conversation and
// project independently of the request and of the task text.
func testAgyConversation(t *testing.T, path string) (*testAttachedDispatch, *testAttachedCommand) {
	t.Helper()
	row := testAttachedSession()
	row.Harness, row.Version = "agy", "1.5.24"
	row.Models = []*attachedModel{{Id: "current", Name: "current", By: "current", Efforts: []string{"current"}}}
	d := testAttachedDispatchFor(t, row)
	d.session.registration = testConfigId("app")
	d.relay.Process = ProcessIdentity{Pid: 3, StartMillis: 15}
	d.session.hook.Directory = testRootedPath("/synthetic/project")
	d.session.hook.Model = "current"
	for _, pin := range d.local.paths.Paths {
		if pin.Binary == row.Harness && pin.Version == row.Version && pin.Path == path {
			pin.State = "pass"
		}
	}
	if err := d.local.publish(t.Context(), "laptop", []*attachedSession{row}); err != nil {
		t.Fatal(err)
	}
	owner := &testAttachedCommand{process: d.relay.Process, path: testRootedPath("/synthetic/agentapi"), session: "session", directory: testRootedPath("/synthetic/project")}
	return d, owner
}

// Refuse caller selection, another project and an ambiguous conversation
// even when the ambiguity first appears during an established watch.
func TestAgySidecarSendsByConversationId(t *testing.T) {
	ctx := t.Context()
	d, owner := testAgyConversation(t, "sidecar")
	if _, err := d.host.BeginAppWatch(ctx, d.relay, "session", owner); err == nil {
		t.Fatal("caller selected a conversation")
	}
	for _, change := range []func(*testAttachedCommand){
		func(c *testAttachedCommand) { c.session = "other" },
		func(c *testAttachedCommand) { c.directory = testRootedPath("/synthetic/other") },
	} {
		c := *owner
		change(&c)
		if _, err := d.host.BeginAppWatch(ctx, d.relay, "", &c); err == nil {
			t.Fatal("unrelated owner")
		}
	}
	watch, err := d.host.BeginAppWatch(ctx, d.relay, "", owner)
	if err != nil {
		t.Fatal(err)
	}
	d.host.sessions["other"] = &attachedHostSession{relay: d.relay}
	if ok, err := watch.Submit(ctx); err == nil || ok || len(d.origins) != 0 || len(owner.sent) != 0 {
		t.Fatal("ambiguous delivery")
	}
	delete(d.host.sessions, "other")
	if err := watch.Close(ctx); err != nil {
		t.Fatal(err)
	}
	d.host.sessions["other"] = &attachedHostSession{relay: d.relay}
	if _, err := watch.Renew(ctx); err == nil {
		t.Fatal("ambiguous renewal")
	}
	delete(d.host.sessions, "other")
	active, err := watch.Renew(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := active.Submit(ctx); !ok || err != nil || len(d.origins) != 1 || len(owner.sent) != 1 ||
		!slices.Equal(owner.sent[0], []string{"send-message", "session", "--", "read the project"}) {
		t.Fatal("wrong scope", err, owner.sent)
	}
	if err := active.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// Once a verified API has accepted a message its failed reply cannot
// transfer that same request to a hook, a pull or another companion.
func TestAgyUncertainSubmission(t *testing.T) {
	ctx := t.Context()
	d, owner := testAgyConversation(t, "sidecar")
	owner.uncertain = true
	watch, err := d.host.BeginAppWatch(ctx, d.relay, "", owner)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := watch.Submit(ctx); err == nil || ok {
		t.Fatal("uncertain result accepted")
	}
	if err := watch.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if card := d.card(t); !card.finished() || card.Stopped != "delivery_unknown" || card.Result != "" {
		t.Fatal("uncertain result missing")
	}
	if d.next(t, true) != nil || len(d.origins) != 1 || len(owner.sent) != 1 {
		t.Fatal("failed submission fell through")
	}
}

// The separate version-one pull returns text once. The Stop observation
// reports only the final answer after the waiting connection ends.
func TestAgyPullAndStopHook(t *testing.T) {
	ctx := t.Context()
	d, owner := testAgyConversation(t, "pull")
	watch, err := d.host.BeginWatch(ctx, d.relay, "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := watch.Next(ctx)
	if err != nil || task == nil || task.Text != "read the project" || len(owner.sent) != 0 {
		t.Fatal("pull lost", err)
	}
	if err := watch.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Complete(ctx, d.relay, "session", "hook", task.Thread, "answer", "done", ""); err != nil {
		t.Fatal(err)
	}
	if card := d.card(t); !card.finished() || card.Result != "answer" || len(d.origins) != 1 {
		t.Fatal("final answer lost")
	}
}

// No alternate model or effort can enter an App offer through a
// companion, a pull, a restored account catalogue or an ordinary hook.
func TestAgyOfferIsCurrentModelOnly(t *testing.T) {
	relay := &AttachedHarnessRelay{Binary: "agy", Version: "1.5.24"}
	hook := &AttachedHarnessHook{Model: "current", Effort: "current", RestoreModel: true,
		Models: []AttachedHarnessModel{{Id: "unverified", Efforts: []string{"high"}}}}
	for _, path := range []string{"sidecar", "pull", "hook"} {
		rows := attachedDeliveryModels(relay, hook, path)
		if len(rows) != 1 || rows[0].Id != "current" || rows[0].By != "current" || !slices.Equal(rows[0].Efforts, []string{"current"}) {
			t.Fatal("unexpected switch", path, rows)
		}
	}
}
