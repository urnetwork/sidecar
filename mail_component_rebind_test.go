//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"testing"
)

// Binds client to another store's state in the middle of its generation, as a join of that store does, and answers the
// binding that stands from then on.
func testMailBindAnotherStore(t *testing.T, world *mailClientTestWorld) *MailBinding {
	t.Helper()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(world.device, nil, nil, nil)
	if err := engine.Install(world.repos.state(), nil); err != nil {
		t.Fatal(err)
	}
	next := *binding
	next.Engine = engine
	world.client.Bind(&next)
	bound, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

// A generation reads the member's mailbox with one ingestor for as long as the store and the user root stand. After a
// change of store it reads the new one, and nobody reads the one it left; and an ingestor begun before the device knew
// its user root is built again once it does.
func TestMailComponentReadsTheMailboxOfTheStoreItWentOverTo(t *testing.T) {
	world := newMailClientTestWorld(t)
	world.enable()
	client := world.client
	client.setNetworkRow(NetworkLabelRow{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	defer client.stopRun(run)
	binding, _, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	client.passIngest(run, binding)
	rootless, rootlessDone := run.ingestor, run.ingestDone
	if rootless == nil || rootless.root != "" {
		t.Fatal("no ingestor of the first pass")
	}
	client.setNetworkRow(testMailIngestNetwork())
	client.passIngest(run, binding)
	left, leftDone := run.ingestor, run.ingestDone
	if left == rootless || left.root != testMailIngestRoot {
		t.Fatalf("the ingestor reads addresses under %q once the root is known", left.root)
	}
	client.passIngest(run, binding)
	if run.ingestor != left {
		t.Fatal("a later pass over the same store built a second ingestor")
	}

	bound := testMailBindAnotherStore(t, world)
	// a pass that began before the change builds nothing over the store that was left
	client.passIngest(run, binding)
	if run.ingestor != left {
		t.Fatal("a pass over the replaced binding built an ingestor")
	}
	client.passIngest(run, bound)
	if run.ingestor == left || run.ingestBase.engine != bound.Engine {
		t.Fatal("the ingestor still reads the store this device left")
	}
	for name, done := range map[string]chan struct{}{"without a root": rootlessDone, "of the store left": leftDone} {
		select {
		case <-done:
		default:
			t.Errorf("the ingestor %s still runs beside the new one", name)
		}
	}
	select {
	case <-run.ingestDone:
		t.Error("the new ingestor ended")
	default:
	}
}

// The receiver writes to the store the device is on: a change of store ends the one over the store it left and starts
// another, and a later pass keeps that one.
func TestMailComponentReceivesIntoTheStoreItWentOverTo(t *testing.T) {
	world := newMailClientTestWorld(t)
	receivers := []*mailReceiverTestWorld{newMailReceiverTestWorld(t, nil), newMailReceiverTestWorld(t, nil)}
	startedCount, closedCount := 0, 0
	world.client.componentSeams = &mailComponentSeams{
		mayReceive: func() bool { return true },
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			receiver := receivers[startedCount].newReceiver(nil)
			startedCount += 1
			return receiver, func() { closedCount += 1 }, nil
		},
	}
	world.enable()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	defer world.client.stopRun(run)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	world.client.passReceive(run, binding)
	world.client.passReceive(run, binding)
	if startedCount != 1 || closedCount != 0 {
		t.Fatalf("two passes over one store started %d receivers and closed %d", startedCount, closedCount)
	}
	bound := testMailBindAnotherStore(t, world)
	world.client.passReceive(run, bound)
	world.client.passReceive(run, bound)
	if startedCount != 2 || closedCount != 1 || run.receiverBase.engine != bound.Engine {
		t.Fatalf("after the change of store %d receivers started and %d closed", startedCount, closedCount)
	}
	if status := world.client.receiverStatus; !status.Running {
		t.Errorf("the receiver's status %+v", status)
	}
}

// The sender takes what waits in the mailbox of the store the device is on.
func TestMailComponentSendsFromTheStoreItWentOverTo(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	client, run := sender.client, sender.run
	client.enabledLocally = true
	client.passSmtp(run, sender.binding)
	left := run.smtp
	if left == nil {
		t.Fatalf("no sender: %v", sender.world.log.snapshot())
	}
	bound := testMailBindAnotherStore(t, sender.world.mailClientTestWorld)
	client.passSmtp(run, bound)
	if run.smtp == nil || run.smtp == left {
		t.Fatalf("the sender still reads the store this device left: %v", sender.world.log.snapshot())
	}
	next := run.smtp
	client.passSmtp(run, bound)
	if built, releases := resolvers.snapshot(); run.smtp != next || len(built) != 2 || releases[0] != 1 || releases[1] != 0 {
		t.Errorf("the senders built %d resolvers, released %v", len(built), releases)
	}
}
