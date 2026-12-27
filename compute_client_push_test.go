//go:build !js && !ios_extension && !sidecar_http

package sidecar

// The compute client beside the push topic (compute_client_test.go's fixtures, with the push client's own): a hint asks a
// read, and the poll stands down while a generation holds the topic.

import (
	"context"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// The compute topic is a raised clock in §6.8's registry (QD-1238), so a generation's feed takes the client's
// subscription, and a hint on it reaches the subscriber.
func TestComputeTopicIsARaisedClock(t *testing.T) {
	if PushTopicClassOf(PushTopicCompute) != PushTopicClock || !PushTopicRaisesClock(PushTopicCompute) {
		t.Errorf("class %d, raises %t", PushTopicClassOf(PushTopicCompute), PushTopicRaisesClock(PushTopicCompute))
	}
	feed := NewPushTestFeed(t)
	notices := []PushNotice{}
	remove, err := feed.Subscribe(PushTopicCompute, func(notice PushNotice) {
		notices = append(notices, notice)
	})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer remove()
	feed.ApplyHint(&protocol.PushHint{Topic: PushTopicCompute, Version: 1795000000000, Seq: 1})
	if len(notices) != 1 || notices[0].Topic != PushTopicCompute || notices[0].Version != 1795000000000 {
		t.Errorf("notices %+v", notices)
	}
}

// The client's part of a generation subscribes to the compute topic on the generation's Subprotocol and holds it
// while the generation runs, so the poll stands down, and a hint on the topic asks a read (QD-1238); a generation
// without push holds nothing, and its client keeps polling.
func TestComputeHintComponentHoldsThePushTopic(t *testing.T) {
	host := newTestComputeHost(t, testComputeApi(nil))
	client := newTestComputeClient(t, host, nil)
	fixture := newTestSubprotocol(t, nil)
	fetches := make(chan struct{}, 16)
	pushClient, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol,
		Store:       newTestPushStore(),
		Clock:       newTestEnvelopeClock(),
		Log:         NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		fetches <- struct{}{}
		return &protocol.PollResponse{Reset_: &protocol.PushReset{Epoch: 1, Complete: true}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pushClient.Close()
	testAwait(t, fetches, "the first resync")

	component := &computeHintComponent{client: client}
	if err := checkSidecarComponentName(component.Name()); err != nil {
		t.Errorf("name %q: %v", component.Name(), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol}); err != nil {
		t.Fatal(err)
	}
	if !client.pushHeld() {
		t.Error("the generation does not hold the compute topic")
	}
	fixture.receive(connect.ControlId, testPushFrame(t, protocol.MessageType_PUSH_HINT, &protocol.PushHint{
		Seq: 1, Topic: PushTopicCompute, Version: 1795000000000,
	}), connect.Peer{TransportType: connect.TransportTypeH1})
	testAwait(t, client.asks, "the hint's read")

	other := newTestComputeClient(t, host, nil)
	if err := (&computeHintComponent{client: other}).Attach(&SidecarEnv{Ctx: ctx}); err != nil || other.pushHeld() {
		t.Errorf("a generation without push: held %t, %v", other.pushHeld(), err)
	}
}

// The balance moved while the device was away, and the push client applied the page that says so before the client's
// part of the generation attached: the client is told as it attaches, and asks for a read.
func TestComputeHintComponentHearsWhatMovedBeforeIt(t *testing.T) {
	for _, moved := range []bool{true, false} {
		client := newTestComputeClient(t, newTestComputeHost(t, testComputeApi(nil)), nil)
		topics := []string{}
		if moved {
			topics = append(topics, PushTopicCompute)
		}
		fixture := newTestAppliedPush(t, topics...)
		if err := (&computeHintComponent{client: client}).Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: fixture.subprotocol}); err != nil {
			t.Fatal(err)
		}
		asked := false
		select {
		case <-client.asks:
			asked = true
		default:
		}
		if asked != moved {
			t.Errorf("a page before the component that names the topic %t asked for a read %t", moved, asked)
		}
	}
}
