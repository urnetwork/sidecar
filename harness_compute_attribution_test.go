//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A private broker that accepts the ordinary direct authorization request without
// connecting to any service. The production direct path constructs its wire fields.
type harnessAttributionBroker struct{}

func (harnessAttributionBroker) Authorize(_ context.Context, ask func(uint64, time.Time) *protocol.InferAuthorizeRequest) (*protocol.InferAuthorizeAnswer, error) {
	ask(1, time.Unix(1, 0))
	return &protocol.InferAuthorizeAnswer{}, nil
}

func harnessAttributionWire(t *testing.T, request *InferRequest) []byte {
	t.Helper()
	path := &InferDirectPath{broker: harnessAttributionBroker{}}
	_, sent, err := path.authorize(t.Context(), &InferCall{
		Request: request,
		Entry:   &InferCatalogEntry{ContextWindow: 1000, MaxOutput: 100},
		Name:    harnessTestModel,
	}, &inferDirectPlan{requestId: NewId()}, 0)
	if err != nil || sent == nil {
		t.Fatalf("build the signed broker authorization: %v", err)
	}
	return sent.GetAgentId()
}

// Two live runs of the same registered name need separate handles for their
// events, disclosure dialogs and local model conversations. The broker bills
// both against the opaque agent registration in the independently read card.
func TestHarnessConcurrentRunsBillRegisteredAgent(t *testing.T) {
	cards := newTestAgentCardsWorld(t)
	laptop, phone := cards.client(cards.laptop), cards.client(cards.phone)
	registry, _ := newAgentRegistryTestSidecar(t, NewSidecarMemoryBackend(), newFakeKeyStore(), true)
	laptop.args.AgentId = registry.ResolveAgentId
	world := newTestAgentsHarness(t, laptop)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const label = "reviewer"
	start := func() HarnessAgent {
		t.Helper()
		agent, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: label, Model: harnessTestModel})
		if err != nil || agent == nil || agent.Name() != label {
			t.Fatalf("start the named Harness agent: %v", err)
		}
		return agent
	}
	cardId := func() Id {
		t.Helper()
		read, err := phone.Card(ctx, label)
		if err != nil || read == nil || read.AgentCardRead == nil || read.Card == nil || read.Card.AgentId == (Id{}) {
			t.Fatalf("read the registered reviewer on the second device: %v", err)
		}
		return read.Card.AgentId
	}
	expectDispatch := func(agent HarnessAgent, request *InferRequest, registered Id) {
		t.Helper()
		if request.AgentId == nil || *request.AgentId != agent.Id() || request.RunId == nil || *request.RunId != agent.Run().Id() {
			t.Fatalf("the inference request lost its live agent or run handle: %+v", request)
		}
		if got := harnessAttributionWire(t, request); !bytes.Equal(got, registered[:]) {
			t.Errorf("run %s booked under broker agent %x, want signed card %x", agent.Run().Id(), got, registered[:])
		}
	}
	next := func() *InferRequest {
		t.Helper()
		select {
		case request := <-world.router.called:
			return request
		case <-ctx.Done():
			t.Fatalf("wait for Harness dispatch: %v", ctx.Err())
			return nil
		}
	}
	first, second := start(), start()
	if first.Id() == second.Id() || first.Run().Id() == second.Run().Id() {
		t.Fatal("same-label sessions lost their distinct live handles")
	}
	stable := cardId()
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	for range 2 {
		world.router.script(&harnessScriptedCall{events: harnessTextCall("complete").events, release: release})
	}
	requests := make([]*InferRequest, 0, 2)
	for _, agent := range []HarnessAgent{first, second} {
		if err := agent.Prompt(ctx, "Review this change.", nil); err != nil {
			t.Fatal(err)
		}
		request := next()
		expectDispatch(agent, request, stable)
		requests = append(requests, request)
	}
	if !first.Running() || !second.Running() || inferEngineConversationKey(requests[0]) == inferEngineConversationKey(requests[1]) {
		t.Fatal("concurrent agents must keep independent running state and local model conversation keys")
	}
	unblock()
	for _, agent := range []HarnessAgent{first, second} {
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	first.Close()
	if _, found := world.harness.Agent(first.Id()); found {
		t.Fatal("the closed first handle stayed live")
	}
	if live, found := world.harness.Agent(second.Id()); !found || live != second {
		t.Fatal("closing the first session removed its live sibling")
	}
	if _, err := laptop.Retire(ctx, label); err != nil {
		t.Fatal(err)
	}
	if err := registry.AgentRevoke(stable); err != nil {
		t.Fatal(err)
	}
	cards.clock.Set(cards.clock.Now().Add(cards.settings.NameReuseAfter + time.Second))
	replacement := start()
	fresh := cardId()
	if fresh == stable {
		t.Fatal("a re-registration after revocation reused its former identity")
	}
	world.router.script(harnessTextCall("new registration"))
	if err := replacement.Prompt(ctx, "Review again.", nil); err != nil {
		t.Fatal(err)
	}
	expectDispatch(replacement, next(), fresh)
	if err := replacement.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	// A prepared request from the still-open older run must never adopt the
	// replacement subject, including when its broker authorization is retried.
	expectDispatch(second, requests[1], stable)
	// If an already-open session can start another request after revocation,
	// it must not switch to the newly registered agent's account.
	world.router.script(harnessTextCall("previous session"))
	if err := second.Prompt(ctx, "Finish the previous review.", nil); err == nil {
		if err := second.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case request := <-world.router.called:
			expectDispatch(second, request, stable)
		default:
			original := second.(*harnessAgent)
			original.stateLock.Lock()
			stopped := original.lastStopReason
			original.stateLock.Unlock()
			if stopped != HarnessStopError {
				t.Fatalf("the previous session made no request and did not refuse: %s", stopped)
			}
		}
	}
}

// Importers such as the direct SDK and gateway already supply an opaque agent
// ID. Their wire attribution and the device-only form stay compatible.
func TestDirectBillingPreservesOrdinaryCallerAgent(t *testing.T) {
	id := NewId()
	if got := harnessAttributionWire(t, &InferRequest{AgentId: &id}); !bytes.Equal(got, id[:]) {
		t.Fatalf("ordinary caller was billed under %x, want %x", got, id[:])
	}
	if got := harnessAttributionWire(t, &InferRequest{}); len(got) != 0 {
		t.Fatalf("device-only inference unexpectedly named agent %x", got)
	}
}
