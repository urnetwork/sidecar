//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

// The event reads and tokens the world's client asked for so far.
func testSupportAsks(world *testSupportWorld) (reads func() int64, tokens func() int64) {
	httpClient := world.service.client()
	transport := &testSupportReadTransport{base: httpClient.Transport, held: make(chan struct{}, 1), release: make(chan struct{})}
	httpClient.Transport = transport
	world.client.service = newSupportService(httpClient, world.client.settings)
	tokenCount := int64(0)
	sources := world.sources.all()
	sources.Tokens = testSupportStateToken(func(ctx context.Context) (string, error) {
		tokenCount += 1
		return world.sources.SupportToken(ctx)
	})
	world.client.SetSources(sources)
	return transport.reads.Load, func() int64 { return tokenCount }
}

// Whether a generation's push tells anybody of the support topic.
func testSupportTopicHeld(generation *testSubprotocol) bool {
	feed := generation.subprotocol.pushClient.Load().feed
	feed.stateLock.Lock()
	defer feed.stateLock.Unlock()
	return 0 < len(feed.topicSubscribers[PushTopicSupport])
}

// With the signed address there, a device whose person never agreed to the notice asks the service for nothing: no
// events, no token, no topic, whatever wakes it, and State says that nothing was asked. An agreement, to an older
// version too, starts all of it.
func TestSupportAsksForNothingBeforeThePersonAgreed(t *testing.T) {
	world := newTestSupportWorld(t)
	reads, tokens := testSupportAsks(world)
	world.sources.acknowledged = 0
	fixture := newTestSupportPush(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	component := &supportHintComponent{client: world.client}
	if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := world.client.pass(); err != nil {
			t.Fatalf("a pass with nothing to ask: %v", err)
		}
		world.client.PassiveWakeView()
	}
	if reads() != 0 || tokens() != 0 {
		t.Fatalf("%d reads and %d tokens of a person who never agreed", reads(), tokens())
	}
	if testSupportTopicHeld(fixture) {
		t.Fatal("the topic is held for a person who never agreed")
	}
	if state, err := world.client.State(); err != nil || *state != (SupportStateView{Version: 1, Open: true, Unasked: true}) {
		t.Fatalf("the state of a service that wasn't asked: %+v, %v", state, err)
	}

	world.sources.acknowledged = 1
	if err := world.client.pass(); err != nil {
		t.Fatal(err)
	}
	if reads() != 1 || tokens() != 1 {
		t.Fatalf("%d reads and %d tokens once the person agreed", reads(), tokens())
	}
	if state, err := world.client.State(); err != nil || !state.Reached || state.Unasked {
		t.Fatalf("the state after the first read: %+v, %v", state, err)
	}
	// a generation that ran before holds the topic from now on, and a new one at once
	next := newTestSupportPush(t)
	if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: next.subprotocol}); err != nil {
		t.Fatal(err)
	}
	if !testSupportTopicHeld(next) {
		t.Error("a new generation does not hold the topic")
	}
	deadline := time.After(testScaled(30 * time.Second))
	for !testSupportTopicHeld(fixture) {
		select {
		case <-deadline:
			t.Fatal("the generation that ran before does not hold the topic")
		default:
			runtime.Gosched()
		}
	}
}

// A conversation this device holds is read whether or not the agreement can be read.
func TestSupportAsksWhereAMessageOfThePersonsExists(t *testing.T) {
	world := newTestSupportWorld(t)
	reads, _ := testSupportAsks(world)
	if _, err := world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: "the VPN drops after sleep"}); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 1 {
		t.Fatalf("%d posts, want the message", len(posts))
	}
	world.sources.acknowledged = 0
	before := reads()
	world.pass()
	if got := reads() - before; got != 1 {
		t.Fatalf("%d reads of a conversation this device holds, want 1", got)
	}
}

// The person agrees on their phone. Their laptop learns it from their own config, in the vault, which it reads once and
// then only when storage told it of a change, somebody turned to support here, or a failed read is due again.
func TestSupportAgreementComesFromThePersonsOtherDevice(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	config := world.config.storeOf(t, world.config.laptop)
	check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
		Registry: world.registry, Acks: world.acksOf(t, config), marks: world.marks, Now: world.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	notices := newEvsNoticeCounts()
	agreement := &supportAgreement{
		sources: func() (*supportAgreementSources, error) {
			return &supportAgreementSources{config: config, check: check, notices: notices}, nil
		},
		clock:         world.clock,
		retryInterval: time.Hour,
	}
	// another disclosure's agreement isn't support's
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("inference:engy", 1)); err != nil {
		t.Fatal(err)
	}
	// how often the storage is asked over many of the loop's passes, and what they find
	passes := func(want bool) int {
		t.Helper()
		before := world.config.vault.roundCount
		for range 100 {
			if got := agreement.stands(t.Context(), false); got != want {
				t.Fatalf("the agreement stands %t, want %t", got, want)
			}
		}
		return world.config.vault.roundCount - before
	}
	// one read asks for the file's history and the bytes of its newest versions, far fewer rounds than the passes are
	isOneRead := func(rounds int) bool { return 0 < rounds && rounds < 10 }
	if rounds := passes(false); !isOneRead(rounds) {
		t.Fatalf("%d rounds of the first read", rounds)
	}
	if rounds := passes(false); rounds != 0 {
		t.Fatalf("%d rounds with nothing new", rounds)
	}
	// another repository's change is none of the vault's
	notices.noteRepo(NewId())
	if rounds := passes(false); rounds != 0 {
		t.Fatalf("%d rounds for another repository's change", rounds)
	}
	// a turn to support here reads again, once
	before := world.config.vault.roundCount
	if agreement.stands(t.Context(), true) || !isOneRead(world.config.vault.roundCount-before) {
		t.Fatalf("a turn to support took %d rounds", world.config.vault.roundCount-before)
	}
	// a read that fails is made again after a while, or at the next notice
	world.config.vault.historyErr = errors.New("no answer")
	notices.noteAll()
	passes(false)
	world.config.vault.historyErr = nil
	if rounds := passes(false); rounds != 0 {
		t.Fatalf("%d rounds right after a failed read", rounds)
	}
	world.clock.Advance(time.Hour)
	if rounds := passes(false); !isOneRead(rounds) {
		t.Fatalf("%d rounds once the failed read was due", rounds)
	}

	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(SupportDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	notices.noteRef(evsRefKey{repoId: world.config.vaultId, refId: NewId()})
	if rounds := passes(true); !isOneRead(rounds) {
		t.Fatalf("%d rounds to learn of the agreement", rounds)
	}
	// found once, it stands: the versions in it only rise
	notices.noteAll()
	if rounds := passes(true); rounds != 0 {
		t.Fatalf("%d rounds for an agreement already found", rounds)
	}
}

// The person's own agreement on this device is read at the next pass, and a tagged sidecar, which reads no vault, asks
// the storage for nothing.
func TestSupportAgreementHearsThisDevicesOwnAct(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	over := func(config *MemberHarnessConfig, check *ComputeDisclosureCheck) *supportAgreement {
		return &supportAgreement{
			sources: func() (*supportAgreementSources, error) {
				return &supportAgreementSources{config: config, check: check}, nil
			},
			clock:         world.clock,
			retryInterval: time.Hour,
		}
	}
	here := over(world.config.store, world.check)
	if here.stands(t.Context(), false) {
		t.Fatal("an agreement before the person made one")
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(SupportDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	if !here.stands(t.Context(), false) {
		t.Fatal("the person's own agreement on this device was not read")
	}

	config := world.config.storeOf(t, world.config.tagged)
	check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
		Registry: world.registry, Acks: world.acksOf(t, config), marks: world.marks, Now: world.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := world.config.vault.roundCount
	if over(config, check).stands(t.Context(), true) || world.config.vault.roundCount != before {
		t.Fatalf("a tagged sidecar took the person's agreement, or asked the storage %d times", world.config.vault.roundCount-before)
	}
}
