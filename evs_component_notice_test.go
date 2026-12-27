//go:build !sidecar_http && !ios_extension && !js

// What the evs component takes of a notice as it arrives (evs_hint.go's joined row): a read that starts because of the
// notice joins none evs answered before it, though the component's queue has not reached the notice yet, whoever the
// push feed tells of it, and after each way a notice may have been lost.

package sidecar

import (
	"bytes"
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A reader of a world of one file, on a generation of the evs component whose queue is held busy until the test ends,
// with a push feed whose refetch never answers.
type evsTestNoticeWorld struct {
	world     *evsTestWorld
	reader    *evsTestClient
	counts    *evsTestReadCounts
	component *EvsComponent
	env       *SidecarEnv
	push      *PushClient
}

// Every part ends at t's cleanup.
func newEvsTestNoticeWorld(t *testing.T, content []byte) *evsTestNoticeWorld {
	t.Helper()
	world, reader, counts := newEvsTestSharedWorld(t, content)
	fixture := newTestSubprotocol(t, nil)
	push, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol,
		Store:       newTestPushStore(),
		Clock:       newTestEnvelopeClock(),
		Log:         NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	queue := newSidecarComponentQueue(ctx, 32, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	component := NewEvsComponent(reader.client)
	busy, free := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(free)
		cancel()
		queue.closeAndWait()
		component.Close()
		push.Close()
	})
	env := &SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol, queue: queue}
	if !env.Enqueue(0, func(ctx context.Context) {
		close(busy)
		<-free
	}) {
		t.Fatal("the queue took nothing")
	}
	<-busy
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	return &evsTestNoticeWorld{world: world, reader: reader, counts: counts, component: component, env: env, push: push}
}

// A read begun after the notice does not take the answer evs made before it.
func TestEvsComponentTakesANoticeBeforeItsQueueDoes(t *testing.T) {
	first, second := evsTestContent("before the notice", 100*1024), evsTestContent("another device's push", 100*1024)
	for _, notice := range []struct {
		name    string
		receive func(test *evsTestNoticeWorld, version uint64) bool
	}{
		{name: "a hint", receive: func(test *evsTestNoticeWorld, version uint64) bool {
			return test.component.ReceiveHint(PushTopicEvs(test.world.repoId), version, evsTestHeadChanged(t, test.world.refId, version))
		}},
		{name: "a reset's notice", receive: func(test *evsTestNoticeWorld, version uint64) bool {
			return test.component.receiveResync(PushTopicEvs(test.world.repoId), version)
		}},
		{name: "a reconnect", receive: func(test *evsTestNoticeWorld, version uint64) bool {
			test.push.Resync()
			return true
		}},
		{name: "a new generation", receive: func(test *evsTestNoticeWorld, version uint64) bool {
			return test.component.Attach(test.env) == nil
		}},
		{name: "a holder's hints stream opened", receive: func(test *evsTestNoticeWorld, version uint64) bool {
			test.component.client.holderHintsOpened()
			return true
		}},
	} {
		test := newEvsTestNoticeWorld(t, first)
		repo := test.reader.client.Repo(test.world.repoId)
		entered, _, release := test.counts.holdFirst(t, evsTestReadsPath)
		earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
		<-entered
		version := test.world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
		if !notice.receive(test, version) {
			t.Fatalf("%s was not taken", notice.name)
		}
		later := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
		evsTestAwait(t, "the later read asking or joining", func() bool {
			return 2 <= test.counts.count(evsTestReadsPath) || evsTestJoinedCount(test.reader.shares().replies) == 2
		})
		release()
		if read := <-later; read.err != nil || !bytes.Equal(read.content, second) {
			t.Errorf("%s: %d bytes, %v", notice.name, len(read.content), read.err)
		}
		<-earlier
	}
}

// Every other subscriber of the feed, as mail's block lists are, is told of a hint once the client knows the version it
// names, whatever order they subscribed in, so what it wakes reads past evs's head cache and joins no earlier read.
func TestEvsComponentHearsAHintBeforeOtherSubscribers(t *testing.T) {
	test := newEvsTestNoticeWorld(t, []byte("unread"))
	toldCount, earlyCount := 0, 0
	for i := range 16 {
		topic := PushTopicEvsPrefix
		if i%2 == 0 {
			topic = PushTopicEvs(test.world.repoId)
		}
		remove, err := test.env.Subprotocol.Subscribe(topic, func(notice PushNotice) {
			toldCount += 1
			if test.reader.client.hintedVersion(test.world.repoId, test.world.refId) < notice.Version {
				earlyCount += 1
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer remove()
	}
	const hintCount = 8
	for i := range hintCount {
		version := uint64(10 + i)
		test.push.feed.applyHint(&protocol.PushHint{
			Seq: uint64(1 + i), Topic: PushTopicEvs(test.world.repoId), Version: version,
			Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED), Hint: evsTestHeadChanged(t, test.world.refId, version),
		})
	}
	if toldCount != 16*hintCount || earlyCount != 0 {
		t.Errorf("%d told, not %d, and %d of them before the client knew of the hint", toldCount, 16*hintCount, earlyCount)
	}
}
