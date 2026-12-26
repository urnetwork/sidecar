//go:build !sidecar_http && !ios_extension && !js

// The commits a subscriber would otherwise hear of only by its hourly resync, since the push client keeps a version as
// applied before the read it asks for runs: one applied before the evs component attached, one the last run was ended
// before reading, and one whose notice the component's queue dropped (evs_component.go, evs_hint.go).

package sidecar

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A subscriber over the subscription and pin its last run left, and the commit made since that run ended. Its hourly
// resync is half an hour on, and its timers fire for no one but the test.
func newEvsMissedHintWorld(t *testing.T, background bool) (world *evsTestWorld, test *evsTestClient, changes *evsTestChanges, commit uint64) {
	t.Helper()
	world = newEvsTestWorld(t)
	leases, store := newEvsTestLeases(world), newEvsTestStore(t)
	before := newEvsSubscribeTest(t, world, leases, store)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	if _, err := before.client.Repo(world.repoId).Subscribe(t.Context(), &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	world.hint(before, 1)
	before.client.subscriber.runDue(t.Context())
	before.client.Close()
	commit = world.push(&evsTestChange{path: "docs/b", content: []byte("b")})

	test = newEvsSubscribeTest(t, world, leases, store)
	test.client.settings.SubscribeBackground = background
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	test.client.clock = &evsSubscribeLoopClock{evsTestClock: test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	changes = &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, changes.add)
	return world, test, changes, commit
}

// The first versions page may be applied before the component attaches, and before the subscriptions are read from the
// store: the commit it names is read all the same, on a daemon too, whose start reads its repos minutes later.
func TestEvsComponentReadsWhatMovedBeforeItAttached(t *testing.T) {
	world, test, changes, commit := newEvsMissedHintWorld(t, true)
	fixture := newTestSubprotocol(t, nil)
	serve := make(chan struct{})
	pushClient, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol,
		Store:       newTestPushStore(),
		Clock:       newTestEnvelopeClock(),
		Log:         NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		select {
		case <-serve:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &protocol.PollResponse{Reset_: &protocol.PushReset{Epoch: 1, Complete: true, Versions: []*protocol.TopicVersion{
			{Topic: PushTopicEvs(world.repoId), Version: 2}, {Topic: PushTopicTeam, Version: 1},
		}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pushClient.Close()
	applied := make(chan PushNotice, 4)
	remove, err := pushClient.Subscribe(PushTopicTeam, func(notice PushNotice) { applied <- notice })
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	close(serve)
	testAwait(t, applied, "the start's versions page")

	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	defer queue.closeAndWait()
	component := NewEvsComponent(test.client)
	defer component.Close()
	if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol, queue: queue}); err != nil {
		t.Fatal(err)
	}
	if err := changes.await(ctx, commit); err != nil {
		t.Fatalf("the page applied before the component attached: %v", err)
	}
}

// The last run may have ended between a notice and the read it asked for, which nothing names again: a start reads what
// its device follows once, an app at once and a daemon at a random time in its first minutes, as after an incomplete
// reset, so that a fleet's update does not bring every daemon at once.
func TestEvsStartReadsWhatItsLastRunDidNot(t *testing.T) {
	for _, background := range []bool{false, true} {
		func() {
			_, test, changes, commit := newEvsMissedHintWorld(t, background)
			ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
			defer cancel()
			if err := test.client.StartSubscriptions(); err != nil {
				t.Fatal(err)
			}
			defer test.client.Close()
			if background {
				clock := test.client.clock.(*evsSubscribeLoopClock)
				wait := testAwait(t, clock.armed, "the first round's timer")
				if want := test.client.settings.SubscribeResetMaxWait / 2; wait != want {
					t.Errorf("a daemon's first round waits %v for the next, not %v", wait, want)
				}
				if versions := changes.versions(); len(versions) != 0 {
					t.Errorf("a daemon read at once: %v", versions)
				}
				test.clock.advance(wait)
				select {
				case clock.fire <- test.clock.Now():
				case <-ctx.Done():
					t.Fatal("the rounds took no timer")
				}
			}
			if err := changes.await(ctx, commit); err != nil {
				t.Errorf("background %t: %v", background, err)
			}
		}()
	}
}

// A notice the generation's queue has no place for, or still holds as the generation ends, is dropped, and its version
// stands as applied: every subscribed repo is read instead.
func TestEvsComponentReadsEveryRepoWhereItsQueueDroppedANotice(t *testing.T) {
	for _, dropped := range []string{"by a full queue", "as the generation ended", "between two generations"} {
		func() {
			world, test, changes, commit := newEvsMissedHintWorld(t, false)
			ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
			defer cancel()
			generationCtx, endGeneration := context.WithCancel(ctx)
			defer endGeneration()
			queue := newSidecarComponentQueue(generationCtx, 1, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
			held, release := make(chan struct{}), make(chan struct{})
			component := NewEvsComponent(test.client)
			defer func() {
				close(release)
				queue.closeAndWait()
				component.Close()
			}()
			env := &SidecarEnv{Ctx: generationCtx, queue: queue}
			if err := component.Attach(env); err != nil {
				t.Fatal(err)
			}
			// the start's own read is done with before the commit whose notice is dropped
			if err := changes.await(ctx, commit); err != nil {
				t.Fatal(err)
			}
			if !env.Enqueue(0, func(ctx context.Context) {
				close(held)
				<-release
			}) {
				t.Fatal("an empty queue refused an item")
			}
			testAwait(t, held, "the held item")
			full := dropped == "by a full queue"
			if full && !env.Enqueue(0, func(ctx context.Context) {}) {
				t.Fatal("the queue's one place was refused")
			}
			later := world.push(&evsTestChange{path: "docs/c", content: []byte("c")})
			delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: world.refId.Bytes(), Version: later})
			if err != nil {
				t.Fatal(err)
			}
			if dropped == "between two generations" {
				endGeneration()
				component.stateLock.Lock()
				component.attachment = nil
				component.stateLock.Unlock()
			}
			if taken := component.ReceiveHint(PushTopicEvs(world.repoId), 3, delta); taken != (dropped == "as the generation ended") {
				t.Fatalf("%s: the hint was taken: %t", dropped, taken)
			}
			if dropped == "as the generation ended" {
				endGeneration()
			}
			if err := changes.await(ctx, later); err != nil {
				t.Errorf("a notice dropped %s: %v", dropped, err)
			}
		}()
	}
}

// A page may have missed the first hint of a repo this device follows, whose topic it never held. The notice then names
// no repo, and every subscribed one is read.
func TestEvsComponentReadsEveryRepoWhereANoticeNamesNone(t *testing.T) {
	world, test, changes, commit := newEvsMissedHintWorld(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	component := NewEvsComponent(test.client)
	defer func() {
		queue.closeAndWait()
		component.Close()
	}()
	if err := component.Attach(&SidecarEnv{Ctx: ctx, queue: queue}); err != nil {
		t.Fatal(err)
	}
	if err := changes.await(ctx, commit); err != nil {
		t.Fatal(err)
	}
	later := world.push(&evsTestChange{path: "docs/c", content: []byte("c")})
	if !component.receiveResync(PushTopicEvsPrefix, 0) {
		t.Fatal("the notice was refused")
	}
	if err := changes.await(ctx, later); err != nil {
		t.Errorf("a notice that names no repo: %v", err)
	}
}

// A notice may come before the device has read from its store what it follows. The read it asks for runs once it has.
func TestEvsNoticeBeforeTheSubscriptionsLoadIsRead(t *testing.T) {
	world, test, changes, commit := newEvsMissedHintWorld(t, true)
	defer test.client.Close()
	test.client.ReceiveResync(world.repoId, 2)
	test.client.ReceiveResync(evsTestId("a repo it does not follow"), 5)
	subscriber := test.client.subscriber
	subscriber.runDue(t.Context())
	if versions := changes.versions(); len(versions) == 0 || versions[len(versions)-1] != commit {
		t.Errorf("a notice before the first load raised %v, want %d", versions, commit)
	}
	if _, queued := subscriber.syncs[evsTestId("a repo it does not follow")]; queued {
		t.Error("a repo no subscription follows was queued")
	}
}
