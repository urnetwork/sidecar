//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The hints a device keeps from the holder it left until its repos have moved.

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
)

// The hosted store before and after a repo came up to it: until then it holds none.
type storageFollowTestArrival struct {
	http.Handler
	came atomic.Bool
}

// Not found until the repo came up; the store's own answer after that.
func (self *storageFollowTestArrival) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if self.came.Load() {
		self.Handler.ServeHTTP(writer, request)
		return
	}
	refusal, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND})
	writer.WriteHeader(http.StatusNotFound)
	writer.Write(refusal)
}

// Attaches client's evs component to a generation with a push feed, which the resident's side never answers here. The feed
// and the component end with the test.
func storageFollowTestAttach(t *testing.T, client *EvsClient) {
	t.Helper()
	fixture := newTestSubprotocol(t, nil)
	pushClient, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol: fixture.subprotocol, Store: newTestPushStore(), Clock: newTestEnvelopeClock(), Log: NewNoopLogger(),
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pushClient.Close)
	ctx, cancel := context.WithCancel(context.Background())
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	component := NewEvsComponent(client)
	t.Cleanup(func() {
		cancel()
		queue.closeAndWait()
		component.Close()
	})
	if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol, queue: queue}); err != nil {
		t.Fatal(err)
	}
}

// A device that went over to the hosted store hears at once what others write in a repo that has not moved yet: the holder
// alone hints it, so its hints stream stays open and the lease stands there, until the repo came and the move is over.
func TestStorageFollowHearsWhatOthersWriteBeforeARepoMoved(t *testing.T) {
	world := newEvsTestWorld(t)
	held, hosted := newEvsTestLeases(world), newEvsTestLeases(world)
	holder := newStorageCurrentRemoteTestHolder(t, held)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	test := newEvsSubscribeTest(t, world, held, newEvsTestStore(t))
	// the hourly resync half an hour on, out of this test's way, and the rounds' timers fired by the test alone
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	clock := &evsSubscribeLoopClock{evsTestClock: test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	test.client.clock = clock
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	storageFollowTestAttach(t, test.client)
	storageCurrentRemoteTestUse(t, test, device)
	testSocketAwait(t, holder.hintsOpened, "the hints stream")
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	if _, err := test.client.Repo(world.repoId).Subscribe(t.Context(), &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}

	// the store moves up and this repo is still to come
	device.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	if ref, err := device.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || ref.Mode != StorageModeHosted {
		t.Fatalf("the move to hosted: %+v, %v", ref, err)
	}
	arrival := &storageFollowTestArrival{Handler: hosted}
	handle := &StorageStoreHandle{ref: StorageStoreRef{Mode: StorageModeHosted}, evs: evsTestStoreEndpoint(test, arrival, false)}
	followedStoreHandle(device, handle)
	handle.evs.Transport.(*storageFollowTransport).serves = func(*Sidecar, context.Context, Id) (bool, error) { return arrival.came.Load(), nil }
	holder.drainServed()
	held.lose()
	if err := test.client.SetStoreEndpoint(handle.Evs()); err != nil {
		t.Fatal(err)
	}
	testSocketAwait(t, holder.hintsClosed, "the end of the hints stream from before the device went over")
	testSocketAwait(t, holder.hintsOpened, "the hints stream of the store that still moves")
	holder.awaitServed(t, clock, http.MethodPost+" /evs/v1/subscriptions")
	if len(held.fields()) != 1 || len(hosted.fields()) != 0 {
		t.Fatalf("a repo that is still to come: leases %q at the holder and %q at the hosted store", held.fields(), hosted.fields())
	}
	version := world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	_, chain := world.head()
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: world.refId.Bytes(), Version: version, Chain: chain[:]})
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.router.Hint(t.Context(), []connect.Id{connect.Id(holder.peer.ClientId)}, &ClientHint{
		Topic: PushTopicEvs(world.repoId), Version: 1, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED), Body: delta,
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testSocketAwaitTimeout)
	defer cancel()
	if err := listened.await(ctx, version); err != nil {
		t.Fatalf("what another device wrote at the holder was not heard: %v", err)
	}

	// the repo came: the hosted store leases it at the next try, and the holder is asked no more
	arrival.came.Store(true)
	// a round under way may have had the hosted store's refusal from just before, and has the holder to ask yet
	for rounds, over := test.client.subscriber.roundCount.Get(); test.client.subscriber.roundCount.Value() == rounds; {
		select {
		case clock.fire <- clock.Now():
		case <-over:
		case <-ctx.Done():
			t.Fatal("no round ended once the repo came")
		}
	}
	posts := held.postCount()
	test.clock.advance(test.client.settings.SubscribeRetryMaxWait)
	for len(hosted.fields()) == 0 {
		select {
		case clock.fire <- clock.Now():
		case <-ctx.Done():
			t.Fatal("no lease at the hosted store once the repo came")
		}
	}
	if held.postCount() != posts {
		t.Errorf("the holder was asked for %d leases in a repo that moved", held.postCount()-posts)
	}
	// and the move is over: no stream stands to a store this device left
	store, _ := device.storeFollowed()
	device.endStoreFollowed(store, nil)
	testSocketAwait(t, holder.hintsClosed, "the hints stream's end with the move")
	if stats := holder.router.Stats(); stats.StreamCount != 0 {
		t.Fatalf("%d hints streams after the move", stats.StreamCount)
	}
}

// A store moves home while a lease is owed that the hosted store refused for good, whose next try stands an hour away: the
// holder is asked for it as its hints stream opens.
func TestEvsOwedLeaseIsAskedOfAHolderAsItsHintsOpen(t *testing.T) {
	world := newEvsTestWorld(t)
	held, hosted := newEvsTestLeases(world), newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, hosted, newEvsTestStore(t))
	endpoint := evsTestStoreEndpoint(test, hosted, false)
	transport := &evsTestFollowingTransport{RoundTripper: endpoint.Transport, follows: true, refuses: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	endpoint.Transport = transport
	if err := test.client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	if _, err := test.client.Repo(world.repoId).Subscribe(t.Context(), &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	transport.follows = false
	test.clock.advance(test.client.settings.SubscribeRetryMaxWait)
	subscriber.runDue(t.Context())

	if err := test.client.SetStoreEndpoint(evsTestStoreEndpoint(test, held, true)); err != nil {
		t.Fatal(err)
	}
	subscriber.runDue(t.Context())
	if fields := held.fields(); len(fields) != 0 {
		t.Fatalf("the refusal was not final: leased %q before the hints opened", fields)
	}
	test.client.holderHintsOpened()
	subscriber.runDue(t.Context())
	if len(held.fields()) == 0 {
		t.Fatal("no lease at the holder once its hints opened")
	}
}
