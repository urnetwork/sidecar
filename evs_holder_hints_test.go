//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A page replica's hints stream (evs_holder_hints.go; §6.8's Local stores): a browser that joined the store another
// device holds hears of the key a device seals to it from the holder's own stream. Synthetic values only.

package sidecar

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
)

// The page's follower attaches the stream beside it, on every client generation, its key client hears that a delivery
// waits, and the stream ends with the follower. A native member's follower attaches none: its evs component keeps it.
func TestPageReplicaHearsItsStoresKeyHints(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	holder := newStorageCurrentRemoteTestHolder(t, leases)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	storageCurrentRemoteTestUse(t, test, device)
	leg := &sidecarConnectLeg{sidecar: device}
	device.leg = leg
	storeHints := func() SidecarComponent {
		for _, component := range leg.componentList() {
			if _, ok := component.(*pageStoreHints); ok {
				return component
			}
		}
		return nil
	}
	attach := func() func() {
		t.Helper()
		remove, err := device.attachConfigFollower(&SidecarConfigFollower{
			ctx:    t.Context(),
			cancel: func() {},
			args: &SidecarConfigFollowerArgs{
				HeadCheckClients: func() (*GkmGroupClient, *EvsClient) { return nil, test.client },
			},
			state: NewMonitorValue(SidecarConfigFollowerWaiting),
		})
		if err != nil {
			t.Fatal(err)
		}
		return remove
	}

	device.settings.Connect = DefaultSidecarSettings().Connect
	remove := attach()
	if storeHints() != nil {
		t.Fatal("a native member's follower keeps a second hints stream")
	}
	remove()

	if err := ApplyPageConnect(device.settings, &testPageCarrier{}, &testPageFetch{}); err != nil {
		t.Fatal(err)
	}
	// the page's Worker puts its own platform before the page's (its TLS group gate)
	device.settings.Connect.Platform = nil
	remove = attach()
	component := storeHints()
	if component == nil {
		t.Fatal("a page's replica keeps no hints stream to its store")
	}
	groupId := evsTestId("the config repo's group")
	body, err := proto.Marshal(&protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_PENDING, GroupId: groupId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	for generation := range 2 {
		fixture := newTestSubprotocol(t, nil)
		pushClient, err := newPushClient(t.Context(), &PushClientEnv{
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
		defer pushClient.Close()
		notices := make(chan PushNotice, 16)
		removeNotices, err := fixture.subprotocol.Subscribe(PushTopicGkm, func(notice PushNotice) {
			if !notice.Resync {
				notices <- notice
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer removeNotices()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if err := component.Attach(&SidecarEnv{Ctx: ctx, Subprotocol: fixture.subprotocol}); err != nil {
			t.Fatal(err)
		}
		testSocketAwait(t, holder.hintsOpened, "the page's hints stream")
		if err := holder.router.Hint(ctx, []connect.Id{connect.Id(holder.peer.ClientId)}, &ClientHint{
			Topic: PushTopicGkm, Version: uint64(generation + 1), Kind: uint32(protocol.MessageType_GKM_HINT), Body: body,
		}); err != nil {
			t.Fatal(err)
		}
		wake, err := gkmHintWakeOf(testSocketAwait(t, notices, "the waiting delivery's hint"))
		if err != nil || wake == nil || wake.Kind != protocol.GkmHintKind_GKM_HINT_PENDING || wake.GroupId == nil || *wake.GroupId != groupId {
			t.Fatalf("the key client's wake %+v: %v", wake, err)
		}
		cancel()
		testSocketAwait(t, holder.hintsClosed, "the end of a generation's stream")
	}
	remove()
	if stats := holder.router.Stats(); stats.StreamCount != 0 || storeHints() != nil {
		t.Fatalf("%d hints streams after the replica's end", stats.StreamCount)
	}
}
