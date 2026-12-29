package device

import (
	"reflect"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

type testLinkStatusClock struct {
	Clock
	now time.Time
}

func (self *testLinkStatusClock) Now() time.Time { return self.now }

// A link's client with the round trips it measured.
type testMeasuredClient struct {
	connect.UserNatClient
	exits []*connect.ExitInfo
}

func (self *testMeasuredClient) Exits() []*connect.ExitInfo { return self.exits }

// Each target's link says how it stands, when it last took a packet and how quick it is.
func TestBridgeLinkStatusesSayHowEachStands(t *testing.T) {
	epoch := time.Unix(1900000000, 0)
	manager := &BridgeLinkManager{epoch: epoch, clock: &testLinkStatusClock{now: epoch.Add(time.Minute)}, targetLinks: map[BridgeLinkTarget]*bridgeLink{}}
	add := func(seed byte, set func(link *bridgeLink)) {
		target := BridgeLinkTarget{SidecarId: connect.Id{seed}}
		link := &bridgeLink{id: BridgeLinkId(seed), target: target, manager: manager}
		set(link)
		manager.targetLinks[target] = link
	}
	built := func(link *bridgeLink, exits ...*connect.ExitInfo) *bridgeLinkBuilt {
		one := &bridgeLinkBuilt{client: &testMeasuredClient{exits: exits}}
		link.built.Store(one)
		return one
	}
	add(1, func(link *bridgeLink) {
		built(link, &connect.ExitInfo{RttMillis: 31.5, RttOk: true}, &connect.ExitInfo{}, &connect.ExitInfo{RttMillis: 24, RttOk: true}).sealed.Store(true)
		link.lastRouteSecond.Store(manager.routeSecond(epoch.Add(40 * time.Second)))
	})
	add(2, func(link *bridgeLink) { built(link) })
	add(3, func(link *bridgeLink) { link.buildWanted.Store(true) })
	add(4, func(link *bridgeLink) { link.building.Store(true) })
	add(5, func(link *bridgeLink) { built(link).connectTimedOut.Store(true) })
	add(6, func(link *bridgeLink) {
		one := built(link)
		one.sealed.Store(true)
		one.failing.Store(true)
	})
	add(7, func(link *bridgeLink) { link.retryUntilNano.Store(epoch.Add(90 * time.Second).UnixNano()) })
	add(8, func(link *bridgeLink) { link.retryUntilNano.Store(epoch.Add(30 * time.Second).UnixNano()) })
	add(9, func(link *bridgeLink) { link.target.ShareId = connect.Id{1} })
	want := []BridgeLinkStatus{
		{State: BridgeLinkUp, LastSentAt: epoch.Add(40 * time.Second), RoundTrip: 24 * time.Millisecond},
		{State: BridgeLinkMaking}, {State: BridgeLinkMaking}, {State: BridgeLinkMaking},
		{State: BridgeLinkFailed}, {State: BridgeLinkFailed}, {State: BridgeLinkFailed, RetryAt: epoch.Add(90 * time.Second)},
		{State: BridgeLinkNone}, {State: BridgeLinkNone, ShareId: connect.Id{1}},
	}
	for i := range want {
		want[i].SidecarId = connect.Id{byte(i + 1)}
	}
	got := (&Bridge{links: manager}).LinkStatuses()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v\nwant %+v", got, want)
	}
}
