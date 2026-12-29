package device

import (
	"cmp"
	"slices"
	"time"

	"github.com/urnetwork/connect"
)

// How a link stands, as ifconfig in ur bash shows it for the device behind it.
type BridgeLinkState string

const (
	// It has a session with its target.
	BridgeLinkUp BridgeLinkState = "up"
	// A packet asked for it, and it has no session yet.
	BridgeLinkMaking BridgeLinkState = "making"
	// Its last build, session or contract failed.
	BridgeLinkFailed BridgeLinkState = "failed"
	// There is none now. The next packet makes it.
	BridgeLinkNone BridgeLinkState = "none"
)

// One target's link.
type BridgeLinkStatus struct {
	SidecarId connect.Id
	// Zero on a link of this network.
	ShareId connect.Id
	State   BridgeLinkState
	// From when a packet has one that failed tried again, zero for at once.
	RetryAt time.Time
	// When the last packet went to it, to the second, zero for none.
	LastSentAt time.Time
	// The quickest of its window's round trips, 0 while unmeasured.
	RoundTrip time.Duration
}

// A link's client that measures its round trips, as connect's multi client does.
type bridgeLinkMeasured interface {
	Exits() []*connect.ExitInfo
}

var _ bridgeLinkMeasured = (*connect.RemoteUserNatMultiClient)(nil)

// Each target's current link, by target.
func (self *Bridge) LinkStatuses() []BridgeLinkStatus {
	return self.links.statuses()
}

func (self *BridgeLinkManager) statuses() []BridgeLinkStatus {
	now := self.clock.Now()
	links := func() []*bridgeLink {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		links := make([]*bridgeLink, 0, len(self.targetLinks))
		for _, link := range self.targetLinks {
			links = append(links, link)
		}
		return links
	}()
	slices.SortFunc(links, func(a *bridgeLink, b *bridgeLink) int {
		return cmp.Or(slices.Compare(a.target.SidecarId[:], b.target.SidecarId[:]), cmp.Compare(a.id, b.id))
	})
	statuses := make([]BridgeLinkStatus, 0, len(links))
	for _, link := range links {
		// a client's own locks are taken here, under none of the manager's
		statuses = append(statuses, link.status(now))
	}
	return statuses
}

func (self *bridgeLink) status(now time.Time) BridgeLinkStatus {
	status := BridgeLinkStatus{SidecarId: self.target.SidecarId, ShareId: self.target.ShareId, State: BridgeLinkNone}
	if second := self.lastRouteSecond.Load(); second != 0 {
		status.LastSentAt = self.manager.routeSecondTime(second)
	}
	retryAt := time.Unix(0, self.retryUntilNano.Load())
	built := self.built.Load()
	switch {
	case built != nil && (built.failing.Load() || built.connectTimedOut.Load() && !built.sealed.Load()):
		status.State = BridgeLinkFailed
	case built != nil && built.sealed.Load():
		status.State = BridgeLinkUp
		if measured, ok := built.client.(bridgeLinkMeasured); ok {
			for _, exit := range measured.Exits() {
				roundTrip := time.Duration(exit.RttMillis * float64(time.Millisecond))
				if exit.RttOk && (status.RoundTrip == 0 || roundTrip < status.RoundTrip) {
					status.RoundTrip = roundTrip
				}
			}
		}
	case built != nil, self.building.Load(), self.buildWanted.Load():
		status.State = BridgeLinkMaking
	case now.Before(retryAt):
		status.State, status.RetryAt = BridgeLinkFailed, retryAt
	}
	return status
}
