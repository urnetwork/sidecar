package sidecartest

// How long a frame takes over a link, and how much each carrier brought: what a measurement of a relayed and a direct
// route compares (p2p_benchmark_test.go).

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// A frame on its way, and when it arrives.
type netDelayedFrame struct {
	route connect.Route
	frame []byte
	due   time.Time
}

// The frames under way on the links that take time, in order on each link, and the bytes each carrier brought. Safe for
// concurrent use.
type netLinkDelays struct {
	stateLock sync.Mutex
	links     map[netLinkKey]chan *netDelayedFrame
	counts    map[connect.TransportType]int64
}

// Counts frame, and where its link takes time puts it on the way: whether it did. A link with 4,096 frames on the way
// holds its sender, as a full pipe does.
func (self *netExchange) delay(source *NetClient, destination *NetClient, transportType connect.TransportType, route connect.Route, frame []byte) bool {
	key := netLinkKey{source: source.ClientId, destination: destination.ClientId}
	delay := func() time.Duration {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if link, ok := self.links[key]; ok {
			return link.Delay
		}
		return 0
	}()
	frames := func() chan *netDelayedFrame {
		self.delays.stateLock.Lock()
		defer self.delays.stateLock.Unlock()
		if self.delays.counts == nil {
			self.delays.counts = map[connect.TransportType]int64{}
			self.delays.links = map[netLinkKey]chan *netDelayedFrame{}
		}
		self.delays.counts[transportType] += int64(len(frame))
		frames := self.delays.links[key]
		if frames == nil && 0 < delay {
			frames = make(chan *netDelayedFrame, 4096)
			self.delays.links[key] = frames
			go self.runDelayed(destination.ctx, frames)
		}
		return frames
	}()
	// a link that ever took time keeps its one queue, so a frame never passes an earlier one
	if frames == nil {
		return false
	}
	select {
	case frames <- &netDelayedFrame{route: route, frame: frame, due: time.Now().Add(delay)}:
	case <-destination.ctx.Done():
		connect.MessagePoolReturn(frame)
	case <-self.ctx.Done():
		connect.MessagePoolReturn(frame)
	}
	return true
}

// Brings one link's frames as each is due, until the exchange or the link's receiver ends.
func (self *netExchange) runDelayed(destination context.Context, frames chan *netDelayedFrame) {
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-destination.Done():
			return
		case delayed := <-frames:
			if wait := time.Until(delayed.due); 0 < wait {
				select {
				case <-time.After(wait):
				case <-self.ctx.Done():
				}
			}
			select {
			case delayed.route <- delayed.frame:
			case <-destination.Done():
				connect.MessagePoolReturn(delayed.frame)
			case <-self.ctx.Done():
				connect.MessagePoolReturn(delayed.frame)
				return
			}
		}
	}
}

// How many bytes of frames between clients the carrier of transportType brought.
func (self *Net) CarrierByteCount(transportType connect.TransportType) int64 {
	exchange := self.exchange
	exchange.delays.stateLock.Lock()
	defer exchange.delays.stateLock.Unlock()
	return exchange.delays.counts[transportType]
}
