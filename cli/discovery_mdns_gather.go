// The mDNS querier behind §17.7.1's gatherer on Linux and Windows (owner decision 778), apart from the sockets
// discovery_gather_mdns.go opens, so it runs and is tested on every platform: one socket, one cache
// (discovery_mdns_cache.go) and one asker on each link discovery_links.go names.
//
//	links    read again every LinkInterval: a link that came, or that took an address after the daemon started, is
//	         browsed from the start; one that went, or that joined another network and so holds another address, ends
//	         with all it held; and one whose socket failed is opened again
//	rounds   for each type of the effective list RFC 6762 §5.2's continuous PTR queries, at intervals from
//	         QueryInterval doubling to QueryMaxInterval, each listing the PTRs held with more than half their TTL left
//	         as known answers (§7.1)
//	between  at each QueryInterval what the cache says is due: a record near its end asked for again, and what a
//	         responder left out of a browse's answer (discovery_mdns_cache.go's due row)
//	rate     at most QueryRate messages a second on a link (RFC 8766 §9.3)
//	heard    answers alone, sent from mDNS's port to its group over the link itself (RFC 6762 §6, §11): a datagram that
//	         came in on another interface, ur tun's among them, where this host's own advertising proxy answers, or one
//	         sent to this host from off the link, changes nothing, so nothing learned from the network is gathered as a
//	         device of this LAN (§17.7.1's loops row)
//	report   at each change, and each QueryInterval, which drops what lapsed
//
// Names and TXT are the LAN's words, kept as they came and logged nowhere (I-13).

package main

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar"
)

// The way one datagram took, as far as the platform's socket says.
type urMdnsWay struct {
	source netip.AddrPort
	// where it was sent, and the index of the interface it came in on; invalid and 0 where the platform does not say
	destination netip.Addr
	index       int
}

// A querier's socket on one link, joined to mDNS's group there.
type urMdnsLinkConn interface {
	// Reads one datagram into buffer, answering its length and way; an error once the socket is closed or failed.
	Read(buffer []byte) (int, urMdnsWay, error)
	// Sends one message to mDNS's group on the link.
	Write(message []byte) error
	Close() error
}

// The querier. See the file's comment.
type urMdnsGatherer struct {
	log      sidecar.Logger
	settings *sidecar.BridgeDiscoverySettings
	queries  *urMdnsSettings
	clock    sidecar.Clock
	// the links to read now, and a socket on one: the platform's, or a test's
	links          func() ([]urMdnsLink, error)
	open           func(link urMdnsLink) (urMdnsLinkConn, error)
	localAddresses func() []netip.Addr
}

var _ sidecar.BridgeDiscoveryGatherer = (*urMdnsGatherer)(nil)

// Whether a datagram that took way came over the link from a responder on it (the file's heard row): from mDNS's port,
// in on the link's interface where the socket says which, and sent to mDNS's group, which no router forwards; where
// the socket does not say where it was sent, from an address on the link (RFC 6762 §11).
func (self urMdnsLink) heard(way urMdnsWay) bool {
	if way.source.Port() != urMdnsGroup.Port() || way.index != 0 && way.index != self.iface.Index {
		return false
	}
	if way.destination.IsValid() {
		return way.destination.Unmap() == urMdnsGroup.Addr()
	}
	return slices.ContainsFunc(self.prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(way.source.Addr().Unmap()) })
}

// What one link is asked over time (the file's rounds and between rows).
type urMdnsAsker struct {
	cache    *urMdnsCache
	types    []string
	settings *urMdnsSettings
	// the interval after the next round, and when that round is, zero for at once
	interval  time.Duration
	nextRound time.Time
}

func newUrMdnsAsker(cache *urMdnsCache, types []string, settings *urMdnsSettings) *urMdnsAsker {
	return &urMdnsAsker{cache: cache, types: types, settings: settings, interval: settings.QueryInterval}
}

// The messages to send at now, in order.
func (self *urMdnsAsker) messages(now time.Time) [][]byte {
	browse, questions := self.cache.due(self.types, now)
	if !now.Before(self.nextRound) {
		browse = self.types
		self.nextRound = now.Add(self.interval)
		self.interval = min(2*self.interval, self.settings.QueryMaxInterval)
	}
	messages := [][]byte{}
	for _, serviceType := range browse {
		messages = append(messages, urMdnsBrowseQuery(serviceType, self.cache.knownAnswers(serviceType, now), self.settings.QueryByteCount)...)
	}
	return append(messages, urMdnsFollowUps(questions, self.settings.QueryByteCount)...)
}

// The querier on one link while it stands.
type urMdnsLinkGather struct {
	link   urMdnsLink
	cache  *urMdnsCache
	conn   urMdnsLinkConn
	cancel context.CancelFunc
	// set once the socket failed, so the next read of the links opens another
	failed  atomic.Bool
	running sync.WaitGroup
}

// Ends the link's querier and waits for it.
func (self *urMdnsLinkGather) stop() {
	self.cancel()
	self.conn.Close()
	self.running.Wait()
}

// sidecar.BridgeDiscoveryGatherer: a querier on each link until ctx ends.
func (self *urMdnsGatherer) Gather(ctx context.Context, types []string, report func(gathered []*sidecar.BridgeDiscoveryGathered)) {
	running := map[string]*urMdnsLinkGather{}
	defer func() {
		for _, gather := range running {
			gather.stop()
		}
	}()
	changed := make(chan struct{}, 1)
	var nextLinks time.Time
	for ctx.Err() == nil {
		if now := self.clock.Now(); !now.Before(nextLinks) {
			nextLinks = now.Add(self.queries.LinkInterval)
			self.followLinks(ctx, running, types, changed)
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-self.clock.After(self.queries.QueryInterval):
		}
		now := self.clock.Now()
		local := self.localAddresses()
		gathered := []*sidecar.BridgeDiscoveryGathered{}
		for _, gather := range running {
			gathered = append(gathered, gather.cache.gathered(types, now, local)...)
		}
		report(gathered)
	}
}

// Brings running to the links that stand now (the file's links row). A read of them that fails changes nothing.
func (self *urMdnsGatherer) followLinks(ctx context.Context, running map[string]*urMdnsLinkGather, types []string, changed chan struct{}) {
	links, err := self.links()
	if err != nil {
		return
	}
	current := map[string]bool{}
	for _, link := range links {
		current[link.key()] = true
	}
	for key, gather := range running {
		if !current[key] || gather.failed.Load() {
			gather.stop()
			delete(running, key)
		}
	}
	for _, link := range links {
		key := link.key()
		if running[key] != nil {
			continue
		}
		conn, err := self.open(link)
		if err != nil {
			// tried again at the next read of the links
			if self.log != nil && self.log.V(1).Enabled() {
				self.log.Infof("[discovery]a link's mDNS socket did not open, tried again in %s: %v", self.queries.LinkInterval, err)
			}
			continue
		}
		linkCtx, cancel := context.WithCancel(ctx)
		gather := &urMdnsLinkGather{link: link, cache: newUrMdnsCache(self.queries), conn: conn, cancel: cancel}
		running[key] = gather
		gather.running.Add(2)
		go func() {
			defer gather.running.Done()
			self.read(linkCtx, gather, changed)
		}()
		go func() {
			defer gather.running.Done()
			self.ask(linkCtx, gather, types)
		}()
	}
}

// Reads the link's answers into its cache until the socket closes or fails.
func (self *urMdnsGatherer) read(ctx context.Context, gather *urMdnsLinkGather, changed chan struct{}) {
	buffer := make([]byte, self.queries.MessageByteCount)
	for ctx.Err() == nil {
		n, way, err := gather.conn.Read(buffer)
		if err != nil {
			gather.failed.Store(true)
			return
		}
		if !gather.link.heard(way) || !gather.cache.take(buffer[:n], self.clock.Now()) {
			continue
		}
		select {
		case changed <- struct{}{}:
		default:
		}
	}
}

// Sends what the link's asker asks, at most QueryRate messages a second, until ctx ends.
func (self *urMdnsGatherer) ask(ctx context.Context, gather *urMdnsLinkGather, types []string) {
	asker := newUrMdnsAsker(gather.cache, types, self.queries)
	spacing := time.Second / time.Duration(max(1, self.settings.QueryRate))
	for ctx.Err() == nil {
		for _, message := range asker.messages(self.clock.Now()) {
			// a message lost, as on a link that is down for a moment, is asked again as any answer lost is
			gather.conn.Write(message)
			select {
			case <-ctx.Done():
				return
			case <-self.clock.After(spacing):
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.queries.QueryInterval):
		}
	}
}
