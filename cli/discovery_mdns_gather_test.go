// The Linux and Windows querier (discovery_mdns_gather.go; §17.7.1) on every platform, over a responder and links of the
// test's: a device that stands and answers is held without a gap for hours, though its records live two minutes and the
// rounds grow an hour apart, and through answers lost; a link that comes after the querier started is browsed, one that
// joined another network is browsed anew with nothing kept of the old one, and one whose socket failed is opened again;
// and an answer that came over another interface, ur tun's among them, or from off the link is no device of this LAN.

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device that answers as a responder does: each record a question asks, but for a PTR the question lists as known,
// with an instance's other records as additionals of its PTR. Its PTR and TXT live 4,500 s, its SRV and A 120 s (RFC
// 6762 §10).
type testMdnsResponder struct {
	t        *testing.T
	instance urMdnsName
	host     urMdnsName
	address  netip.Addr
}

func (self *testMdnsResponder) records() []urMdnsRecord {
	return []urMdnsRecord{
		{name: urMdnsNameParse("_ipp._tcp.local"), rrtype: urMdnsTypePtr, ttl: 4500, target: self.instance},
		{name: self.instance, rrtype: urMdnsTypeSrv, cacheFlush: true, ttl: 120, port: 631, target: self.host},
		{name: self.instance, rrtype: urMdnsTypeTxt, cacheFlush: true, ttl: 4500, txt: []byte("\x06rp=ipp")},
		{name: self.host, rrtype: urMdnsTypeA, cacheFlush: true, ttl: 120, address: self.address},
	}
}

// What the device answers query with, nil for nothing.
func (self *testMdnsResponder) answer(query []byte) []byte {
	self.t.Helper()
	parsed, err := parseUrMdnsMessage(query)
	if err != nil || parsed.response {
		self.t.Fatalf("the querier sent no query: %+v, %v", parsed, err)
	}
	message := &urMdnsMessage{response: true, authoritative: true}
	records := self.records()
	for _, question := range parsed.questions {
		for i := range records {
			record := records[i]
			if question.qtype != record.rrtype || !question.name.equal(record.name) {
				continue
			}
			if _, known := urMdnsProxyKnown(parsed.answers, &record); known {
				continue
			}
			message.answers = append(message.answers, record)
			if record.rrtype == urMdnsTypePtr {
				message.additionals = append(message.additionals, records[1:]...)
			}
		}
	}
	if len(message.answers) == 0 {
		return nil
	}
	packed := message.pack(9000)
	if len(packed) != 1 {
		self.t.Fatalf("an answer in %d messages", len(packed))
	}
	return packed[0]
}

func newTestMdnsPrinter(t *testing.T, address string) *testMdnsResponder {
	return &testMdnsResponder{t: t, instance: urMdnsNameOf("Synthetic Printer").append(urMdnsNameParse("_ipp._tcp.local")...),
		host: urMdnsNameParse("printer.local"), address: netip.MustParseAddr(address)}
}

// Asks the printer over span, each second, dropping the answers lost names, and answers how many messages went; the
// printer must be held at every second from the third on, before that second's questions.
func testMdnsHeldThroughout(t *testing.T, span time.Duration, lost func(at time.Duration, query *urMdnsMessage) bool) int {
	t.Helper()
	settings := defaultUrMdnsSettings()
	cache := newUrMdnsCache(settings)
	asker := newUrMdnsAsker(cache, []string{"_ipp._tcp"}, settings)
	printer := newTestMdnsPrinter(t, "192.168.50.20")
	start := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	messageCount := 0
	for at := time.Duration(0); at < span; at += time.Second {
		now := start.Add(at)
		// before this second's questions: a report may fall there
		gathered := cache.gathered([]string{"_ipp._tcp"}, now, nil)
		if 3*time.Second <= at && (len(gathered) != 1 || !slices.Equal(gathered[0].Addresses, []netip.Addr{printer.address})) {
			t.Fatalf("%v after the first question the printer is held as %d instances", at, len(gathered))
		}
		for _, message := range asker.messages(now) {
			messageCount += 1
			answer := printer.answer(message)
			query, _ := parseUrMdnsMessage(message)
			if answer != nil && !lost(at, query) {
				cache.take(answer, now)
			}
		}
	}
	return messageCount
}

// A device that stands is held without a gap for six hours, for about a question each time its host's records near
// their end and no flood of them.
func TestUrMdnsAskerHoldsADeviceBetweenItsRounds(t *testing.T) {
	const span = 6 * time.Hour
	messageCount := testMdnsHeldThroughout(t, span, func(at time.Duration, query *urMdnsMessage) bool { return false })
	// SRV and A share each question near their 120 s's 80th percent; the rounds and the PTR's and TXT's add a few dozen
	if limit := int(span/(96*time.Second)) + 48; limit < messageCount {
		t.Fatalf("%d messages in %v, want at most %d", messageCount, span, limit)
	}
}

// Three answers lost in a row, the questions at 80, 85 and 90 percent of the records' TTL, lose no device.
func TestUrMdnsAskerHoldsADeviceThroughLostAnswers(t *testing.T) {
	lostCount := 0
	answered := time.Duration(0)
	testMdnsHeldThroughout(t, time.Hour, func(at time.Duration, query *urMdnsMessage) bool {
		if slices.ContainsFunc(query.questions, func(question urMdnsQuestion) bool { return question.qtype == urMdnsTypePtr }) {
			// a round's browse, whose answer brings the host's records too
			answered = at
			return false
		}
		if at-answered < 114*time.Second {
			lostCount += 1
			return true
		}
		answered = at
		return false
	})
	if lostCount < 60 {
		t.Fatalf("%d answers lost in an hour: the test lost none to speak of", lostCount)
	}
}

// One datagram a test's link delivers.
type testMdnsDatagram struct {
	payload []byte
	way     urMdnsWay
}

// A socket on a test's link.
type testMdnsConn struct {
	link    urMdnsLink
	arrives chan testMdnsDatagram
	sent    chan []byte
	// closed by Close, or by the test for a socket that failed
	closed chan struct{}
	once   sync.Once
}

func (self *testMdnsConn) Read(buffer []byte) (int, urMdnsWay, error) {
	select {
	case datagram := <-self.arrives:
		return copy(buffer, datagram.payload), datagram.way, nil
	case <-self.closed:
		return 0, urMdnsWay{}, net.ErrClosed
	}
}

func (self *testMdnsConn) Write(message []byte) error {
	select {
	case self.sent <- slices.Clone(message):
	default:
	}
	return nil
}

func (self *testMdnsConn) Close() error {
	self.once.Do(func() { close(self.closed) })
	return nil
}

// Delivers payload as an answer of a device on the link, multicast on it.
func (self *testMdnsConn) hears(payload []byte) {
	self.arrives <- testMdnsDatagram{payload: payload, way: urMdnsWay{
		source:      netip.MustParseAddrPort("192.168.50.20:5353"),
		destination: urMdnsGroup.Addr(),
		index:       self.link.iface.Index,
	}}
}

// The querier over links the test sets, on a clock it moves.
type testMdnsWorld struct {
	t      *testing.T
	ctx    context.Context
	clock  *sidecartest.FakeClock
	opened chan *testMdnsConn
	// the newest report
	reports chan []*sidecar.BridgeDiscoveryGathered

	stateLock sync.Mutex
	links     []urMdnsLink
	refused   bool
}

// A link of index at address, 24 bits of which are its network.
func testMdnsLink(index int, address string) urMdnsLink {
	return urMdnsLink{iface: net.Interface{Index: index, Name: "lan0"}, prefixes: []netip.Prefix{netip.MustParsePrefix(address + "/24")}}
}

func newTestMdnsWorld(t *testing.T, links ...urMdnsLink) *testMdnsWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	world := &testMdnsWorld{t: t, ctx: ctx, clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		opened: make(chan *testMdnsConn, 64), reports: make(chan []*sidecar.BridgeDiscoveryGathered, 1), links: links}
	gatherer := &urMdnsGatherer{
		settings: sidecar.DefaultBridgeDiscoverySettings(),
		queries:  defaultUrMdnsSettings(),
		clock:    world.clock,
		links: func() ([]urMdnsLink, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return slices.Clone(world.links), nil
		},
		open: func(link urMdnsLink) (urMdnsLinkConn, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if world.refused {
				return nil, errors.New("synthetic refusal")
			}
			conn := &testMdnsConn{link: link, arrives: make(chan testMdnsDatagram, 16), sent: make(chan []byte, 1024), closed: make(chan struct{})}
			world.opened <- conn
			return conn, nil
		},
		localAddresses: func() []netip.Addr { return nil },
	}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		gatherer.Gather(ctx, []string{"_ipp._tcp"}, func(gathered []*sidecar.BridgeDiscoveryGathered) {
			select {
			case <-world.reports:
			default:
			}
			world.reports <- gathered
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-returned
	})
	return world
}

// Sets the links that stand, and whether a socket opens on one.
func (self *testMdnsWorld) set(refused bool, links ...urMdnsLink) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused, self.links = refused, links
}

// The next socket the querier opens, the clock moved a second at a time until it does.
func (self *testMdnsWorld) awaitOpened() *testMdnsConn {
	self.t.Helper()
	for {
		select {
		case conn := <-self.opened:
			return conn
		default:
		}
		if err := self.clock.AwaitTimers(self.ctx, 1); err != nil {
			self.t.Fatalf("no socket was opened: %v", err)
		}
		self.clock.Advance(time.Second)
	}
}

// Waits for the first question on conn, which must browse the type.
func (self *testMdnsWorld) awaitBrowse(conn *testMdnsConn) {
	self.t.Helper()
	select {
	case message := <-conn.sent:
		parsed, err := parseUrMdnsMessage(message)
		if err != nil || len(parsed.questions) != 1 || parsed.questions[0].qtype != urMdnsTypePtr ||
			!parsed.questions[0].name.equal(urMdnsNameParse("_ipp._tcp.local")) || len(parsed.answers) != 0 {
			self.t.Fatalf("the first message on a link is %+v, %v", parsed, err)
		}
	case <-self.ctx.Done():
		self.t.Fatal("nothing was asked on the link")
	}
}

// Waits for a report that holds an instance, and answers each it holds as "<name>@<address>".
func (self *testMdnsWorld) awaitGathered() []string {
	self.t.Helper()
	for {
		select {
		case gathered := <-self.reports:
			if len(gathered) == 0 {
				continue
			}
			names := []string{}
			for _, instance := range gathered {
				names = append(names, instance.Name+"@"+instance.Addresses[0].String())
			}
			slices.Sort(names)
			return names
		case <-self.ctx.Done():
			self.t.Fatal("no report held an instance")
		}
	}
}

// A computer whose network comes up after its daemon, or whose socket is refused at first, gathers it once it is there.
func TestUrMdnsGathererReadsALinkThatCameLater(t *testing.T) {
	world := newTestMdnsWorld(t)
	link := testMdnsLink(4, "192.168.50.2")
	world.set(true, link)
	if err := world.clock.AwaitTimers(world.ctx, 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(defaultUrMdnsSettings().LinkInterval)
	world.set(false, link)
	conn := world.awaitOpened()
	world.awaitBrowse(conn)
	conn.hears(urMdnsTestResponseOf(t, "Printer", "printer", "192.168.50.20", 4500))
	if gathered := world.awaitGathered(); !slices.Equal(gathered, []string{"Printer@192.168.50.20"}) {
		t.Fatalf("gathered %v", gathered)
	}
}

// An interface that joined another network starts anew: its socket closed, the new network browsed from the start, and
// no device of the old one held there, whose address may be another device's.
func TestUrMdnsGathererStartsAnewOnAnotherNetwork(t *testing.T) {
	world := newTestMdnsWorld(t, testMdnsLink(4, "192.168.50.2"))
	home := world.awaitOpened()
	home.hears(urMdnsTestResponseOf(t, "Home Printer", "home-printer", "192.168.50.20", 4500))
	if gathered := world.awaitGathered(); !slices.Equal(gathered, []string{"Home Printer@192.168.50.20"}) {
		t.Fatalf("gathered %v", gathered)
	}
	world.set(false, testMdnsLink(4, "198.51.100.7"))
	office := world.awaitOpened()
	select {
	case <-home.closed:
	case <-world.ctx.Done():
		t.Fatal("the socket on the network left stayed open")
	}
	world.awaitBrowse(office)
	office.hears(urMdnsTestResponseOf(t, "Office Printer", "office-printer", "198.51.100.20", 4500))
	for {
		gathered := world.awaitGathered()
		if slices.Equal(gathered, []string{"Office Printer@198.51.100.20"}) {
			break
		}
		// a report from before the move, still waiting to be read
		if !slices.Equal(gathered, []string{"Home Printer@192.168.50.20"}) {
			t.Fatalf("gathered %v on the new network", gathered)
		}
	}
}

// A link whose socket failed is opened again, and gathers.
func TestUrMdnsGathererOpensAFailedSocketAgain(t *testing.T) {
	world := newTestMdnsWorld(t, testMdnsLink(4, "192.168.50.2"))
	first := world.awaitOpened()
	first.Close()
	second := world.awaitOpened()
	world.awaitBrowse(second)
	second.hears(urMdnsTestResponseOf(t, "Printer", "printer", "192.168.50.20", 4500))
	if gathered := world.awaitGathered(); !slices.Equal(gathered, []string{"Printer@192.168.50.20"}) {
		t.Fatalf("gathered %v", gathered)
	}
}

// What the advertising proxy answers on ur tun's link, which Linux hands every socket in the group, is not gathered as a
// device of this LAN: gathered so, a remote printer would clash with itself and be offered from here again.
func TestUrMdnsGathererTakesNothingFromAnotherLink(t *testing.T) {
	world := newTestMdnsWorld(t, testMdnsLink(4, "192.168.50.2"))
	conn := world.awaitOpened()
	conn.arrives <- testMdnsDatagram{
		payload: urMdnsTestResponseOf(t, "Remote Printer", "printer-host-a", "192.168.77.20", 4500),
		way:     urMdnsWay{source: netip.MustParseAddrPort("100.80.0.53:5353"), destination: urMdnsGroup.Addr(), index: 9},
	}
	conn.hears(urMdnsTestResponseOf(t, "Printer", "printer", "192.168.50.20", 4500))
	if gathered := world.awaitGathered(); !slices.Equal(gathered, []string{"Printer@192.168.50.20"}) {
		t.Fatalf("gathered %v", gathered)
	}
}

// Which datagrams a link heard (RFC 6762 §6, §11): the group's on its own interface from mDNS's port, whatever subnet
// their sender is on; and where the platform names neither interface nor destination, those from an address on the link.
func TestUrMdnsLinkHearsOnlyItsOwnResponders(t *testing.T) {
	link := testMdnsLink(4, "192.168.50.2")
	group := urMdnsGroup.Addr()
	for _, row := range []struct {
		what  string
		way   urMdnsWay
		heard bool
	}{
		{"a device's multicast", urMdnsWay{source: netip.MustParseAddrPort("192.168.50.20:5353"), destination: group, index: 4}, true},
		{"a device on another subnet of the link", urMdnsWay{source: netip.MustParseAddrPort("203.0.113.8:5353"), destination: group, index: 4}, true},
		{"the group's on another interface", urMdnsWay{source: netip.MustParseAddrPort("192.168.50.20:5353"), destination: group, index: 9}, false},
		{"a datagram sent to this host alone", urMdnsWay{source: netip.MustParseAddrPort("203.0.113.8:5353"), destination: netip.MustParseAddr("192.168.50.2"), index: 4}, false},
		{"another port's", urMdnsWay{source: netip.MustParseAddrPort("192.168.50.20:40000"), destination: group, index: 4}, false},
		{"a device's, its way not told", urMdnsWay{source: netip.MustParseAddrPort("192.168.50.20:5353")}, true},
		{"one from off the link, its way not told", urMdnsWay{source: netip.MustParseAddrPort("203.0.113.8:5353")}, false},
	} {
		if heard := link.heard(row.way); heard != row.heard {
			t.Errorf("%s: heard %v, want %v", row.what, heard, row.heard)
		}
	}
}
