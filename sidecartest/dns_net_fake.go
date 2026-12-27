//go:build !sidecar_http

// The network a DNS test's name servers stand in: documentation addresses (RFC 5737, RFC 3849) that
// lead to loopback listeners, since no test machine routes to them. FakeDnsNetwork is that map, with a
// dialer for product code that opens its own sockets and an in-process exchange for the fakes, which
// then never wait out a real timeout. A dialer carries a label, so a name server's log says who asked:
// "urnetwork", "resolver:outside". FakeDnsFault is the one fault every fake here takes: it names the
// questions it acts on, how often it acts, and counts where it did.
//
// Used by FakeDnsHost, FakeDnsRelay and FakeValidatingResolver. Safe for concurrent use.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Why a question got no answer.
var (
	// A dial or a question to an address no fake stands at.
	ErrFakeDnsAddressUnserved = errors.New("sidecartest: no fake answers at this address")
	// The server never answered: the caller's timeout, given at once rather than waited out.
	ErrFakeDnsNoAnswer = errors.New("sidecartest: the name server did not answer")
)

// Who answers DNS questions in process: a name server or another resolver. An error is a question that
// went unanswered; every answer, SERVFAIL included, is a message. from is the asker's label.
type FakeDnsAuthority interface {
	ExchangeDns(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error)
}

// A function as a FakeDnsAuthority.
type FakeDnsAuthorityFunc func(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error)

// Calls the function.
func (self FakeDnsAuthorityFunc) ExchangeDns(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
	return self(ctx, from, query)
}

// The bounds of a question sent over a real socket.
type FakeDnsNetworkSettings struct {
	// How long a question over a real socket waits for its answer, where the address has no in-process authority.
	ExchangeTimeout time.Duration
	// The largest UDP answer such a question takes before it asks again over TCP.
	UdpByteCount int
}

// A resolver's usual wait, and the EDNS size that avoids fragments.
func DefaultFakeDnsNetworkSettings() *FakeDnsNetworkSettings {
	return &FakeDnsNetworkSettings{
		ExchangeTimeout: 5 * time.Second,
		UdpByteCount:    1232,
	}
}

// One dial through the network.
type FakeDnsDial struct {
	From     string
	Network  string
	Address  string
	Endpoint string
	Err      error
}

// What stands at one address.
type fakeDnsNode struct {
	endpoint  string
	authority FakeDnsAuthority
}

// The map of addresses. Make one with NewFakeDnsNetwork and share it between a test's fakes.
type FakeDnsNetwork struct {
	settings *FakeDnsNetworkSettings

	stateLock    sync.Mutex
	addressNodes map[netip.AddrPort]*fakeDnsNode
	sourceLabels map[string]string
	dials        []FakeDnsDial
}

// An empty network: nothing answers until something is added.
func NewFakeDnsNetwork(settings *FakeDnsNetworkSettings) *FakeDnsNetwork {
	return &FakeDnsNetwork{
		settings:     settings,
		addressNodes: map[netip.AddrPort]*fakeDnsNode{},
		sourceLabels: map[string]string{},
	}
}

// Stands a listener at address: endpoint is its loopback host:port for UDP and TCP. authority answers the
// fakes' own questions in process; nil sends those over the endpoint's sockets.
func (self *FakeDnsNetwork) Add(address netip.AddrPort, endpoint string, authority FakeDnsAuthority) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addressNodes[address] = &fakeDnsNode{endpoint: endpoint, authority: authority}
}

// Takes address off the network: a name server gone for good.
func (self *FakeDnsNetwork) Remove(address netip.AddrPort) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.addressNodes, address)
}

// What stands at an address, its IPv4-mapped form counted as IPv4.
func (self *FakeDnsNetwork) node(address netip.AddrPort) (fakeDnsNode, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	node, ok := self.addressNodes[netip.AddrPortFrom(address.Addr().Unmap(), address.Port())]
	if !ok {
		return fakeDnsNode{}, false
	}
	return *node, true
}

// A dial function for product code, with net.Dialer.DialContext's shape: an address on the network leads to
// its listener, whose log then names from, and any other address fails with ErrFakeDnsAddressUnserved.
func (self *FakeDnsNetwork) Dialer(from string) func(ctx context.Context, network string, address string) (net.Conn, error) {
	return func(ctx context.Context, network string, address string) (net.Conn, error) {
		conn, endpoint, err := self.dial(ctx, from, network, address)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dials = append(self.dials, FakeDnsDial{From: from, Network: network, Address: address, Endpoint: endpoint, Err: err})
		return conn, err
	}
}

// Connects to the listener behind a public address and gives the label the connection's source has in the logs.
func (self *FakeDnsNetwork) dial(ctx context.Context, from string, network string, address string) (net.Conn, string, error) {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s", ErrFakeDnsAddressUnserved, address)
	}
	node, ok := self.node(addrPort)
	if !ok || node.endpoint == "" {
		return nil, "", fmt.Errorf("%w: %s", ErrFakeDnsAddressUnserved, address)
	}
	// the family is the listener's, whichever the address had
	network = strings.TrimRight(network, "46")
	conn, err := (&net.Dialer{}).DialContext(ctx, network, node.endpoint)
	if err != nil {
		return nil, node.endpoint, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sourceLabels[network+" "+conn.LocalAddr().String()] = from
	return conn, node.endpoint, nil
}

// The label of whoever dialed from source, or source itself for a connection this network did not make.
func (self *FakeDnsNetwork) sourceLabel(network string, source net.Addr) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if label, ok := self.sourceLabels[network+" "+source.String()]; ok {
		return label
	}
	return source.String()
}

// Every dial, in order.
func (self *FakeDnsNetwork) Dials() []FakeDnsDial {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

// Asks the name server at address, in process where it can be.
func (self *FakeDnsNetwork) Exchange(ctx context.Context, from string, address netip.Addr, query *dns.Msg) (*dns.Msg, error) {
	node, ok := self.node(netip.AddrPortFrom(address, 53))
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrFakeDnsAddressUnserved, address)
	}
	if node.authority != nil {
		return node.authority.ExchangeDns(ctx, from, query)
	}
	return FakeDnsSocketAuthority(node.endpoint, self.settings).ExchangeDns(ctx, from, query)
}

// The addresses on the network, for a failure message.
func (self *FakeDnsNetwork) Addresses() []netip.AddrPort {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.SortedFunc(maps.Keys(self.addressNodes), netip.AddrPort.Compare)
}

// A name server behind a real endpoint: asked over UDP, and over TCP when the answer was truncated.
func FakeDnsSocketAuthority(endpoint string, settings *FakeDnsNetworkSettings) FakeDnsAuthority {
	return FakeDnsAuthorityFunc(func(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
		for _, network := range []string{"udp", "tcp"} {
			client := &dns.Client{Net: network, Timeout: settings.ExchangeTimeout, UDPSize: uint16(settings.UdpByteCount)}
			reply, _, err := client.ExchangeContext(ctx, query, endpoint)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrFakeDnsNoAnswer, err)
			}
			if !reply.Truncated {
				return reply, nil
			}
		}
		return nil, fmt.Errorf("%w: truncated over tcp", ErrFakeDnsNoAnswer)
	})
}

// What a fault does to the questions it matches.
type FakeDnsFaultKind string

// What a fault does to the questions it matches.
const (
	// SERVFAIL, as a broken server gives.
	FakeDnsFaultServfail FakeDnsFaultKind = "servfail"
	// REFUSED, as a lame delegation gives.
	FakeDnsFaultRefused FakeDnsFaultKind = "refused"
	// No answer at all: over a socket the asker's own timeout runs.
	FakeDnsFaultNoAnswer FakeDnsFaultKind = "no answer"
	// TC with no records over UDP; TCP answers as usual.
	FakeDnsFaultTruncate FakeDnsFaultKind = "truncate"
	// Every signature of the answer altered, so a validating resolver finds it bogus.
	FakeDnsFaultBadSignature FakeDnsFaultKind = "bad signature"
	// SERVFAIL with the extended error DNSSEC Bogus (RFC 8914), as a resolver answers a name it could not
	// validate.
	FakeDnsFaultBogus FakeDnsFaultKind = "bogus"
	// The fault's Records in place of the answer: a forged or an old one.
	FakeDnsFaultForge FakeDnsFaultKind = "forge"
	// The name with no records of the type, as a server that lost one gives.
	FakeDnsFaultDropRecords FakeDnsFaultKind = "drop records"
)

// One fault. An empty field matches everything.
type FakeDnsFault struct {
	Kind FakeDnsFaultKind
	// the name server, by the name it was given, where the fake runs several
	Server string
	// the name server's address, where it has several
	Address netip.Addr
	// the asker's label
	From string
	// the exact name asked
	Name string
	// the name at or above the one asked
	Zone string
	// the type asked
	Type uint16
	// how many questions it acts on before it ends; 0 until removed
	Count int
	// what FakeDnsFaultForge answers with
	Records []dns.RR
}

// A fault in place.
type FakeDnsFaultHandle struct {
	faults     *fakeDnsFaults
	fault      FakeDnsFault
	actedCount int
	removed    bool
}

// How many questions the fault acted on.
func (self *FakeDnsFaultHandle) ActedCount() int {
	self.faults.stateLock.Lock()
	defer self.faults.stateLock.Unlock()
	return self.actedCount
}

// Ends the fault. Safe to repeat.
func (self *FakeDnsFaultHandle) Remove() {
	self.faults.stateLock.Lock()
	defer self.faults.stateLock.Unlock()
	self.removed = true
	self.faults.handles = slices.DeleteFunc(self.faults.handles, func(handle *FakeDnsFaultHandle) bool { return handle == self })
}

// The faults of one fake, oldest first.
type fakeDnsFaults struct {
	stateLock sync.Mutex
	handles   []*FakeDnsFaultHandle
}

// Appends a fault with its names made canonical, so that a case can write them in any form.
func (self *fakeDnsFaults) add(fault FakeDnsFault) *FakeDnsFaultHandle {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if fault.Name != "" {
		fault.Name = dns.CanonicalName(fault.Name)
	}
	if fault.Zone != "" {
		fault.Zone = dns.CanonicalName(fault.Zone)
	}
	fault.Records = slices.Clone(fault.Records)
	handle := &FakeDnsFaultHandle{faults: self, fault: fault}
	self.handles = append(self.handles, handle)
	return handle
}

// The first fault that matches, counted as acted.
func (self *fakeDnsFaults) take(server string, address netip.Addr, transport string, from string, question dns.Question) *FakeDnsFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name := dns.CanonicalName(question.Name)
	for i, handle := range self.handles {
		fault := &handle.fault
		if fault.Server != "" && fault.Server != server ||
			fault.Address.IsValid() && fault.Address != address ||
			fault.From != "" && fault.From != from ||
			fault.Name != "" && fault.Name != name ||
			fault.Zone != "" && !dns.IsSubDomain(fault.Zone, name) ||
			fault.Type != 0 && fault.Type != question.Qtype ||
			fault.Kind == FakeDnsFaultTruncate && transport != "udp" {
			continue
		}
		handle.actedCount += 1
		if fault.Count != 0 && fault.Count <= handle.actedCount {
			handle.removed = true
			self.handles = slices.Delete(self.handles, i, i+1)
		}
		return fault
	}
	return nil
}

// Answers query under fault, which may be nil: answer gives the unfaulted reply where the fault needs one.
func (self *FakeDnsFault) apply(query *dns.Msg, answer func() (*dns.Msg, error)) (*dns.Msg, error) {
	if self == nil {
		return answer()
	}
	reply := new(dns.Msg)
	reply.SetReply(query)
	switch self.Kind {
	case FakeDnsFaultServfail:
		reply.Rcode = dns.RcodeServerFailure
		return reply, nil
	case FakeDnsFaultRefused:
		reply.Rcode = dns.RcodeRefused
		return reply, nil
	case FakeDnsFaultNoAnswer:
		return nil, ErrFakeDnsNoAnswer
	case FakeDnsFaultTruncate:
		reply.Truncated = true
		return reply, nil
	case FakeDnsFaultBogus:
		reply.Rcode = dns.RcodeServerFailure
		fakeDnsExtendedError(reply, dns.ExtendedErrorCodeDNSBogus, "scripted")
		return reply, nil
	case FakeDnsFaultForge:
		reply.Authoritative = !query.RecursionDesired
		reply.RecursionAvailable = query.RecursionDesired
		for _, rr := range self.Records {
			reply.Answer = append(reply.Answer, dns.Copy(rr))
		}
		return reply, nil
	}
	reply, err := answer()
	if err != nil {
		return nil, err
	}
	switch self.Kind {
	case FakeDnsFaultBadSignature:
		reply = reply.Copy()
		for _, rr := range slices.Concat(reply.Answer, reply.Ns) {
			if signature, ok := rr.(*dns.RRSIG); ok {
				signature.Signature = fakeDnsAlterSignature(signature.Signature)
			}
		}
	case FakeDnsFaultDropRecords:
		reply = reply.Copy()
		reply.Answer = nil
	}
	return reply, nil
}

// signature with its first character changed, still base64 of the same length.
func fakeDnsAlterSignature(signature string) string {
	if strings.HasPrefix(signature, "A") {
		return "B" + signature[1:]
	}
	return "A" + signature[1:]
}

// Adds an extended error (RFC 8914) to reply's EDNS options.
func fakeDnsExtendedError(reply *dns.Msg, code uint16, text string) {
	options := reply.IsEdns0()
	if options == nil {
		reply.SetEdns0(4096, false)
		options = reply.IsEdns0()
	}
	options.Option = append(options.Option, &dns.EDNS0_EDE{InfoCode: code, ExtraText: text})
}

// One question a fake answered, for its log.
type FakeDnsQuery struct {
	At time.Time
	// the name server asked, by name, or the resolver's own name
	Server string
	// the name server's address on the network; none for a resolver
	Address netip.Addr
	// "udp", "tcp" or "in process"
	Transport string
	// the asker's label
	From             string
	Name             string
	Type             string
	RecursionDesired bool
	Dnssec           bool
	// the answer's code, or "no answer"
	Rcode string
	// the fault that acted, or empty
	Fault FakeDnsFaultKind
	// The answer was an old one, as the test made it: a server behind or frozen, a relay held, or a resolver
	// past the TTL.
	Stale bool
	// Nothing was scripted for this name: the host has no such zone, or a held relay had no old answer to give.
	Unscripted bool
}

// A UDP and a TCP listener on one loopback port. handle answers a question, or nil for silence.
type fakeDnsListener struct {
	endpoint string
	servers  []*dns.Server
	done     sync.WaitGroup
}

// Listens on a loopback port free for both.
func newFakeDnsListener(handle func(transport string, source net.Addr, query *dns.Msg) *dns.Msg) (*fakeDnsListener, error) {
	var packetConn net.PacketConn
	var listener net.Listener
	// a port the kernel gave UDP may be taken for TCP: ask for another
	for attempt := 0; ; attempt += 1 {
		var err error
		if packetConn, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			return nil, err
		}
		if listener, err = net.Listen("tcp", packetConn.LocalAddr().String()); err == nil {
			break
		}
		packetConn.Close()
		if attempt == 32 {
			return nil, err
		}
	}
	self := &fakeDnsListener{endpoint: packetConn.LocalAddr().String()}
	handler := func(transport string) dns.HandlerFunc {
		return func(writer dns.ResponseWriter, query *dns.Msg) {
			reply := handle(transport, writer.RemoteAddr(), query)
			if reply == nil {
				return
			}
			if transport == "udp" {
				byteCount := dns.MinMsgSize
				if options := query.IsEdns0(); options != nil {
					byteCount = max(byteCount, int(options.UDPSize()))
				}
				reply.Truncate(byteCount)
			}
			// a client gone before its answer is the client's affair
			_ = writer.WriteMsg(reply)
		}
	}
	self.servers = []*dns.Server{
		{PacketConn: packetConn, Handler: handler("udp")},
		{Listener: listener, Handler: handler("tcp")},
	}
	for _, server := range self.servers {
		started := make(chan struct{})
		server.NotifyStartedFunc = sync.OnceFunc(func() { close(started) })
		self.done.Add(1)
		go func() {
			defer self.done.Done()
			// ends at Shutdown
			_ = server.ActivateAndServe()
		}()
		<-started
	}
	return self, nil
}

// Stops both listeners and waits for them.
func (self *fakeDnsListener) close() {
	for _, server := range self.servers {
		_ = server.Shutdown()
	}
	self.done.Wait()
}
