//go:build !sidecar_http

// A validating recursive resolver a test controls (INTEGRATION.md 10.8 item 13): a site's own, a
// receiver's, or a public one. It walks from the root servers by referral, or from a zone's Stub, asks
// the servers through a FakeDnsNetwork, keeps what they say for its TTL on the test's clock, and
// validates DNSSEC from its anchors with its own code (dns_resolver_validate.go), never the product's.
// Secure answers carry AD, and an answer that does not validate is SERVFAIL with the extended error
// DNSSEC Bogus. One whose servers, or whose chain's servers, give nothing is SERVFAIL with No Reachable
// Authority, and is tried afresh at the next question.
//
// Two layers can be made to misbehave. A fault with no Server acts on what the resolver tells its
// askers; one that names a name server acts on what that server tells the resolver, so its answer still
// goes through the cache and the validation. MaxTtl caps every TTL, KeepPastTtl keeps answers past
// theirs as a sticky resolver does, and Adjust changes either while it runs.
//
// It answers over UDP and TCP on loopback at Endpoint, in process at ExchangeDns and Resolve, and as the
// product's forwarders and TXT resolver. Safe for concurrent use.

package sidecartest

import (
	"cmp"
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
	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar"
)

var _ sidecar.DnsWatchDnssecForwarder = (*FakeValidatingResolver)(nil)

// No server of the zone gave a usable answer.
var ErrFakeResolverUnreachable = errors.New("sidecartest: no name server gave the resolver an answer")

// Whom the resolver asks, what it trusts and how long it keeps an answer. Start from
// DefaultFakeValidatingResolverSettings.
type FakeValidatingResolverSettings struct {
	// its label at the servers it asks, and in its own log
	Name string
	// nil is real time
	Clock Clock
	// where name servers' addresses lead
	Network *FakeDnsNetwork
	// the root zone's servers, empty where every zone has a Stub
	RootServers []netip.Addr
	// The root zone's trusted keys. None makes every answer insecure, as a resolver that does not validate.
	Anchors []*dns.DNSKEY

	// the longest an answer and a denial are kept, whatever their TTL; not positive is no cap
	MaxTtl         time.Duration
	MaxNegativeTtl time.Duration
	// how long past its TTL an answer is still given, and the TTL it then carries
	KeepPastTtl time.Duration
	PastTtl     time.Duration
	// Keep nothing from one question to the next, delegations included: every question reaches the name servers,
	// for a world whose devices must see a record as soon as it is served.
	KeepNothing bool
	// a denial's TTL where the server gave no SOA
	NegativeTtl time.Duration

	// the most referrals and aliases one question follows, and the most lookups of name servers' addresses
	// within one another
	ReferralMaxCount int
	AliasMaxCount    int
	DepthMaxCount    int
}

// A day's cap, as common resolvers have, and nothing kept past its TTL.
func DefaultFakeValidatingResolverSettings() *FakeValidatingResolverSettings {
	return &FakeValidatingResolverSettings{
		Name:             "resolver",
		MaxTtl:           24 * time.Hour,
		MaxNegativeTtl:   3 * time.Hour,
		PastTtl:          30 * time.Second,
		NegativeTtl:      time.Minute,
		ReferralMaxCount: 16,
		AliasMaxCount:    8,
		DepthMaxCount:    6,
	}
}

// One name server a resolver asks.
type FakeResolverServer struct {
	Name string
	// for the log and for a fault that names one; may be empty
	Address   netip.Addr
	Authority FakeDnsAuthority
}

// What an answer is kept under.
type fakeResolverQuestion struct {
	name   string
	rrtype uint16
}

// One RRset or one denial as its zone's server gave it. Its verdict is worked out once and kept with it.
type fakeResolverEntry struct {
	question fakeResolverQuestion
	// the RRset asked for or the CNAME at the name, and their signatures; empty for a denial
	records []dns.RR
	// a denial's SOA and proofs with their signatures, and a wildcard answer's proof
	authority []dns.RR
	nameError bool
	storeTime time.Time
	ttl       time.Duration

	verdict *fakeResolverVerdict
}

// The servers of a zone, from a referral.
type fakeResolverDelegation struct {
	servers    []FakeResolverServer
	expireTime time.Time
}

// The resolver. Make one with NewFakeValidatingResolver, and Close it.
type FakeValidatingResolver struct {
	clock        Clock
	network      *FakeDnsNetwork
	faults       fakeDnsFaults
	serverFaults fakeDnsFaults
	listener     *fakeDnsListener

	stateLock         sync.Mutex
	settings          FakeValidatingResolverSettings
	zoneStubs         map[string][]FakeResolverServer
	zoneDelegations   map[string]*fakeResolverDelegation
	questionEntries   map[fakeResolverQuestion]*fakeResolverEntry
	queries           []FakeDnsQuery
	serverQueries     []FakeDnsQuery
	preferredServer   string
	validationReasons []string
}

// Starts listening on loopback.
func NewFakeValidatingResolver(settings *FakeValidatingResolverSettings) (*FakeValidatingResolver, error) {
	self := &FakeValidatingResolver{
		clock:           settings.Clock,
		network:         settings.Network,
		settings:        *settings,
		zoneStubs:       map[string][]FakeResolverServer{},
		zoneDelegations: map[string]*fakeResolverDelegation{},
		questionEntries: map[fakeResolverQuestion]*fakeResolverEntry{},
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	if self.network == nil {
		self.network = NewFakeDnsNetwork(DefaultFakeDnsNetworkSettings())
	}
	if 0 < len(settings.RootServers) {
		servers := []FakeResolverServer{}
		for _, address := range settings.RootServers {
			servers = append(servers, self.serverAt(address.String(), address))
		}
		self.zoneStubs["."] = servers
	}
	listener, err := newFakeDnsListener(func(transport string, source net.Addr, query *dns.Msg) *dns.Msg {
		reply, err := self.answer(context.Background(), transport, self.network.sourceLabel(transport, source), query)
		if err != nil {
			return nil
		}
		return reply
	})
	if err != nil {
		return nil, err
	}
	self.listener = listener
	return self, nil
}

// Stops its loopback listener. Calls in the process still work.
func (self *FakeValidatingResolver) Close() {
	self.listener.close()
}

// Its loopback host:port, the same for UDP and TCP: a site's validator, or Pebble's DNS server.
func (self *FakeValidatingResolver) Endpoint() string {
	return self.listener.endpoint
}

// Changes settings while it runs. Its name, clock, network and root servers stay as they were made.
func (self *FakeValidatingResolver) Adjust(adjust func(settings *FakeValidatingResolverSettings)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	adjust(&self.settings)
}

// A copy, so that one question is answered under one set of settings while Adjust changes them.
func (self *FakeValidatingResolver) currentSettings() FakeValidatingResolverSettings {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settings
}

// Sends every question in zone to these servers, first to last, whatever its parent delegates. A DS is
// still its parent's.
func (self *FakeValidatingResolver) Stub(zone string, servers ...FakeResolverServer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.zoneStubs[dns.CanonicalName(zone)] = slices.Clone(servers)
}

// Asks the named server first wherever it is one of a zone's; empty goes back to the zone's own order.
func (self *FakeValidatingResolver) Prefer(server string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.preferredServer = server
	if server != "" {
		self.preferredServer = dns.CanonicalName(server)
	}
}

// Puts a fault in place: on this resolver's answers, or on one name server's answers to it when the fault
// names a Server.
func (self *FakeValidatingResolver) AddFault(fault FakeDnsFault) *FakeDnsFaultHandle {
	if fault.Server == "" {
		return self.faults.add(fault)
	}
	fault.Server = dns.CanonicalName(fault.Server)
	return self.serverFaults.add(fault)
}

// Forgets everything at or below name, delegations included; "." forgets all.
func (self *FakeValidatingResolver) Flush(name string) {
	name = dns.CanonicalName(name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	maps.DeleteFunc(self.questionEntries, func(question fakeResolverQuestion, entry *fakeResolverEntry) bool {
		return dns.IsSubDomain(name, question.name)
	})
	maps.DeleteFunc(self.zoneDelegations, func(zone string, delegation *fakeResolverDelegation) bool {
		return dns.IsSubDomain(name, zone)
	})
}

// Every question the resolver was asked.
func (self *FakeValidatingResolver) Queries() []FakeDnsQuery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.queries)
}

// Every question the resolver asked a name server.
func (self *FakeValidatingResolver) ServerQueries() []FakeDnsQuery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.serverQueries)
}

// Why each answer that did not validate failed, in order.
func (self *FakeValidatingResolver) BogusReasons() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.validationReasons)
}

// See FakeDnsAuthority: a question in process, faults and log included.
func (self *FakeValidatingResolver) ExchangeDns(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
	return self.answer(ctx, "in process", from, query)
}

// Asks for name's records of one type with DNSSEC asked for, as a mail receiver does.
func (self *FakeValidatingResolver) Resolve(ctx context.Context, name string, rrtype uint16) (*dns.Msg, error) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(name), rrtype)
	query.SetEdns0(4096, true)
	return self.ExchangeDns(ctx, "in process", query)
}

// The TXT records at name, each joined, with net.Resolver's errors: not found, or temporary.
func (self *FakeValidatingResolver) LookupTxt(ctx context.Context, name string) ([]string, error) {
	reply, err := self.Resolve(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, &net.DNSError{Err: err.Error(), Name: name, IsTemporary: true}
	}
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return nil, &net.DNSError{Err: dns.RcodeToString[reply.Rcode], Name: name, IsTemporary: true}
	}
	texts := []string{}
	for _, rr := range reply.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			texts = append(texts, strings.Join(txt.Txt, ""))
		}
	}
	if len(texts) == 0 {
		return nil, &net.DNSError{Err: "no such record", Name: name, IsNotFound: true}
	}
	return texts, nil
}

// See sidecar.DnsWatchDnssecForwarder: DNSSEC records asked for and checking disabled, so the device's own
// validation decides.
func (self *FakeValidatingResolver) ForwardDnssec(ctx context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	return self.forward(ctx, "forwarder", uint16(qType), domain, true)
}

// The DoH forwarders' plain question, validated here.
func (self *FakeValidatingResolver) Forward(ctx context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	return self.forward(ctx, "forwarder", uint16(qType), domain, false)
}

// The resolver as one party's DoH forwarder, whose questions the log names by from.
type FakeResolverForwarder struct {
	resolver *FakeValidatingResolver
	from     string
}

var _ sidecar.DnsWatchDnssecForwarder = (*FakeResolverForwarder)(nil)

// The resolver as a device's DNS forwarder, its questions logged as from's.
func (self *FakeValidatingResolver) Forwarder(from string) *FakeResolverForwarder {
	return &FakeResolverForwarder{resolver: self, from: from}
}

// See FakeValidatingResolver.ForwardDnssec.
func (self *FakeResolverForwarder) ForwardDnssec(ctx context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	return self.resolver.forward(ctx, self.from, uint16(qType), domain, true)
}

// See FakeValidatingResolver.Forward.
func (self *FakeResolverForwarder) Forward(ctx context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	return self.resolver.forward(ctx, self.from, uint16(qType), domain, false)
}

// One question in the forwarder's packed form. With dnssec it asks for the signatures and leaves validation to the
// asker. Any failure but NXDOMAIN is no answer.
func (self *FakeValidatingResolver) forward(ctx context.Context, from string, rrtype uint16, domain string, dnssec bool) ([]byte, bool) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(domain), rrtype)
	query.CheckingDisabled = dnssec
	if dnssec {
		query.SetEdns0(4096, true)
	}
	reply, err := self.ExchangeDns(ctx, from, query)
	if err != nil || reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return nil, false
	}
	reply.Compress = true
	packed, err := reply.Pack()
	return packed, err == nil
}

// Answers one question and logs it.
func (self *FakeValidatingResolver) answer(ctx context.Context, transport string, from string, query *dns.Msg) (*dns.Msg, error) {
	entry := FakeDnsQuery{At: self.clock.Now(), Server: self.currentSettings().Name, Transport: transport, From: from, RecursionDesired: query.RecursionDesired}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queries = append(self.queries, entry)
	}()
	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery {
		reply := new(dns.Msg)
		reply.SetRcode(query, dns.RcodeFormatError)
		entry.Rcode = dns.RcodeToString[reply.Rcode]
		return reply, nil
	}
	question := query.Question[0]
	entry.Name = dns.CanonicalName(question.Name)
	entry.Type = dns.TypeToString[question.Qtype]
	options := query.IsEdns0()
	entry.Dnssec = options != nil && options.Do()
	fault := self.faults.take("", netip.Addr{}, transport, from, question)
	if fault != nil {
		entry.Fault = fault.Kind
	}
	reply, err := fault.apply(query, func() (*dns.Msg, error) {
		reply, stale := self.resolve(ctx, query, entry.Dnssec)
		entry.Stale = stale
		return reply, nil
	})
	if err != nil {
		entry.Rcode = "no answer"
		return nil, err
	}
	if options != nil && reply.IsEdns0() == nil {
		reply.SetEdns0(4096, entry.Dnssec)
	}
	entry.Rcode = dns.RcodeToString[reply.Rcode]
	return reply, nil
}

// Follows the question through its aliases, and says whether any answer was kept past its TTL.
func (self *FakeValidatingResolver) resolve(ctx context.Context, query *dns.Msg, dnssec bool) (*dns.Msg, bool) {
	stale := false
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.RecursionAvailable = true
	reply.CheckingDisabled = query.CheckingDisabled
	fail := func(code uint16, words string) (*dns.Msg, bool) {
		reply.Rcode = dns.RcodeServerFailure
		reply.Answer, reply.Ns = nil, nil
		fakeDnsExtendedError(reply, code, words)
		return reply, stale
	}
	name := dns.CanonicalName(query.Question[0].Name)
	rrtype := query.Question[0].Qtype
	settings := self.currentSettings()
	secure := true
	for range settings.AliasMaxCount {
		entry, err := self.fetch(ctx, fakeResolverQuestion{name: name, rrtype: rrtype}, 0)
		if err != nil {
			return fail(dns.ExtendedErrorCodeNoReachableAuthority, err.Error())
		}
		stale = stale || 0 < entry.ttl && !self.clock.Now().Before(entry.storeTime.Add(entry.ttl))
		// with checking disabled the asker validates, and no chain is asked for here
		verdict := &fakeResolverVerdict{}
		if !query.CheckingDisabled {
			if verdict, err = self.validate(ctx, entry); err != nil {
				// a chain that cannot be read says nothing about the answer: no verdict, and nothing bogus
				return fail(dns.ExtendedErrorCodeNoReachableAuthority, err.Error())
			}
			if verdict.reason != "" {
				return fail(dns.ExtendedErrorCodeDNSBogus, verdict.reason)
			}
		}
		secure = secure && verdict.secure
		ttl := self.remainingTtl(entry, settings)
		give := func(section *[]dns.RR, records []dns.RR) {
			for _, rr := range records {
				rrtypeThere := rr.Header().Rrtype
				proof := rrtypeThere == dns.TypeRRSIG || rrtypeThere == dns.TypeNSEC || rrtypeThere == dns.TypeNSEC3
				if proof && !dnssec && rrtypeThere != rrtype {
					continue
				}
				rr = dns.Copy(rr)
				rr.Header().Ttl = ttl
				*section = append(*section, rr)
			}
		}
		give(&reply.Answer, entry.records)
		give(&reply.Ns, entry.authority)
		alias := entry.alias()
		if alias == "" || rrtype == dns.TypeCNAME {
			if len(entry.records) == 0 && entry.nameError {
				reply.Rcode = dns.RcodeNameError
			}
			reply.AuthenticatedData = secure && (dnssec || query.AuthenticatedData)
			return reply, stale
		}
		name = alias
	}
	return fail(dns.ExtendedErrorCodeOther, "alias chain too long")
}

// The CNAME's target where the entry is one in place of the type asked, or empty.
func (self *fakeResolverEntry) alias() string {
	for _, rr := range self.records {
		if cname, ok := rr.(*dns.CNAME); ok {
			return dns.CanonicalName(cname.Target)
		}
	}
	return ""
}

// The records without their signatures.
func (self *fakeResolverEntry) rrset() []dns.RR {
	return slices.DeleteFunc(slices.Clone(self.records), func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeRRSIG })
}

// What is left of an entry's TTL, or the short one an answer served past it carries (RFC 8767).
func (self *FakeValidatingResolver) remainingTtl(entry *fakeResolverEntry, settings FakeValidatingResolverSettings) uint32 {
	remaining := entry.storeTime.Add(entry.ttl).Sub(self.clock.Now())
	if remaining <= 0 {
		remaining = min(settings.PastTtl, entry.ttl)
	}
	return uint32(remaining / time.Second)
}

// The entry for question from the cache, or from its zone's servers.
func (self *FakeValidatingResolver) fetch(ctx context.Context, question fakeResolverQuestion, depth int) (*fakeResolverEntry, error) {
	settings := self.currentSettings()
	cached := func() *fakeResolverEntry {
		now := self.clock.Now()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, candidate := range []fakeResolverQuestion{question, {name: question.name, rrtype: dns.TypeCNAME}} {
			entry := self.questionEntries[candidate]
			if entry == nil || candidate != question && entry.alias() == "" {
				continue
			}
			if !settings.KeepNothing && now.Before(entry.storeTime.Add(entry.ttl+settings.KeepPastTtl)) {
				return entry
			}
		}
		return nil
	}()
	if cached != nil {
		return cached, nil
	}
	if settings.DepthMaxCount <= depth {
		return nil, fmt.Errorf("%w: name servers' own names lead in circles", ErrFakeResolverUnreachable)
	}
	zone, servers := self.nearestServers(question)
	for range settings.ReferralMaxCount {
		reply, err := self.askServers(ctx, servers, question)
		if err != nil {
			return nil, err
		}
		cut := self.referral(ctx, reply, question, zone, depth)
		if cut == nil {
			return self.store(question, reply, settings), nil
		}
		zone, servers = cut.zone, cut.servers
	}
	return nil, fmt.Errorf("%w: too many referrals", ErrFakeResolverUnreachable)
}

// The servers of the deepest zone known to hold question: a stub or a delegation still fresh. A DS is the
// parent's, so the name itself does not count for one.
func (self *FakeValidatingResolver) nearestServers(question fakeResolverQuestion) (string, []FakeResolverServer) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	labels := dns.SplitDomainName(question.name)
	for i := range len(labels) + 1 {
		if i == 0 && question.rrtype == dns.TypeDS && question.name != "." {
			continue
		}
		zone := dns.Fqdn(strings.Join(labels[i:], "."))
		if servers, ok := self.zoneStubs[zone]; ok {
			return zone, servers
		}
		if delegation := self.zoneDelegations[zone]; delegation != nil && !self.settings.KeepNothing && now.Before(delegation.expireTime) {
			return zone, delegation.servers
		}
	}
	return ".", nil
}

// A name server reached at one address over the network.
func (self *FakeValidatingResolver) serverAt(name string, address netip.Addr) FakeResolverServer {
	return FakeResolverServer{Name: name, Address: address, Authority: FakeDnsAuthorityFunc(func(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
		return self.network.Exchange(ctx, from, address, query)
	})}
}

// Asks the servers in turn until one gives an answer or a denial.
func (self *FakeValidatingResolver) askServers(ctx context.Context, servers []FakeResolverServer, question fakeResolverQuestion) (*dns.Msg, error) {
	settings := self.currentSettings()
	preferred := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.preferredServer
	}()
	servers = slices.Clone(servers)
	slices.SortStableFunc(servers, func(a FakeResolverServer, b FakeResolverServer) int {
		rank := func(server FakeResolverServer) int {
			if preferred != "" && dns.CanonicalName(server.Name) == preferred {
				return 0
			}
			return 1
		}
		return cmp.Compare(rank(a), rank(b))
	})
	failures := []string{}
	for _, server := range servers {
		query := new(dns.Msg)
		query.SetQuestion(question.name, question.rrtype)
		query.RecursionDesired = false
		query.SetEdns0(4096, true)
		entry := FakeDnsQuery{
			At: self.clock.Now(), Server: server.Name, Address: server.Address, Transport: "in process", From: settings.Name,
			Name: question.name, Type: dns.TypeToString[question.rrtype], Dnssec: true,
		}
		fault := self.serverFaults.take(dns.CanonicalName(server.Name), server.Address, "udp", settings.Name, query.Question[0])
		if fault != nil {
			entry.Fault = fault.Kind
		}
		reply, err := fault.apply(query, func() (*dns.Msg, error) { return server.Authority.ExchangeDns(ctx, settings.Name, query) })
		if err == nil {
			entry.Rcode = dns.RcodeToString[reply.Rcode]
			if reply.Truncated {
				err = errors.New("truncated")
			} else if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
				err = errors.New(entry.Rcode)
			}
		} else {
			entry.Rcode = "no answer"
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.serverQueries = append(self.serverQueries, entry)
		}()
		if err == nil {
			return reply, nil
		}
		failures = append(failures, server.Name+": "+err.Error())
	}
	return nil, fmt.Errorf("%w: %s %s: %s", ErrFakeResolverUnreachable, question.name, dns.TypeToString[question.rrtype], cmp.Or(strings.Join(failures, "; "), "no servers"))
}

// A step down the tree.
type fakeResolverCut struct {
	zone    string
	servers []FakeResolverServer
}

// The delegation reply gives, below zone and at or above the name asked, or nil where reply is an answer.
func (self *FakeValidatingResolver) referral(ctx context.Context, reply *dns.Msg, question fakeResolverQuestion, zone string, depth int) *fakeResolverCut {
	if reply.Authoritative || reply.Rcode != dns.RcodeSuccess || 0 < len(reply.Answer) {
		return nil
	}
	cut := &fakeResolverCut{}
	ttl := uint32(0)
	for _, rr := range reply.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := dns.CanonicalName(ns.Hdr.Name)
		if owner == zone || !dns.IsSubDomain(zone, owner) || !dns.IsSubDomain(owner, question.name) {
			continue
		}
		cut.zone = owner
		ttl = ns.Hdr.Ttl
		host := dns.CanonicalName(ns.Ns)
		addresses := []netip.Addr{}
		take := func(records []dns.RR) {
			for _, record := range records {
				if dns.CanonicalName(record.Header().Name) != host {
					continue
				}
				switch address := record.(type) {
				case *dns.A:
					if parsed, ok := netip.AddrFromSlice(address.A.To4()); ok {
						addresses = append(addresses, parsed)
					}
				case *dns.AAAA:
					if parsed, ok := netip.AddrFromSlice(address.AAAA); ok {
						addresses = append(addresses, parsed)
					}
				}
			}
		}
		take(reply.Extra)
		if len(addresses) == 0 {
			// no glue: the server's name lies elsewhere
			for _, rrtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				if entry, err := self.fetch(ctx, fakeResolverQuestion{name: host, rrtype: rrtype}, depth+1); err == nil {
					take(entry.records)
				}
			}
		}
		for _, address := range addresses {
			cut.servers = append(cut.servers, self.serverAt(host, address))
		}
	}
	if cut.zone == "" {
		return nil
	}
	expireTime := self.clock.Now().Add(time.Duration(ttl) * time.Second)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if maxTtl := self.settings.MaxTtl; 0 < maxTtl {
		expireTime = minTime(expireTime, self.clock.Now().Add(maxTtl))
	}
	self.zoneDelegations[cut.zone] = &fakeResolverDelegation{servers: cut.servers, expireTime: expireTime}
	return cut
}

// The earlier of two times.
func minTime(a time.Time, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Keeps the part of reply that answers question: the RRset, the CNAME in its place, or the denial.
func (self *FakeValidatingResolver) store(question fakeResolverQuestion, reply *dns.Msg, settings FakeValidatingResolverSettings) *fakeResolverEntry {
	at := func(rrtype uint16) []dns.RR {
		records := []dns.RR{}
		for _, rr := range reply.Answer {
			if dns.CanonicalName(rr.Header().Name) != question.name {
				continue
			}
			signature, signed := rr.(*dns.RRSIG)
			if rr.Header().Rrtype == rrtype || signed && signature.TypeCovered == rrtype {
				records = append(records, dns.Copy(rr))
			}
		}
		return records
	}
	entry := &fakeResolverEntry{question: question, storeTime: self.clock.Now()}
	entry.records = at(question.rrtype)
	if len(entry.rrset()) == 0 {
		entry.records = at(dns.TypeCNAME)
		if 0 < len(entry.rrset()) {
			entry.question.rrtype = dns.TypeCNAME
		} else {
			entry.records = nil
		}
	}
	for _, rr := range reply.Ns {
		if rr.Header().Rrtype != dns.TypeNS {
			entry.authority = append(entry.authority, dns.Copy(rr))
		}
	}
	if 0 < len(entry.records) {
		seconds := entry.records[0].Header().Ttl
		for _, rr := range entry.records {
			seconds = min(seconds, rr.Header().Ttl)
		}
		entry.ttl = time.Duration(seconds) * time.Second
		if 0 < settings.MaxTtl {
			entry.ttl = min(entry.ttl, settings.MaxTtl)
		}
	} else {
		entry.nameError = reply.Rcode == dns.RcodeNameError
		entry.ttl = settings.NegativeTtl
		for _, rr := range entry.authority {
			if soa, ok := rr.(*dns.SOA); ok {
				entry.ttl = time.Duration(min(soa.Hdr.Ttl, soa.Minttl)) * time.Second
			}
		}
		if 0 < settings.MaxNegativeTtl {
			entry.ttl = min(entry.ttl, settings.MaxNegativeTtl)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.questionEntries[entry.question] = entry
	return entry
}
