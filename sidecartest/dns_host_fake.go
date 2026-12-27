//go:build !sidecar_http

// A DNS host: the company a Team's domain is served at (INTEGRATION.md 10.8 item 13). It runs name
// servers on loopback, reached at documentation addresses through a FakeDnsNetwork, and serves its
// customers' zones, signed or not. A customer edits a zone by hand (AddRecord, ReplaceRecord,
// RemoveRecord) or, where the host offers Domain Connect, approves a signed template at its consent
// screen (dns_host_connect.go). Either way a change shows at the servers after PublishDelay, one record
// every PublishStep, as a host's own pipeline has it.
//
// It logs every question with who asked, every web request, every edit and every template applied. A
// question for a zone it does not hold is refused, logged as unscripted and kept as an
// ErrFakeDnsHostUnscripted. Faults and lag act per name server. A fault counts where it acted, and the log
// marks each answer a lagging server gave from an older zone.
//
// A second FakeDnsHost holding "." and "example." makes the registry above it: Delegate writes the
// NS, glue and DS its parent serves.
//
// Safe for concurrent use.

package sidecartest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/urnetwork/sidecar"
)

// Why the host refused an edit, or had nothing scripted for a call.
var (
	// A question, a request or an edit for something the host does not hold.
	ErrFakeDnsHostUnscripted = errors.New("sidecartest: the fake DNS host holds no such zone")
	// The host takes no NS at a name with an underscore label.
	ErrFakeDnsHostNsRefused = errors.New("sidecartest: the fake DNS host takes no NS at an underscore name")
	// A CNAME beside other records, a second CNAME, or a record that is already there.
	ErrFakeDnsHostConflict = errors.New("sidecartest: another record at the name forbids this one")
	ErrFakeDnsHostRecord   = errors.New("sidecartest: not a record this DNS host takes")
)

// One name server.
type FakeDnsHostServer struct {
	Name    string
	Address netip.Addr
}

// Who the host is, where it stands and which records it takes. Start from DefaultFakeDnsHostSettings.
type FakeDnsHostSettings struct {
	// what people call the host, and its Domain Connect provider name
	Name string
	// The host's web name. Its _domainconnect TXT value where it offers Domain Connect.
	WebHost string
	// the address its web server stands at on the network, port 443
	WebAddress netip.Addr
	Servers    []FakeDnsHostServer
	// the network its servers join; nil gives it one of its own
	Network *FakeDnsNetwork
	// nil is real time
	Clock Clock

	// Whether customers' zones offer Domain Connect. nil offers none: no _domainconnect record, and every
	// request for a template refused.
	Connect *FakeDnsHostConnectSettings
	// refuse NS at any name with a label that starts with an underscore
	RefuseUnderscoreNs bool

	// a record's TTL where none is given
	RecordTtl time.Duration
	// the SOA minimum: how long a resolver keeps "no such record"
	NegativeTtl time.Duration
	// how long after an edit its first record is served, and each further one
	PublishDelay time.Duration
	PublishStep  time.Duration
	// how long a signature is good for after the answer, and before it
	SignatureLifetime time.Duration
	SignatureBackdate time.Duration
	// the versions of a zone kept, so the most a server can lag
	VersionCount int
	// how many aliases inside one zone an answer follows, as name servers bound it
	AliasMaxCount int
	// the longest one string of a TXT record (RFC 1035 section 3.3.14)
	TxtStringByteCount int
}

// A host named examplehost at two documentation addresses, with no Domain Connect and no delay.
func DefaultFakeDnsHostSettings() *FakeDnsHostSettings {
	return &FakeDnsHostSettings{
		Name:       "examplehost",
		WebHost:    "connect.examplehost.example",
		WebAddress: netip.MustParseAddr("203.0.113.80"),
		Servers: []FakeDnsHostServer{
			{Name: "ns1.examplehost.example.", Address: netip.MustParseAddr("203.0.113.53")},
			{Name: "ns2.examplehost.example.", Address: netip.MustParseAddr("203.0.113.54")},
		},
		RecordTtl:          5 * time.Minute,
		NegativeTtl:        5 * time.Minute,
		SignatureLifetime:  14 * 24 * time.Hour,
		SignatureBackdate:  time.Hour,
		VersionCount:       256,
		AliasMaxCount:      8,
		TxtStringByteCount: 255,
	}
}

// One customer's zone.
type FakeDnsHostZoneSettings struct {
	// serve it signed, under Key or a new one
	Signed bool
	Key    *FakeDnsZoneKey
	// No Domain Connect for this zone, whatever the host offers: no _domainconnect record.
	NoConnect bool
}

// One edit to a zone, by hand or by a template.
type FakeDnsHostEdit struct {
	At time.Time
	// when the servers serve it
	ServedAt time.Time
	// "customer" or "template"
	By     string
	Domain string
	// "+ " or "- " and the record as "owner type value"
	Change string
	// why the host refused it, or nil
	Err error
}

// One name server and how far its copy trails the host's zones. Guarded by the host's stateLock.
type fakeDnsHostServer struct {
	settings FakeDnsHostServer
	listener *fakeDnsListener
	// serials behind the newest
	behind int
	// the servers' own copy, when frozen, by zone
	frozenVersions map[string]*fakeDnsVersion
}

// The host. Make one with NewFakeDnsHost, and Close it.
type FakeDnsHost struct {
	settings *FakeDnsHostSettings
	clock    Clock
	network  *FakeDnsNetwork
	faults   fakeDnsFaults
	connect  *fakeDnsHostConnect

	stateLock   sync.Mutex
	servers     []*fakeDnsHostServer
	originZones map[string]*fakeDnsZone
	queries     []FakeDnsQuery
	edits       []FakeDnsHostEdit
	errs        []error
}

// Listens for DNS, and for HTTPS where the host offers Domain Connect, and joins the network.
func NewFakeDnsHost(settings *FakeDnsHostSettings) (*FakeDnsHost, error) {
	clock := settings.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	network := settings.Network
	if network == nil {
		network = NewFakeDnsNetwork(DefaultFakeDnsNetworkSettings())
	}
	self := &FakeDnsHost{
		settings:    settings,
		clock:       clock,
		network:     network,
		originZones: map[string]*fakeDnsZone{},
	}
	for _, serverSettings := range settings.Servers {
		serverSettings.Name = dns.CanonicalName(serverSettings.Name)
		server := &fakeDnsHostServer{settings: serverSettings, frozenVersions: map[string]*fakeDnsVersion{}}
		listener, err := newFakeDnsListener(func(transport string, source net.Addr, query *dns.Msg) *dns.Msg {
			reply, err := self.answer(server, transport, network.sourceLabel(transport, source), query)
			if err != nil {
				return nil
			}
			return reply
		})
		if err != nil {
			self.Close()
			return nil, err
		}
		server.listener = listener
		self.servers = append(self.servers, server)
		network.Add(netip.AddrPortFrom(serverSettings.Address, 53), listener.endpoint, FakeDnsAuthorityFunc(
			func(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
				return self.answer(server, "in process", from, query)
			}))
	}
	if settings.Connect != nil {
		connect, err := newFakeDnsHostConnect(self, settings.Connect)
		if err != nil {
			self.Close()
			return nil, err
		}
		self.connect = connect
		network.Add(netip.AddrPortFrom(settings.WebAddress, 443), connect.endpoint(), nil)
	}
	return self, nil
}

// Stops every listener and waits for them. Safe on a host half made.
func (self *FakeDnsHost) Close() {
	for _, server := range self.servers {
		self.network.Remove(netip.AddrPortFrom(server.settings.Address, 53))
		server.listener.close()
	}
	if self.connect != nil {
		self.network.Remove(netip.AddrPortFrom(self.settings.WebAddress, 443))
		self.connect.close()
	}
}

// The network its servers joined, its own when the settings gave none.
func (self *FakeDnsHost) Network() *FakeDnsNetwork {
	return self.network
}

// Its name servers as they were set up.
func (self *FakeDnsHost) Servers() []FakeDnsHostServer {
	servers := []FakeDnsHostServer{}
	for _, server := range self.servers {
		servers = append(servers, server.settings)
	}
	return servers
}

// Makes a customer's zone: its SOA, its NS and, with Domain Connect, its _domainconnect TXT. Domain
// Connect's record is the host's own, so it is served at once and logged as no edit.
func (self *FakeDnsHost) AddZone(origin string, settings FakeDnsHostZoneSettings) error {
	origin = dns.CanonicalName(origin)
	key := settings.Key
	if settings.Signed && key == nil {
		var err error
		if key, err = NewFakeDnsZoneKey(origin, self.settings.RecordTtl); err != nil {
			return err
		}
	}
	ttl := uint32(self.settings.RecordTtl / time.Second)
	records := []dns.RR{}
	for _, server := range self.servers {
		records = append(records, &dns.NS{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl}, Ns: server.settings.Name})
		if name := dns.CanonicalName(server.settings.Name); dns.IsSubDomain(origin, name) {
			// a server named in its own zone has its address here, not only as glue above
			records = append(records, fakeDnsAddressRecord(name, server.settings.Address, ttl))
		}
	}
	if self.settings.Connect != nil && !settings.NoConnect {
		records = append(records, &dns.TXT{Hdr: dns.RR_Header{Name: fakeDnsUnder("_domainconnect", origin), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: []string{self.settings.WebHost}})
	}
	nameRecords := map[string][]dns.RR{}
	for _, rr := range records {
		nameRecords[rr.Header().Name] = append(nameRecords[rr.Header().Name], rr)
	}
	zone := &fakeDnsZone{
		origin:            origin,
		key:               key,
		negativeTtl:       uint32(self.settings.NegativeTtl / time.Second),
		signatureLifetime: self.settings.SignatureLifetime,
		signatureBackdate: self.settings.SignatureBackdate,
		versionCount:      max(1, self.settings.VersionCount),
		aliasMaxCount:     max(1, self.settings.AliasMaxCount),
		mailbox:           fakeDnsUnder("hostmaster", origin),
		primary:           self.servers[0].settings.Name,
		versions:          []*fakeDnsVersion{{serial: 1, at: self.clock.Now(), nameRecords: nameRecords}},
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.originZones[origin] != nil {
		return fmt.Errorf("%w: %s is already here", ErrFakeDnsHostConflict, origin)
	}
	self.originZones[origin] = zone
	return nil
}

// Drops a customer's zone, as when the domain moved to another host: its questions are then refused.
func (self *FakeDnsHost) RemoveZone(origin string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.originZones, dns.CanonicalName(origin))
}

// The key a zone is signed with, or nil: a registry's root key is a resolver's anchor.
func (self *FakeDnsHost) ZoneKey(origin string) *FakeDnsZoneKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	zone := self.originZones[dns.CanonicalName(origin)]
	if zone == nil {
		return nil
	}
	return zone.key
}

// Writes the delegation of origin to host into this one's zone above it: the NS, their glue and the DS
// of a signed zone. A delegation already there is replaced, at once.
func (self *FakeDnsHost) Delegate(origin string, host *FakeDnsHost) error {
	signers := []*dns.DS{}
	if key := host.ZoneKey(origin); key != nil {
		signers = append(signers, key.Dnskey.ToDS(dns.SHA256))
	}
	return self.DelegateTo(origin, host.Servers(), signers)
}

// The same delegation to servers that are no FakeDnsHost, such as URnetwork's own. A server with several
// addresses is listed once for each.
func (self *FakeDnsHost) DelegateTo(origin string, servers []FakeDnsHostServer, signers []*dns.DS) error {
	origin = dns.CanonicalName(origin)
	ttl := uint32(self.settings.RecordTtl / time.Second)
	return self.withParent(origin, func(zone *fakeDnsZone, now time.Time) {
		zone.publish(now, func(nameRecords map[string][]dns.RR) {
			records := []dns.RR{}
			nameGlue := map[string][]dns.RR{}
			for _, server := range servers {
				name := dns.CanonicalName(server.Name)
				if nameGlue[name] == nil {
					records = append(records, &dns.NS{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl}, Ns: name})
				}
				nameGlue[name] = append(nameGlue[name], fakeDnsAddressRecord(name, server.Address, ttl))
			}
			for name, glue := range nameGlue {
				if dns.IsSubDomain(zone.origin, name) {
					// glue: the addresses of a server named in or below this zone
					nameRecords[name] = glue
				}
			}
			for _, signer := range signers {
				signer = dns.Copy(signer).(*dns.DS)
				signer.Hdr = dns.RR_Header{Name: origin, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: ttl}
				records = append(records, signer)
			}
			nameRecords[origin] = records
		})
	})
}

// Takes a delegation out of the zone above: the domain lapsed.
func (self *FakeDnsHost) Undelegate(origin string) error {
	origin = dns.CanonicalName(origin)
	return self.withParent(origin, func(zone *fakeDnsZone, now time.Time) {
		zone.publish(now, func(nameRecords map[string][]dns.RR) { delete(nameRecords, origin) })
	})
}

// Edits the zone above origin, which this host must hold, once its due changes are served.
func (self *FakeDnsHost) withParent(origin string, edit func(zone *fakeDnsZone, now time.Time)) error {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	zone := self.zoneAboveWithLock(origin)
	if zone == nil {
		return fmt.Errorf("%w above %s", ErrFakeDnsHostUnscripted, origin)
	}
	zone.settle(now)
	edit(zone, now)
	return nil
}

// The deepest zone holding name.
func (self *FakeDnsHost) zoneOfWithLock(name string) *fakeDnsZone {
	for offset, end := 0, false; !end; offset, end = dns.NextLabel(name, offset) {
		if zone := self.originZones[name[offset:]]; zone != nil {
			return zone
		}
	}
	return self.originZones["."]
}

// The deepest zone strictly above name.
func (self *FakeDnsHost) zoneAboveWithLock(name string) *fakeDnsZone {
	if name == "." {
		return nil
	}
	offset, end := dns.NextLabel(name, 0)
	if end {
		return self.originZones["."]
	}
	return self.zoneOfWithLock(name[offset:])
}

// The deepest of the host's zones at or above name, or empty.
func (self *FakeDnsHost) zoneOrigin(name string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	zone := self.zoneOfWithLock(dns.CanonicalName(name))
	if zone == nil {
		return ""
	}
	return zone.origin
}

// Puts a fault in place on one of the host's servers, or on all.
func (self *FakeDnsHost) AddFault(fault FakeDnsFault) *FakeDnsFaultHandle {
	if fault.Server != "" {
		fault.Server = dns.CanonicalName(fault.Server)
	}
	return self.faults.add(fault)
}

// The host's server of that name. An unknown one is unscripted.
func (self *FakeDnsHost) serverWithLock(name string) (*fakeDnsHostServer, error) {
	name = dns.CanonicalName(name)
	for _, server := range self.servers {
		if server.settings.Name == name {
			return server, nil
		}
	}
	return nil, fmt.Errorf("%w: no name server %s", ErrFakeDnsHostUnscripted, name)
}

// Makes a server serve each zone behind serials behind the newest; 0 catches it up.
func (self *FakeDnsHost) SetBehind(server string, behind int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hostServer, err := self.serverWithLock(server)
	if err != nil {
		return err
	}
	hostServer.behind = behind
	return nil
}

// Stops a server's transfers: it serves what it serves now until Thaw.
func (self *FakeDnsHost) Freeze(server string) error {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hostServer, err := self.serverWithLock(server)
	if err != nil {
		return err
	}
	for origin, zone := range self.originZones {
		zone.settle(now)
		hostServer.frozenVersions[origin] = zone.version(hostServer.behind)
	}
	return nil
}

// Ends Freeze: the server answers from the host's zones again.
func (self *FakeDnsHost) Thaw(server string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hostServer, err := self.serverWithLock(server)
	if err != nil {
		return err
	}
	clear(hostServer.frozenVersions)
	return nil
}

// Answers one question at one server, and logs it.
func (self *FakeDnsHost) answer(server *fakeDnsHostServer, transport string, from string, query *dns.Msg) (*dns.Msg, error) {
	now := self.clock.Now()
	entry := FakeDnsQuery{At: now, Server: server.settings.Name, Address: server.settings.Address, Transport: transport, From: from, RecursionDesired: query.RecursionDesired}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queries = append(self.queries, entry)
	}()
	reply := new(dns.Msg)
	reply.SetReply(query)
	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery {
		reply.Rcode = dns.RcodeFormatError
		entry.Rcode = dns.RcodeToString[reply.Rcode]
		return reply, nil
	}
	question := query.Question[0]
	entry.Name = dns.CanonicalName(question.Name)
	entry.Type = dns.TypeToString[question.Qtype]
	options := query.IsEdns0()
	entry.Dnssec = options != nil && options.Do()
	fault := self.faults.take(server.settings.Name, server.settings.Address, transport, from, question)
	if fault != nil {
		entry.Fault = fault.Kind
	}
	reply, err := fault.apply(query, func() (*dns.Msg, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		zone := self.zoneOfWithLock(entry.Name)
		if question.Qtype == dns.TypeDS && zone != nil && zone.origin == entry.Name {
			// a DS is the parent's, where this host holds it too
			if parent := self.zoneAboveWithLock(entry.Name); parent != nil {
				zone = parent
			}
		}
		if zone == nil {
			entry.Unscripted = true
			self.errs = append(self.errs, fmt.Errorf("%w: %s %s from %s", ErrFakeDnsHostUnscripted, entry.Name, entry.Type, from))
			reply.Rcode = dns.RcodeRefused
			return reply, nil
		}
		zone.settle(now)
		version := server.frozenVersions[zone.origin]
		if version == nil {
			version = zone.version(server.behind)
		}
		entry.Stale = version != zone.version(0)
		if err := zone.answer(reply, version, now, entry.Dnssec); err != nil {
			self.errs = append(self.errs, err)
			reply.Rcode = dns.RcodeServerFailure
		}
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

// Every question, in the order answered.
func (self *FakeDnsHost) Queries() []FakeDnsQuery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.queries)
}

// Every edit asked for, refused ones included.
func (self *FakeDnsHost) Edits() []FakeDnsHostEdit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.edits)
}

// What the host was asked for and had not been given: each an ErrFakeDnsHostUnscripted, or a fault of its own.
func (self *FakeDnsHost) Errs() []error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.errs)
}

// The records of a zone as its newest version serves them, each "owner type value", in name order. The host's
// own NS and _domainconnect are among them.
func (self *FakeDnsHost) Records(domain string) ([]string, error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	zone := self.originZones[dns.CanonicalName(domain)]
	if zone == nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeDnsHostUnscripted, domain)
	}
	zone.settle(now)
	texts := []string{}
	for _, records := range zone.version(0).nameRecords {
		for _, rr := range records {
			texts = append(texts, fakeDnsRecordText(rr))
		}
	}
	slices.Sort(texts)
	return texts, nil
}

// The customer adds one record by hand, as the host's form takes it: the owner absolute, relative or "@",
// and the value as the setup page shows it, a TXT without quotes. It keeps every other record, and a record
// already there is refused, as an RRset holds each once.
func (self *FakeDnsHost) AddRecord(domain string, owner string, recordType string, value string) error {
	return self.editRecords(domain, owner, recordType, false, []string{value}, false)
}

// The customer sets one name's records of one type, dropping those there.
func (self *FakeDnsHost) ReplaceRecord(domain string, owner string, recordType string, values ...string) error {
	return self.editRecords(domain, owner, recordType, true, values, false)
}

// The customer deletes one name's records of one type.
func (self *FakeDnsHost) RemoveRecord(domain string, owner string, recordType string) error {
	return self.editRecords(domain, owner, recordType, true, nil, true)
}

// One edit by the customer, logged whether or not the host takes it. replace drops the owner's other records of the
// type, and mustExist refuses to remove what is not there.
func (self *FakeDnsHost) editRecords(domain string, owner string, recordType string, replace bool, values []string, mustExist bool) error {
	now := self.clock.Now()
	domain = dns.CanonicalName(domain)
	owner = fakeDnsOwner(owner, domain)
	edit := FakeDnsHostEdit{At: now, By: "customer", Domain: domain, Change: strings.Join(append([]string{owner, recordType}, values...), " ")}
	plan := &fakeDnsPlan{}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := func() error {
		zone := self.originZones[domain]
		if zone == nil || !dns.IsSubDomain(domain, owner) {
			return fmt.Errorf("%w: %s", ErrFakeDnsHostUnscripted, owner)
		}
		zone.settle(now)
		rrtype, ok := dns.StringToType[strings.ToUpper(recordType)]
		if !ok {
			return fmt.Errorf("%w: type %s", ErrFakeDnsHostRecord, recordType)
		}
		if self.refusesNs(owner, rrtype) {
			return fmt.Errorf("%w: %s", ErrFakeDnsHostNsRefused, owner)
		}
		there := zone.latest(owner)
		if replace {
			for _, rr := range there {
				if rr.Header().Rrtype == rrtype {
					plan.Removed = append(plan.Removed, rr)
				}
			}
			if mustExist && len(plan.Removed) == 0 {
				return fmt.Errorf("%w: %s %s is not there", ErrFakeDnsHostRecord, owner, recordType)
			}
		}
		for _, value := range values {
			rr, err := self.record(owner, rrtype, value)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(plan.Added, func(other dns.RR) bool { return dns.IsDuplicate(other, rr) }) {
				return fmt.Errorf("%w: %s twice", ErrFakeDnsHostConflict, fakeDnsRecordText(rr))
			}
			plan.Added = append(plan.Added, rr)
		}
		// what stays beside the new records
		for _, rr := range there {
			if slices.Contains(plan.Removed, rr) || len(plan.Added) == 0 {
				continue
			}
			if rrtype == dns.TypeCNAME || rr.Header().Rrtype == dns.TypeCNAME ||
				slices.ContainsFunc(plan.Added, func(added dns.RR) bool { return dns.IsDuplicate(added, rr) }) {
				return fmt.Errorf("%w: %s", ErrFakeDnsHostConflict, fakeDnsRecordText(rr))
			}
		}
		if rrtype == dns.TypeCNAME && 1 < len(plan.Added) {
			return fmt.Errorf("%w: one CNAME a name", ErrFakeDnsHostConflict)
		}
		self.applyWithLock(zone, plan, "customer", now)
		return nil
	}()
	if err != nil {
		edit.Err = err
		self.edits = append(self.edits, edit)
	}
	return err
}

// Whether the host takes no record of rrtype at owner.
func (self *FakeDnsHost) refusesNs(owner string, rrtype uint16) bool {
	return self.settings.RefuseUnderscoreNs && rrtype == dns.TypeNS &&
		slices.ContainsFunc(dns.SplitDomainName(owner), func(label string) bool { return strings.HasPrefix(label, "_") })
}

// The records at owner once every pending edit is served.
func (self *fakeDnsZone) latest(owner string) []dns.RR {
	nameRecords := map[string][]dns.RR{owner: self.version(0).nameRecords[owner]}
	for _, pending := range self.pending {
		pending.edit(nameRecords)
	}
	return nameRecords[owner]
}

// What an edit takes away and adds.
type fakeDnsPlan struct {
	Removed []dns.RR
	Added   []dns.RR
}

// Schedules plan's changes, a removal together with the first addition at its name, and logs each.
func (self *FakeDnsHost) applyWithLock(zone *fakeDnsZone, plan *fakeDnsPlan, by string, now time.Time) {
	step := 0
	schedule := func(removed []dns.RR, added []dns.RR) {
		at := now.Add(self.settings.PublishDelay + time.Duration(step)*self.settings.PublishStep)
		step += 1
		log := func(sign string, records []dns.RR) {
			for _, rr := range records {
				self.edits = append(self.edits, FakeDnsHostEdit{At: now, ServedAt: at, By: by, Domain: zone.origin, Change: sign + fakeDnsRecordText(rr)})
			}
		}
		log("- ", removed)
		log("+ ", added)
		zone.pending = append(zone.pending, fakeDnsPendingEdit{at: at, edit: func(nameRecords map[string][]dns.RR) {
			for _, rr := range removed {
				owner := rr.Header().Name
				nameRecords[owner] = slices.DeleteFunc(slices.Clone(nameRecords[owner]), func(there dns.RR) bool { return dns.IsDuplicate(there, rr) })
			}
			for _, rr := range added {
				owner := rr.Header().Name
				nameRecords[owner] = append(slices.Clone(nameRecords[owner]), rr)
			}
		}})
	}
	removed := slices.Clone(plan.Removed)
	take := func(owner string) []dns.RR {
		taken := []dns.RR{}
		removed = slices.DeleteFunc(removed, func(rr dns.RR) bool {
			if rr.Header().Name == owner {
				taken = append(taken, rr)
				return true
			}
			return false
		})
		return taken
	}
	// one step for each RRset, so a name never answers with half of one
	for i := 0; i < len(plan.Added); {
		header := plan.Added[i].Header()
		end := i + 1
		for end < len(plan.Added) && plan.Added[end].Header().Name == header.Name && plan.Added[end].Header().Rrtype == header.Rrtype {
			end += 1
		}
		schedule(take(header.Name), plan.Added[i:end])
		i = end
	}
	if 0 < len(removed) {
		schedule(removed, nil)
	}
	zone.settle(now)
}

// Parses a value as the host's form does.
func (self *FakeDnsHost) record(owner string, rrtype uint16, value string) (dns.RR, error) {
	ttl := uint32(self.settings.RecordTtl / time.Second)
	if rrtype == dns.TypeTXT {
		text := strings.Trim(value, `"`)
		txt := &dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: rrtype, Class: dns.ClassINET, Ttl: ttl}}
		for self.settings.TxtStringByteCount < len(text) {
			txt.Txt = append(txt.Txt, text[:self.settings.TxtStringByteCount])
			text = text[self.settings.TxtStringByteCount:]
		}
		txt.Txt = append(txt.Txt, text)
		return txt, nil
	}
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", owner, ttl, dns.TypeToString[rrtype], value))
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s %q: %w", ErrFakeDnsHostRecord, owner, dns.TypeToString[rrtype], value, err)
	}
	if rr == nil {
		return nil, fmt.Errorf("%w: %s %s %q", ErrFakeDnsHostRecord, owner, dns.TypeToString[rrtype], value)
	}
	return rr, nil
}

// A record as the host shows it: "owner type value", a TXT's strings joined.
func fakeDnsRecordText(rr dns.RR) string {
	header := rr.Header()
	value := strings.TrimSpace(strings.TrimPrefix(rr.String(), header.String()))
	if txt, ok := rr.(*dns.TXT); ok {
		value = strings.Join(txt.Txt, "")
	}
	return header.Name + " " + dns.TypeToString[header.Rrtype] + " " + value
}

// owner as an absolute name: "@" the domain, a trailing dot or the domain's own suffix absolute, else under it.
func fakeDnsOwner(owner string, domain string) string {
	if owner == "" || owner == "@" {
		return domain
	}
	absolute := dns.CanonicalName(owner)
	if strings.HasSuffix(owner, ".") || dns.IsSubDomain(domain, absolute) {
		return absolute
	}
	return fakeDnsUnder(strings.TrimSuffix(absolute, "."), domain)
}

// label's name under origin, the root included.
func fakeDnsUnder(label string, origin string) string {
	if origin == "." {
		return label + "."
	}
	return label + "." + origin
}

// The A or AAAA record of an address, whichever its family needs.
func fakeDnsAddressRecord(name string, address netip.Addr, ttl uint32) dns.RR {
	header := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: ttl}
	if address.Unmap().Is4() {
		header.Rrtype = dns.TypeA
		return &dns.A{Hdr: header, A: address.Unmap().AsSlice()}
	}
	header.Rrtype = dns.TypeAAAA
	return &dns.AAAA{Hdr: header, AAAA: address.AsSlice()}
}

// A name nothing can guess, for a host's own secrets.
func fakeDnsHostSecret(prefix string) string {
	return prefix + "-" + strings.ToLower(rand.Text())
}
