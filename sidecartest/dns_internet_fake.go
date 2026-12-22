//go:build !sidecar_http

// The DNS around URnetwork in one piece, as the MAILDNS cases and TIER-22 meet it (INTEGRATION.md section
// 10.8 item 13): a registry signing the root and the zones above the customers', DNS hosts with and without
// Domain Connect, validating resolvers that start from the registry's root key, and a relay before each of
// URnetwork's own name servers. Everything stands on one FakeDnsNetwork, so the product's dials, the
// resolvers' questions and the test's own reads all meet the same servers, faults and logs.

package sidecartest

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/miekg/dns"
)

// No host, resolver or relay has the name asked for.
var ErrFakeDnsInternetUnknown = errors.New("sidecartest: the fake internet has none of that name")

// One of URnetwork's name servers: the addresses its glue gives, and the real server behind it.
type FakeDnsInternetServer struct {
	Name      string
	Addresses []netip.Addr
	Authority FakeDnsAuthority
}

// The zones, hosts, name servers and resolvers of one internet. Start from DefaultFakeDnsInternetSettings.
type FakeDnsInternetSettings struct {
	// nil is real time
	Clock Clock

	// The registry's zones, the root first and each above the next, all signed. A zone with a key here is
	// signed with it, for a world whose devices already trust one.
	RegistryZones    []string
	RegistryZoneKeys map[string]*FakeDnsZoneKey
	RegistryServer   FakeDnsHostServer
	// How long the registry's records, delegations included, may be kept.
	RegistryTtl time.Duration

	// Each DNS host customers use. Its Clock and Network are set here.
	Hosts []*FakeDnsHostSettings
	// Each validating resolver, by name. The first two are the ones URnetwork's own check asks.
	ResolverNames []string

	// URnetwork's zone, its servers and its KSK's DS, which the registry delegates to. An empty root
	// leaves it out.
	Root        string
	RootServers []FakeDnsInternetServer
	RootSigners []*dns.DS

	// How long every signature is good for, before and after the answer: wide enough that a device on real
	// time takes the answers of a world whose clock a test moved.
	SignatureLifetime time.Duration
	SignatureBackdate time.Duration
}

// The registry of ".example", one host with Domain Connect and one without, and three resolvers: the site's,
// the outside host's and a public one. The host with Domain Connect still needs its templates and the
// provider's key.
func DefaultFakeDnsInternetSettings() *FakeDnsInternetSettings {
	connectHost := DefaultFakeDnsHostSettings()
	connectHost.Connect = DefaultFakeDnsHostConnectSettings()
	plainHost := DefaultFakeDnsHostSettings()
	plainHost.Name = "plainhost"
	plainHost.WebHost = "www.plainhost.example"
	plainHost.WebAddress = netip.MustParseAddr("203.0.113.90")
	plainHost.Servers = []FakeDnsHostServer{
		{Name: "ns1.plainhost.example.", Address: netip.MustParseAddr("203.0.113.63")},
		{Name: "ns2.plainhost.example.", Address: netip.MustParseAddr("203.0.113.64")},
	}
	return &FakeDnsInternetSettings{
		RegistryZones:     []string{".", "example."},
		RegistryServer:    FakeDnsHostServer{Name: "ns.registry.example.", Address: netip.MustParseAddr("198.51.100.1")},
		RegistryTtl:       time.Hour,
		Hosts:             []*FakeDnsHostSettings{connectHost, plainHost},
		ResolverNames:     []string{"site", "outside", "public"},
		SignatureLifetime: 400 * 24 * time.Hour,
		SignatureBackdate: 400 * 24 * time.Hour,
	}
}

// The assembled internet. Make one with NewFakeDnsInternet, and Close it.
type FakeDnsInternet struct {
	settings  *FakeDnsInternetSettings
	network   *FakeDnsNetwork
	registry  *FakeDnsHost
	hosts     map[string]*FakeDnsHost
	resolvers map[string]*FakeValidatingResolver
	relays    map[string]*FakeDnsRelay
}

// Starts everything the settings name. After an error nothing is left running.
func NewFakeDnsInternet(settings *FakeDnsInternetSettings) (*FakeDnsInternet, error) {
	self := &FakeDnsInternet{
		settings:  settings,
		network:   NewFakeDnsNetwork(DefaultFakeDnsNetworkSettings()),
		hosts:     map[string]*FakeDnsHost{},
		resolvers: map[string]*FakeValidatingResolver{},
		relays:    map[string]*FakeDnsRelay{},
	}
	if err := self.start(); err != nil {
		self.Close()
		return nil, err
	}
	return self, nil
}

// The registry first, then the hosts, the resolvers that trust its root, and the relays its delegation of Root names.
func (self *FakeDnsInternet) start() error {
	settings := self.settings
	registrySettings := DefaultFakeDnsHostSettings()
	registrySettings.Name = "registry"
	registrySettings.Servers = []FakeDnsHostServer{settings.RegistryServer}
	registrySettings.RecordTtl = settings.RegistryTtl
	var err error
	if self.registry, err = self.newHost(registrySettings); err != nil {
		return err
	}
	for i, zone := range settings.RegistryZones {
		zone = dns.CanonicalName(zone)
		if err := self.registry.AddZone(zone, FakeDnsHostZoneSettings{Signed: true, Key: settings.RegistryZoneKeys[zone]}); err != nil {
			return err
		}
		if 0 < i {
			if err := self.registry.Delegate(zone, self.registry); err != nil {
				return err
			}
		}
	}
	for _, hostSettings := range settings.Hosts {
		if self.hosts[hostSettings.Name], err = self.newHost(hostSettings); err != nil {
			return err
		}
	}
	for _, name := range settings.ResolverNames {
		resolverSettings := DefaultFakeValidatingResolverSettings()
		resolverSettings.Name = name
		resolverSettings.Clock = settings.Clock
		resolverSettings.Network = self.network
		resolverSettings.RootServers = []netip.Addr{settings.RegistryServer.Address}
		resolverSettings.Anchors = []*dns.DNSKEY{self.registry.ZoneKey(".").Dnskey}
		resolver, err := NewFakeValidatingResolver(resolverSettings)
		if err != nil {
			return err
		}
		self.resolvers[name] = resolver
		// the product dials a resolver as it dials any server
		endpoint, err := netip.ParseAddrPort(resolver.Endpoint())
		if err != nil {
			return err
		}
		self.network.Add(endpoint, resolver.Endpoint(), resolver)
	}
	if settings.Root == "" {
		return nil
	}
	servers := []FakeDnsHostServer{}
	for _, server := range settings.RootServers {
		relay, err := NewFakeDnsRelay(&FakeDnsRelaySettings{
			Name: server.Name, Addresses: server.Addresses, Network: self.network, Clock: settings.Clock, Authority: server.Authority,
		})
		if err != nil {
			return err
		}
		self.relays[server.Name] = relay
		for _, address := range server.Addresses {
			servers = append(servers, FakeDnsHostServer{Name: server.Name + "." + dns.CanonicalName(settings.Root), Address: address})
		}
	}
	return self.registry.DelegateTo(settings.Root, servers, settings.RootSigners)
}

// A host on this internet's clock and network, with its signatures' lifetime.
func (self *FakeDnsInternet) newHost(settings *FakeDnsHostSettings) (*FakeDnsHost, error) {
	hostSettings := *settings
	hostSettings.Clock = self.settings.Clock
	hostSettings.Network = self.network
	hostSettings.SignatureLifetime = self.settings.SignatureLifetime
	hostSettings.SignatureBackdate = self.settings.SignatureBackdate
	return NewFakeDnsHost(&hostSettings)
}

// Stops every server. Safe on an internet half made.
func (self *FakeDnsInternet) Close() {
	for _, relay := range self.relays {
		if relay != nil {
			relay.Close()
		}
	}
	for _, resolver := range self.resolvers {
		if resolver != nil {
			resolver.Close()
		}
	}
	for _, host := range self.hosts {
		if host != nil {
			host.Close()
		}
	}
	if self.registry != nil {
		self.registry.Close()
	}
}

// The network everything here stands on, for a dialer or one more server.
func (self *FakeDnsInternet) Network() *FakeDnsNetwork {
	return self.network
}

// The registry: the zones above the customers', their delegations, and any further zone a test adds, such
// as a reverse zone's.
func (self *FakeDnsInternet) Registry() *FakeDnsHost {
	return self.registry
}

// The DNS host of a name in Hosts, or nil.
func (self *FakeDnsInternet) Host(name string) *FakeDnsHost {
	return self.hosts[name]
}

// The resolver of a name in ResolverNames, or nil.
func (self *FakeDnsInternet) Resolver(name string) *FakeValidatingResolver {
	return self.resolvers[name]
}

// What stands before the server of a name in RootServers, or nil.
func (self *FakeDnsInternet) Relay(name string) *FakeDnsRelay {
	return self.relays[name]
}

// Puts a customer's domain at a host and delegates it there: a domain registered, or moved from another
// host, whose old zone stays until the test removes it.
func (self *FakeDnsInternet) AddDomain(domain string, host string, settings FakeDnsHostZoneSettings) error {
	at := self.hosts[host]
	if at == nil {
		return fmt.Errorf("%w: host %s", ErrFakeDnsInternetUnknown, host)
	}
	if err := at.AddZone(domain, settings); err != nil {
		return err
	}
	return self.registry.Delegate(domain, at)
}

// Whether name is a customer's: at or below a zone at one of the DNS hosts, or one a test added to the
// registry beyond RegistryZones. A world that signs the registry's zones itself asks here for the rest.
func (self *FakeDnsInternet) Serves(name string) bool {
	for _, host := range self.hosts {
		if host.zoneOrigin(name) != "" {
			return true
		}
	}
	origin := self.registry.zoneOrigin(name)
	return origin != "" && !slices.ContainsFunc(self.settings.RegistryZones, func(zone string) bool { return dns.CanonicalName(zone) == origin })
}

// The endpoints of the named resolvers, as dns.yml's mail_validators lists them.
func (self *FakeDnsInternet) Endpoints(resolverNames ...string) ([]string, error) {
	endpoints := []string{}
	for _, name := range resolverNames {
		resolver := self.resolvers[name]
		if resolver == nil {
			return nil, fmt.Errorf("%w: resolver %s", ErrFakeDnsInternetUnknown, name)
		}
		endpoints = append(endpoints, resolver.Endpoint())
	}
	return endpoints, nil
}
