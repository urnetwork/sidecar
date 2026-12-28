//go:build !ios_extension && !sidecar_http && !js

// The egress's parts on a Sidecar (fetch_egress_connect.go, fetch_egress_sidecar.go; DESIGN-COMPUTE §22.4, QD-1421):
// an auto link's window of one takes no local route and no direct mode, mints only windows api marks as egress windows,
// and a window's resolver has no host path whatever its caller asks, and its transports follow ServiceKeyExchange; the
// Sidecar's network reads its bridge compile and DNS zone, and refuses while either is missing; the Sidecar's
// ServiceEgressDialer, composed with no direct route, refuses direct (oauth_egress_direct_internal_test.go holds the one
// connected services compose, QD-1466).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An auto link runs a fixed window of one, post-quantum Required, direct off, and its local NAT dials nothing; it asks
// for the best available exit less the excluded ones, or the pinned exit alone, and parks no identity.
func TestEgressConnectLinkTakesNoLocalRoute(t *testing.T) {
	settings := sidecarEgressMultiClientSettings(NewNoopLogger())
	if settings.LocalDialContextSettings == nil {
		t.Fatal("no local dial settings")
	}
	if _, err := settings.LocalDialContextSettings.DialContext(context.Background(), "tcp", "192.0.2.10:443"); !errors.Is(err, errSidecarEgressNoLocalRoute) {
		t.Errorf("the local NAT dialed: %v", err)
	}
	if settings.OverrideAllowDirect == nil || *settings.OverrideAllowDirect {
		t.Errorf("direct mode not overridden off")
	}
	profile := settings.DefaultPerformanceProfile
	if profile == nil || profile.AllowDirect || !profile.PostQuantumEncryption || profile.WindowType != connect.WindowTypeQuality ||
		profile.WindowSize.FixedWindowSize != 1 || profile.WindowSize.WindowSizeHardMax != 1 {
		t.Errorf("the profile %+v", profile)
	}
	if err := profile.Validate(); err != nil {
		t.Errorf("the profile does not validate: %v", err)
	}
	if settings.WindowSizeLimit != 1 {
		t.Errorf("a window limit of %d", settings.WindowSizeLimit)
	}
	for _, windowType := range []connect.WindowType{connect.WindowTypeQuality, connect.WindowTypeSpeed} {
		if size := settings.WindowSizes[windowType]; size.WindowSizeMax != 1 || size.WindowSizeHardMax != 1 || size.FixedWindowSize != 1 {
			t.Errorf("window %v may hold more than one client: %+v", windowType, size)
		}
	}
	generator := sidecarEgressGeneratorSettings(nil, DefaultServiceKeyExchangeSettings())
	if generator.ReuseFixedDestinationIdentities || generator.DiscoveryIdentityParkMaxCount != 0 {
		t.Errorf("a generator that parks identities")
	}
	if _, ok := generator.ClientCredentials.(*sidecarEgressCredentials); !ok {
		t.Errorf("the generator mints through %T", generator.ClientCredentials)
	}
	if specs := sidecarEgressProviderSpecs(&SidecarEgressLinkArgs{Exclude: []Id{NewId()}}); len(specs) != 1 || !specs[0].BestAvailable || specs[0].ClientId != nil {
		t.Errorf("a choosing link's specs: %+v", specs[0])
	}
	pinned := NewId()
	if specs := sidecarEgressProviderSpecs(&SidecarEgressLinkArgs{ClientId: &pinned}); len(specs) != 1 || specs[0].BestAvailable || specs[0].ClientId == nil || Id(*specs[0].ClientId) != pinned {
		t.Errorf("a pinned link's specs: %+v", specs[0])
	}
}

// A search leaves out the sidecar's own client, whatever else it is told to; a pinned exit is searched for by nobody.
func TestEgressLinkSearchLeavesOutItsOwnClient(t *testing.T) {
	own, other, pinned := connect.NewId(), NewId(), NewId()
	for name, test := range map[string]struct {
		args *SidecarEgressLinkArgs
		want []connect.Id
	}{
		"no args":            {args: nil, want: []connect.Id{own}},
		"the best exit":      {args: &SidecarEgressLinkArgs{}, want: []connect.Id{own}},
		"another exit":       {args: &SidecarEgressLinkArgs{Exclude: []Id{other}}, want: []connect.Id{own, connect.Id(other)}},
		"a country's":        {args: &SidecarEgressLinkArgs{Country: "de", Exclude: []Id{other}}, want: []connect.Id{own, connect.Id(other)}},
		"a pinned exit":      {args: &SidecarEgressLinkArgs{ClientId: &pinned}, want: []connect.Id{}},
		"pinned and another": {args: &SidecarEgressLinkArgs{ClientId: &pinned, Exclude: []Id{other}}, want: []connect.Id{}},
	} {
		if excludes := sidecarEgressExcludes(test.args, own); !slices.Equal(excludes, test.want) {
			t.Errorf("%s: the search leaves out %v, not %v", name, excludes, test.want)
		}
	}
}

// A link searches for its exit without the sidecar's token, which api refuses on every provider route. Api's refusal of a
// search is its answer.
func TestEgressLinkSearchCarriesNoToken(t *testing.T) {
	exit := connect.NewId()
	status := http.StatusOK
	transport := &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		args := &connect.FindProviders2Args{}
		if err := json.Unmarshal(body, args); err != nil || request.Method != http.MethodPost || request.URL.Path != "/network/find-providers2" || args.Count != 3 {
			t.Errorf("the search sends %s %s %s: %v", request.Method, request.URL, body, err)
		}
		if authorization := request.Header.Values("Authorization"); len(authorization) != 0 {
			t.Errorf("the search carries %d tokens", len(authorization))
		}
		return syntheticResponse(request, status, `{"providers":[{"client_id":"`+exit.String()+`"}]}`, nil), nil
	}}
	settings := sidecarEgressGeneratorSettings(newTestSidecarApi(t, transport), DefaultServiceKeyExchangeSettings())
	if _, ok := settings.ClientCredentials.(*sidecarEgressCredentials); !ok {
		t.Errorf("a link mints through %T", settings.ClientCredentials)
	}
	search := func() (*connect.FindProviders2Result, error) {
		return settings.ProviderDiscovery.FindProviders2(t.Context(), testByJwt, &connect.FindProviders2Args{Count: 3})
	}
	if found, err := search(); err != nil || len(found.Providers) != 1 || found.Providers[0].ClientId != exit {
		t.Fatalf("the search finds %+v: %v", found, err)
	}
	status = http.StatusBadRequest
	refusal := (*SidecarApiError)(nil)
	if _, err := search(); !errors.As(err, &refusal) || refusal.Status != status || transport.requestCount() != 2 {
		t.Fatalf("a refused search answers %v after %d requests", err, transport.requestCount())
	}
}

// A window's transports follow the Sidecar's ServiceKeyExchange as its strategy's dials do (service_tls_connect.go):
// connect's own by default, with no generator, and connect's own held to §6.9's rule in post-quantum mode, each window
// on the generator's shared budget.
func TestEgressWindowTransportsFollowTheServiceKeyExchange(t *testing.T) {
	if generator := sidecarEgressGeneratorSettings(nil, DefaultServiceKeyExchangeSettings()); generator.PlatformTransportSettingsGenerator != nil {
		t.Error("by default a window's transports are not connect's own")
	}
	generator := sidecarEgressGeneratorSettings(nil, platformTlsTestServiceKeyExchange(ServicePlatformTransportsPostQuantum))
	if generator.PlatformTransportSettingsGenerator == nil {
		t.Fatal("in post-quantum mode a window's transports are connect's own")
	}
	transportSettings := generator.PlatformTransportSettingsGenerator()
	if !platformTlsTestHeldToTheRule(transportSettings.QuicTlsConfig) || transportSettings.PlatformTransportBudget != nil {
		t.Errorf("a window's transport settings: TLS %+v, budget %v", transportSettings.QuicTlsConfig, transportSettings.PlatformTransportBudget)
	}
}

// Whatever its caller's resolver settings enable, a window's DoH asks only the remote DoH servers through the window:
// no local DoH server, no plain resolver of the host or the remote, no bootstrap names, no regional servers.
func TestEgressWindowResolverHasNoHostPath(t *testing.T) {
	wide := connect.DefaultDnsResolverSettings()
	wide.EnableLocalDoh = true
	wide.EnableLocalDns = true
	wide.EnableRemoteDns = true
	wide.LocalDohUrlsIpv4 = []string{"https://192.0.2.1/dns-query"}
	tunSettings := connect.DefaultTunSettings()
	dohSettings := connect.DefaultDohSettings()
	dohSettings.BootstrapPlainDnsDomains = []string{"platform.example"}
	dohSettings.RegionalRemoteDoh = true
	dohSettings.IngressCountryCode = "zz"
	tunSettings.DohSettings = dohSettings
	egress, err := NewSidecarEgress(&SidecarEgressArgs{
		Links:               testEgressNoLinks{},
		Network:             testEgressNoNetwork{},
		DnsResolverSettings: wide,
		TunSettings:         tunSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	resolver := egress.windowResolverSettings()
	if !resolver.EnableRemoteDoh || resolver.EnableLocalDoh || resolver.EnableLocalDns || resolver.EnableRemoteDns ||
		resolver.LocalDohUrlsIpv4 != nil || resolver.LocalDnsIpv4 != nil || resolver.LocalDnsIpv6 != nil {
		t.Errorf("the window's resolver %+v", resolver)
	}
	if len(resolver.RemoteDohUrlsIpv4) == 0 {
		t.Errorf("no remote DoH server")
	}
	windowDoh := egress.windowTunSettings().DohSettings
	if windowDoh == nil || windowDoh.BootstrapPlainDnsDomains != nil || windowDoh.RegionalRemoteDoh || windowDoh.IngressCountryCode != "" ||
		windowDoh.DnsResolverSettings.EnableLocalDns || windowDoh.DnsResolverSettings.EnableLocalDoh {
		t.Errorf("the window's DoH settings %+v", windowDoh)
	}
	// the caller's settings are left as they were
	if !wide.EnableLocalDns || !dohSettings.RegionalRemoteDoh {
		t.Errorf("the caller's settings were changed")
	}
}

// An egress window is minted with no no-egress claim and the egress mark, and only an answer confirming
// admin_refused, strict_exp and the mark, with no no-egress claim, is kept (QD-1421).
func TestEgressCredentialsRequireTheMark(t *testing.T) {
	sourceClientId := connect.Id(NewId())
	for _, c := range []struct {
		reply string
		kept  bool
	}{
		{reply: `{"by_client_jwt":"synthetic-window-jwt","admin_refused":true,"strict_exp":true,"egress_window":true}`, kept: true},
		{reply: `{"by_client_jwt":"synthetic-window-jwt","admin_refused":true,"strict_exp":true}`, kept: false},
		{reply: `{"by_client_jwt":"synthetic-window-jwt","admin_refused":true,"strict_exp":true,"egress_window":true,"declares_no_egress":true}`, kept: false},
		{reply: `{"by_client_jwt":"synthetic-window-jwt","strict_exp":true,"egress_window":true}`, kept: false},
	} {
		transport := answerWith(200, c.reply)
		api := newTestSidecarApi(t, transport)
		installTestDpopSigner(t, api)
		credentials := &sidecarEgressCredentials{api: api}
		result, err := credentials.AuthNetworkClient(context.Background(), &connect.AuthNetworkClientArgs{
			SourceClientId: &sourceClientId,
			Description:    sidecarEgressDeviceDescription,
			DeviceSpec:     sidecarEgressDeviceSpec,
		})
		if c.kept != (err == nil) {
			t.Errorf("%s: %v", c.reply, err)
		}
		if c.kept && (result == nil || result.ByClientJwt != "synthetic-window-jwt") {
			t.Errorf("%s: %+v", c.reply, result)
		}
		_, body := transport.onlyRequest(t)
		sent := map[string]any{}
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Fatal(err)
		}
		if sent["egress_window"] != true || sent["declares_no_egress"] != false || sent["source_client_id"] != Id(sourceClientId).String() {
			t.Errorf("the mint sent %s", body)
		}
	}
	// an egress window is never a no-egress or forwarding client
	api := newTestSidecarApi(t, answerWith(200, `{}`))
	installTestDpopSigner(t, api)
	for _, args := range []*SidecarAuthClientArgs{{EgressWindow: true, DeclaresNoEgress: true}, {EgressWindow: true, ForwardOnly: true}} {
		if _, err := api.AuthClient(context.Background(), args); !errors.Is(err, ErrSidecarApiArgs) {
			t.Errorf("%+v: %v", args, err)
		}
	}
}

// The Sidecar's parts: the egress and its exit dialer from the component; an auto link refused with no client
// generation; the network unknown with no bridge compile; a compile's block, draining block and link entries read as
// the network's prefixes; a zone's apex, alias and retiring aliases as its private suffixes; and the Sidecar's
// ServiceEgressDialer, composed with no direct route, refusing direct, and any session where the egress opens no window.
func TestEgressSidecarParts(t *testing.T) {
	sidecar := testComputeSidecar()
	if _, err := sidecar.SidecarEgress(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Errorf("before the components: %v", err)
	}
	sidecar.compute.Store(newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchComponentName, newFetchComponent, closeFetchComponent),
	}))
	egress, err := sidecar.SidecarEgress()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egress.Session(context.Background(), &SidecarEgressSessionArgs{}); SidecarEgressCodeOf(err) != SidecarEgressCodeNetworkUnknown {
		t.Errorf("a session with no bridge compile: %v", err)
	}
	links := &sidecarEgressConnectLinks{sidecar: sidecar, log: NewNoopLogger()}
	if _, err := links.OpenLink(context.Background(), &SidecarEgressLinkArgs{}, nil); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
		t.Errorf("a link with no client generation: %v", err)
	}
	network := &sidecarEgressSidecarNetwork{sidecar: sidecar}
	if _, err := network.Prefixes(context.Background()); err == nil {
		t.Errorf("prefixes known with no bridge compile and no config follower")
	}
	if _, err := network.PrivateSuffixes(context.Background()); err == nil {
		t.Errorf("private suffixes with no network")
	}
	dialer := &testEgressRecordingExitDialer{}
	remove, err := sidecar.InstallSidecarEgressExitDialer(dialer)
	if err != nil {
		t.Fatal(err)
	}
	component, _ := sidecarComputeComponent[fetchComponent](sidecar, fetchComponentName)
	if component.exitDialer.installed() != dialer {
		t.Errorf("the installed dialer is not the host's")
	}
	remove()
	if component.exitDialer.installed() != nil {
		t.Errorf("the dialer stayed installed")
	}

	rules := &bridge.BridgeRules{
		Block:         &bridge.BridgeIpv4Prefix{Address: 100<<24 | 88<<16, Length: 16},
		PreviousBlock: &bridge.BridgeIpv4Prefix{Address: 100<<24 | 89<<16, Length: 16},
		Entries: []*bridge.BridgeRuleEntry{
			{Prefix: &bridge.BridgeIpv4Prefix{Address: 192<<24 | 168<<16 | 50<<8, Length: 24}, Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK},
			{Prefix: &bridge.BridgeIpv4Prefix{Address: 198<<24 | 51<<16 | 100<<8 | 128, Length: 25}, Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK},
			{Prefix: &bridge.BridgeIpv4Prefix{Address: 203<<24 | 113<<8 | 9, Length: 32}, Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_CARVED},
		},
	}
	encoded, err := proto.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	prefixes, known := sidecarEgressBridgePrefixes(&bridge.BridgeState{Rules: encoded})
	want := []netip.Prefix{
		netip.MustParsePrefix("100.88.0.0/16"), netip.MustParsePrefix("100.89.0.0/16"),
		netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("198.51.100.128/25"),
	}
	if !known || !slices.Equal(prefixes, want) {
		t.Errorf("the compile's prefixes %v, %t", prefixes, known)
	}
	if _, known := sidecarEgressBridgePrefixes(&bridge.BridgeState{Rules: []byte{0xff}}); known {
		t.Errorf("rules that do not read were known")
	}
	malformed, _ := proto.Marshal(&bridge.BridgeRules{Block: &bridge.BridgeIpv4Prefix{Address: 100<<24 | 88<<16 | 1, Length: 16}})
	if _, known := sidecarEgressBridgePrefixes(&bridge.BridgeState{Rules: malformed}); known {
		t.Errorf("a block with bits past its length was known")
	}
	suffixes := sidecarEgressZoneSuffixes(&DnsZone{
		Root: "root.example", Label: "home-net", Alias: "Alias-Zone",
		RetiringAliases: []NetworkLabelRetiringAlias{{Alias: "old-zone"}, {Alias: "home-net"}},
	})
	if !slices.Equal(suffixes, []string{"home-net.root.example", "alias-zone.root.example", "old-zone.root.example"}) {
		t.Errorf("the zone's suffixes %v", suffixes)
	}
	if suffixes := sidecarEgressZoneSuffixes(&DnsZone{Root: "root.example"}); len(suffixes) != 0 {
		t.Errorf("a zone with no label: %v", suffixes)
	}

	service := &sidecarServiceEgressDialer{sidecar: sidecar}
	if _, err := service.Session(context.Background(), &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("direct: %v", err)
	}
	if _, err := service.Session(context.Background(), &ServiceEgressDialArgs{Egress: AclComputeEgressAuto}); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("auto with no window: %v", err)
	}
	unbuilt := &sidecarServiceEgressDialer{sidecar: testComputeSidecar()}
	if _, err := unbuilt.Session(context.Background(), &ServiceEgressDialArgs{Egress: AclComputeEgressAuto}); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("auto with no component: %v", err)
	}
	search := &webSearchEgressDialer{sidecar: sidecar}
	if _, err := search.Session(context.Background(), &WebSearchSessionArgs{Egress: AclComputeEgressAuto}); !errors.Is(err, ErrWebSearchNoEgress) {
		t.Errorf("a search with no window: %v", err)
	}
	closeFetchComponent(component)
}

// What a lookup's refusal tells CONN's seam of the exit: silent, or answered with no address. The others keep their names,
// and the egress's own code stays readable beneath each.
func TestServiceEgressLookupErrors(t *testing.T) {
	for _, c := range []struct {
		code  SidecarEgressCode
		cause error
		want  error
	}{
		{code: SidecarEgressCodeTimeout, cause: ErrSidecarEgressExitSilent, want: ErrServiceEgressExitSilent},
		{code: SidecarEgressCodeUnreachable, cause: ErrSidecarEgressExitSilent, want: ErrServiceEgressExitSilent},
		{code: SidecarEgressCodeTimeout, want: ErrServiceEgressUnresolved},
		{code: SidecarEgressCodeUnreachable, want: ErrServiceEgressUnresolved},
		{code: SidecarEgressCodeNoSuchHost, want: ErrServiceEgressUnresolved},
		{code: SidecarEgressCodeAddressRefused, want: ErrServiceEgressAddressRefused},
		{code: SidecarEgressCodeUnavailable, want: ErrServiceEgressUnavailable},
	} {
		err := sidecarServiceEgressLookupError(sidecarEgressRefusal(c.code, c.cause, "planted"))
		if !errors.Is(err, c.want) || SidecarEgressCodeOf(err) != c.code || serviceExitAnswered(err) != (c.want == ErrServiceEgressUnresolved || c.want == ErrServiceEgressAddressRefused) {
			t.Errorf("%s with %v: %v", c.code, c.cause, err)
		}
	}
}

// Links that open nothing.
type testEgressNoLinks struct{}

func (self testEgressNoLinks) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	return nil, errors.New("no link")
}

// A network known as empty.
type testEgressNoNetwork struct{}

func (self testEgressNoNetwork) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	return nil, nil
}

func (self testEgressNoNetwork) PrivateSuffixes(ctx context.Context) ([]string, error) {
	return nil, nil
}

// An exit dialer that opens nothing.
type testEgressRecordingExitDialer struct{}

func (self *testEgressRecordingExitDialer) ExitAddresses(ctx context.Context, link SidecarEgressLink) ([]netip.Addr, bool) {
	return nil, false
}

func (self *testEgressRecordingExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	return nil, errors.New("no exit")
}

// Where no bridge compile holds the network's addresses, the config's bridge ledger at the follower's state gives them:
// every route's prefixes the device can open; a route it cannot open yet leaves them unknown, and so does a base whose
// head it cannot read.
func TestEgressLedgerPrefixes(t *testing.T) {
	net, member, devices := newTestBridgePolicyNet(t)
	laptop := devices[0]
	_, route := net.approvedRoute(laptop, member, "egress routed", testBridgePrefix(198, 51, 100, 128, 25), net.timeMs+testBridgeDayMs)
	net.mustPost(laptop, bridge.SignedType_SIGNED_BRIDGE_ROUTE, route)
	state := net.log.State()
	heads := &testEgressConfigHeads{net: net}
	prefixes, err := sidecarEgressLedgerPrefixes(context.Background(), state, heads, testConfigSealKeyAt(net.keys...))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(prefixes, netip.MustParsePrefix("198.51.100.128/25")) {
		t.Errorf("the ledger's prefixes %v hold no route", prefixes)
	}
	// with no key the route's body does not open: unknown
	if _, err := sidecarEgressLedgerPrefixes(context.Background(), state, heads, func(generation uint64) *EvsRepoKey { return nil }); err == nil {
		t.Errorf("a route this device cannot open read as known")
	}
	// a base whose head no reader gives: unknown
	if _, err := sidecarEgressLedgerPrefixes(context.Background(), state, nil, testConfigSealKeyAt(net.keys...)); err == nil {
		t.Errorf("a base with no head reader read as known")
	}
	if _, err := sidecarEgressLedgerPrefixes(context.Background(), state, &testEgressConfigHeads{}, testConfigSealKeyAt(net.keys...)); err == nil {
		t.Errorf("a head that does not read read as known")
	}
}

// The ledger net's heads, by version and digest.
type testEgressConfigHeads struct {
	net *testBridgeLedgerNet
}

func (self *testEgressConfigHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if self.net == nil {
		return nil, errors.New("planted: no head")
	}
	head := self.net.heads[configVersion]
	if head == nil || !bytes.Equal(configHeadSha256, testConfigHeadSha256(configVersion)) {
		return nil, errors.New("planted: no head at that version")
	}
	return head, nil
}

// A location is required on the first choice. The same country on subsequent
// requests does not relax a login's already pinned provider.
func TestModelEgressCountryProviderSpec(t *testing.T) {
	locationId, clientId := NewId(), NewId()
	args := &SidecarEgressLinkArgs{Country: "ca"}
	if specs := sidecarEgressProviderSpecs(args); len(specs) != 0 {
		t.Fatalf("no country id: %v", specs)
	}
	args.LocationId = &locationId
	specs := sidecarEgressProviderSpecs(args)
	if len(specs) != 1 || specs[0].BestAvailable || specs[0].LocationId == nil || *specs[0].LocationId != connect.Id(locationId) {
		t.Fatalf("country: %v", specs)
	}
	args.ClientId = &clientId
	specs = sidecarEgressProviderSpecs(args)
	if len(specs) != 1 || specs[0].BestAvailable || specs[0].LocationId != nil || specs[0].ClientId == nil || *specs[0].ClientId != connect.Id(clientId) {
		t.Fatalf("pin: %v", specs)
	}
}
