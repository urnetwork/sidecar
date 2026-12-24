//go:build !ios_extension && !sidecar_http && !js

// The direct route (oauth_egress_direct.go; DESIGN-COMPUTE §25.8's and §23.7's Path rows, Q-CONN-16, QD-1466): a
// session's names go by DoH from the device to the test DoH server at its TEST-NET address, every answer is held to
// §22.4's checks, and every dial is pinned to a checked address, which the device's own stack, the test's dial, sees as
// a literal. Calls run against oauth_egress_test.go's HTTPS server on a loopback port, the dial bound and the race's
// fallback on sidecartest's fake clock, so nothing sleeps.

package sidecar_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// The device's own stack as a direct route's tests see it: the test DoH server at its TEST-NET address, and every other
// dial recorded and sent to the service server's TLS listener, unless the test refuses or stalls its address.
type testServiceDirectStack struct {
	doh    *testEgressDoh
	server *testServiceServer

	stateLock sync.Mutex
	// every dial but the resolver's, by address
	dials []string
	// addresses whose dial fails at once, and those whose dial waits for its context to end
	refused map[string]bool
	stalled map[string]bool
	// stalled dials that have ended
	stallEndedCount int
	// each dial's address as it starts
	started chan string
}

func newTestServiceDirectStack(t *testing.T, server *testServiceServer) *testServiceDirectStack {
	t.Helper()
	return &testServiceDirectStack{
		doh:     newTestEgressDoh(t),
		server:  server,
		refused: map[string]bool{},
		stalled: map[string]bool{},
		started: make(chan string, 16),
	}
}

func (self *testServiceDirectStack) dial(ctx context.Context, network string, address string) (net.Conn, error) {
	if address == net.JoinHostPort(testEgressDohAddr.String(), "443") {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", self.doh.server.Listener.Addr().String())
	}
	refused, stalled := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dials = append(self.dials, address)
		return self.refused[address], self.stalled[address]
	}()
	self.started <- address
	switch {
	case refused:
		return nil, errors.New("planted: the address refused the connection")
	case stalled:
		<-ctx.Done()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.stallEndedCount += 1
		}()
		return nil, ctx.Err()
	}
	return self.server.tlsPipe.dial(ctx)
}

// Every dial but the resolver's so far.
func (self *testServiceDirectStack) dialed() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

func (self *testServiceDirectStack) refuse(address string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused[address] = true
}

func (self *testServiceDirectStack) stall(address string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stalled[address] = true
}

func (self *testServiceDirectStack) stallsEnded() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stallEndedCount
}

// Waits for the next dial to start, or the guard to end.
func (self *testServiceDirectStack) awaitStart(t *testing.T, guard context.Context) string {
	t.Helper()
	select {
	case address := <-self.started:
		return address
	case <-guard.Done():
		t.Fatal("no dial started")
		return ""
	}
}

// The resolvers a direct route asks in these tests: the test DoH server alone, by its TEST-NET address.
func (self *testServiceDirectStack) resolverSettings() *connect.DnsResolverSettings {
	settings := connect.DefaultDnsResolverSettings()
	settings.RemoteDohUrlsIpv4 = []string{"https://" + testEgressDohAddr.String() + "/dns-query"}
	settings.RemoteDohUrlsIpv6 = nil
	settings.TlsConfig = &tls.Config{RootCAs: self.doh.pool}
	return settings
}

// A direct route over the stack, on clock, its network's addresses network's.
func (self *testServiceDirectStack) direct(t *testing.T, ctx context.Context, clock sidecar.Clock, network sidecar.SidecarEgressNetwork, settings *sidecar.ServiceEgressSettings) *sidecar.ServiceEgressDirect {
	t.Helper()
	fetchSettings := sidecar.DefaultFetchSettings()
	// a session past the bound is refused at once
	fetchSettings.DeviceLimit = &sidecar.DeviceLimitSettings{}
	direct, err := sidecar.NewServiceEgressDirect(&sidecar.ServiceEgressDirectArgs{
		Ctx:                 ctx,
		Settings:            settings,
		FetchSettings:       fetchSettings,
		Network:             network,
		DnsResolverSettings: self.resolverSettings(),
		DialContext:         self.dial,
		Clock:               clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return direct
}

// A session of direct, closed when the test ends.
func testServiceDirectSession(t *testing.T, direct *sidecar.ServiceEgressDirect) sidecar.ServiceEgressDialSession {
	t.Helper()
	session, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

// The network's route set to direct.
func testServiceDirectPolicy() *sidecar.ComputeRoutePolicy {
	return &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressDirect}
}

// A connection's calls under direct leave from the device: its name asked of the DoH server in both families, its one
// dial pinned to the checked answer as a literal, its token sent to the listed host alone; a redirect comes back to the
// caller with nothing dialed or looked up for its target, and plain http is refused before anything leaves.
func TestServiceEgressDirectLeavesFromTheDevice(t *testing.T) {
	world := newTestServiceWorld(t)
	stack := newTestServiceDirectStack(t, world.server)
	stack.doh.answer(testServiceApiHost, netip.MustParseAddr("192.0.2.10"))
	direct := stack.direct(t, context.Background(), world.clock, &testEgressNetwork{known: true}, nil)
	session, err := world.egress(t, direct, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy: testServiceDirectPolicy(),
		Hosts:  testServiceApiHosts(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.Mode() != sidecar.AclComputeEgressDirect || session.Exit() != nil {
		t.Errorf("mode %s, exit %+v", session.Mode(), session.Exit())
	}
	status, body, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items")
	if err != nil || status != http.StatusOK || body != "ok "+testServiceApiHost {
		t.Fatalf("the call: %d %q %v", status, body, err)
	}
	if dialed := stack.dialed(); !slices.Equal(dialed, []string{"192.0.2.10:443"}) {
		t.Errorf("the device dialed %v, want the checked answer alone", dialed)
	}
	asked := stack.doh.asked(testServiceApiHost)
	if !slices.Contains(asked, "A "+testServiceApiHost) || !slices.Contains(asked, "AAAA "+testServiceApiHost) {
		t.Errorf("the DoH server was asked %v", asked)
	}
	taken := world.server.taken()
	if len(taken) != 1 || taken[0].host != testServiceApiHost || taken[0].authorization != "Bearer test-token-not-a-credential" {
		t.Errorf("the server took %+v", taken)
	}

	// a redirect goes back to the caller, its target neither looked up nor dialed
	world.server.redirect(testServiceApiHost, "https://"+testServiceOtherHost+"/elsewhere")
	request, err := http.NewRequest(http.MethodGet, "https://"+testServiceApiHost+"/v1/moved", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer test-token-not-a-credential")
	response, err := session.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound || sidecar.ServiceRedirectHost(response) != testServiceOtherHost {
		t.Errorf("the redirect answered %d to %q", response.StatusCode, sidecar.ServiceRedirectHost(response))
	}
	if asked := stack.doh.asked(testServiceOtherHost); len(asked) != 0 {
		t.Errorf("the redirect's target was looked up: %v", asked)
	}
	for _, request := range world.server.taken() {
		if request.host == testServiceOtherHost {
			t.Errorf("the redirect was followed")
		}
	}

	// plain http to a public host never leaves
	before := len(stack.dialed())
	if _, _, err := testServiceGet(session, "http://"+testServiceApiHost+"/v1/items"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
		t.Errorf("plain http: %v, want host_refused", err)
	}
	if len(stack.dialed()) != before {
		t.Errorf("plain http dialed")
	}
}

// Every answer a direct session's DoH gives is held to §22.4's checks: a private, loopback, link-local, metadata,
// shared, v4-mapped or routed-subnet answer, alone or beside a public one, refuses the whole answer, and nothing is
// dialed; a name under the network's private suffix is refused before any lookup leaves.
func TestServiceEgressDirectAnswersChecked(t *testing.T) {
	world := newTestServiceWorld(t)
	stack := newTestServiceDirectStack(t, world.server)
	network := &testEgressNetwork{
		known:    true,
		prefixes: []netip.Prefix{netip.MustParsePrefix("100.88.0.0/16"), netip.MustParsePrefix("198.51.100.128/25")},
		suffixes: []string{"home-net.root.example"},
	}
	direct := stack.direct(t, context.Background(), world.clock, network, nil)
	session := testServiceDirectSession(t, direct)
	cases := []struct {
		name  string
		addrs []string
	}{
		{name: "private.service.example", addrs: []string{"10.0.0.5"}},
		{name: "loopback.service.example", addrs: []string{"127.0.0.1"}},
		{name: "link-local.service.example", addrs: []string{"169.254.10.1"}},
		{name: "metadata.service.example", addrs: []string{"169.254.169.254"}},
		{name: "metadata-v6.service.example", addrs: []string{"fd00:ec2::254"}},
		{name: "link-local-v6.service.example", addrs: []string{"fe80::1"}},
		{name: "shared.service.example", addrs: []string{"100.100.100.200"}},
		{name: "mapped.service.example", addrs: []string{"::ffff:127.0.0.1"}},
		{name: "mixed.service.example", addrs: []string{"192.0.2.10", "10.0.0.5"}},
		{name: "routed.service.example", addrs: []string{"198.51.100.130"}},
		{name: "overlay.service.example", addrs: []string{"100.88.0.7"}},
	}
	for _, c := range cases {
		addrs := []netip.Addr{}
		for _, text := range c.addrs {
			addrs = append(addrs, netip.MustParseAddr(text))
		}
		stack.doh.answer(c.name, addrs...)
		answered, err := session.Resolve(context.Background(), c.name)
		if !errors.Is(err, sidecar.ErrServiceEgressAddressRefused) || sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("%s: %v %v, want address_refused", c.name, answered, err)
		}
		if len(stack.doh.asked(c.name)) == 0 {
			t.Errorf("%s: refused without its lookup", c.name)
		}
	}
	stack.doh.answer("public.service.example", netip.MustParseAddr("192.0.2.10"))
	if answered, err := session.Resolve(context.Background(), "public.service.example"); err != nil || !slices.Equal(answered, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) {
		t.Errorf("a public answer: %v %v", answered, err)
	}
	const privateName = "calendar.home-net.root.example"
	stack.doh.answer(privateName, netip.MustParseAddr("192.0.2.11"))
	if _, err := session.Resolve(context.Background(), privateName); !errors.Is(err, sidecar.ErrServiceEgressAddressRefused) || sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNameRefused {
		t.Errorf("a private name: %v, want name_refused", err)
	}
	if asked := stack.doh.asked(privateName); len(asked) != 0 {
		t.Errorf("a private name was looked up: %v", asked)
	}
	if _, err := session.Resolve(context.Background(), "missing.service.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNoSuchHost {
		t.Errorf("a name with no address: %v, want no_such_host", err)
	}

	// through the service egress, a refused answer is the call's address_refused, and nothing is dialed
	stack.doh.answer(testServiceApiHost, netip.MustParseAddr("169.254.169.254"))
	service, err := world.egress(t, direct, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy: testServiceDirectPolicy(),
		Hosts:  testServiceApiHosts(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if _, _, err := testServiceGet(service, "https://"+testServiceApiHost+"/v1/items"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("a call to a metadata answer: %v, want address_refused", err)
	}
	if dialed := stack.dialed(); len(dialed) != 0 {
		t.Errorf("refused answers dialed %v", dialed)
	}
}

// A pinned dial reaches only the checked addresses, each as a literal, on a port §22.4's rule passes, and checks them
// again whatever its caller resolved: an unchecked address or a refused port is refused before any socket. The race
// moves to the next address at once when one fails, after the fallback delay when one stalls, ending the stalled
// attempt before it answers, and answers timeout once the dial bound passes.
func TestServiceEgressDirectDialPinned(t *testing.T) {
	world := newTestServiceWorld(t)
	stack := newTestServiceDirectStack(t, world.server)
	settings := sidecar.DefaultServiceEgressSettings()
	direct := stack.direct(t, context.Background(), world.clock, &testEgressNetwork{known: true}, settings)
	session := testServiceDirectSession(t, direct)
	guard, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	connection, err := session.DialPinned(context.Background(), testServiceApiHost, 443, []netip.Addr{netip.MustParseAddr("192.0.2.10")})
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if dialed := stack.dialed(); !slices.Equal(dialed, []string{"192.0.2.10:443"}) {
		t.Errorf("dialed %v, want the checked address as a literal", dialed)
	}
	<-stack.started

	refusals := []struct {
		name  string
		port  uint16
		addrs []string
		code  sidecar.SidecarEgressCode
	}{
		{name: "a private address", port: 443, addrs: []string{"10.0.0.5"}, code: sidecar.SidecarEgressCodeAddressRefused},
		{name: "a private address beside a public one", port: 443, addrs: []string{"192.0.2.10", "10.0.0.5"}, code: sidecar.SidecarEgressCodeAddressRefused},
		{name: "the metadata address", port: 443, addrs: []string{"169.254.169.254"}, code: sidecar.SidecarEgressCodeAddressRefused},
		{name: "no address", port: 443, addrs: nil, code: sidecar.SidecarEgressCodeAddressRefused},
		{name: "smtp's port", port: 25, addrs: []string{"192.0.2.10"}, code: sidecar.SidecarEgressCodePortRefused},
		{name: "a bad port", port: 6000, addrs: []string{"192.0.2.10"}, code: sidecar.SidecarEgressCodePortRefused},
	}
	for _, c := range refusals {
		addrs := []netip.Addr{}
		for _, text := range c.addrs {
			addrs = append(addrs, netip.MustParseAddr(text))
		}
		if _, err := session.DialPinned(context.Background(), testServiceApiHost, c.port, addrs); !errors.Is(err, sidecar.ErrServiceEgressAddressRefused) || sidecar.SidecarEgressCodeOf(err) != c.code {
			t.Errorf("%s: %v, want %s", c.name, err, c.code)
		}
	}
	if dialed := stack.dialed(); len(dialed) != 1 {
		t.Errorf("a refused dial reached the stack: %v", dialed)
	}

	// one address refusing: the next at once, with no clock moved
	stack.refuse("192.0.2.20:443")
	connection, err = session.DialPinned(context.Background(), testServiceApiHost, 443, []netip.Addr{netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.21")})
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if dialed := stack.dialed()[1:]; !slices.Equal(dialed, []string{"192.0.2.20:443", "192.0.2.21:443"}) {
		t.Errorf("a refusing first address: dialed %v", dialed)
	}
	stack.awaitStart(t, guard)
	stack.awaitStart(t, guard)

	// one address stalling: the next once the fallback delay passes, the stalled attempt ended before the answer
	stack.stall("192.0.2.30:443")
	type answer struct {
		connection net.Conn
		err        error
	}
	answered := make(chan answer, 1)
	go func() {
		connection, err := session.DialPinned(context.Background(), testServiceApiHost, 443, []netip.Addr{netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("192.0.2.31")})
		answered <- answer{connection: connection, err: err}
	}()
	if started := stack.awaitStart(t, guard); started != "192.0.2.30:443" {
		t.Fatalf("the first dial was %s", started)
	}
	// the dial's bound and the fallback
	if err := world.clock.AwaitTimers(guard, 2); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(settings.DirectDialFallbackDelay)
	if started := stack.awaitStart(t, guard); started != "192.0.2.31:443" {
		t.Fatalf("the fallback dialed %s", started)
	}
	result := <-answered
	if result.err != nil {
		t.Fatalf("the race: %v", result.err)
	}
	result.connection.Close()
	if ended := stack.stallsEnded(); ended != 1 {
		t.Errorf("the stalled attempt had not ended when the race answered: %d", ended)
	}

	// every address stalling: timeout once the dial bound passes
	stack.stall("192.0.2.40:443")
	go func() {
		connection, err := session.DialPinned(context.Background(), testServiceApiHost, 443, []netip.Addr{netip.MustParseAddr("192.0.2.40")})
		answered <- answer{connection: connection, err: err}
	}()
	stack.awaitStart(t, guard)
	if err := world.clock.AwaitTimers(guard, 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(settings.DirectDialTimeout)
	if result := <-answered; sidecar.SidecarEgressCodeOf(result.err) != sidecar.SidecarEgressCodeTimeout || errors.Is(result.err, sidecar.ErrServiceEgressAddressRefused) {
		t.Errorf("a stalled dial: %v, want timeout", result.err)
	}
}

// A direct route takes direct alone and names no exit; it refuses every session while the network's addresses or
// private names are unknown, past its session bound until one closes, and once its context ends; a closed session
// looks up and dials nothing; and it is never built over unbounded settings or a resolver only a plain lookup finds.
func TestServiceEgressDirectRefusesWhatItDoesNotTake(t *testing.T) {
	world := newTestServiceWorld(t)
	stack := newTestServiceDirectStack(t, world.server)
	settings := sidecar.DefaultServiceEgressSettings()
	settings.DirectSessionMaxCount, settings.DirectModelSessionMaxCount = 1, 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	network := &testEgressNetwork{known: true}
	direct := stack.direct(t, ctx, world.clock, network, settings)
	clientId := sidecar.NewId()
	for _, args := range []*sidecar.ServiceEgressDialArgs{
		nil,
		{Egress: sidecar.AclComputeEgressAuto},
		{Egress: sidecar.AclComputeEgressExits, Exit: "tag:exit"},
		{Egress: sidecar.AclComputeEgressDirect, ClientId: &clientId},
		{Egress: sidecar.AclComputeEgressDirect, Exit: "tag:exit"},
	} {
		if _, err := direct.Session(context.Background(), args); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
			t.Errorf("%+v: %v, want unavailable", args, err)
		}
	}

	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.known = false
	}()
	if _, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect}); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) || sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNetworkUnknown {
		t.Errorf("the network's addresses unknown: %v", err)
	}
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.known = true
		network.suffixesErr = errors.New("planted: the zone does not read")
	}()
	if _, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect}); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) || sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNetworkUnknown {
		t.Errorf("the network's names unknown: %v", err)
	}
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.suffixesErr = nil
	}()

	// the bound, which neither refusal above held a slot of
	first, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect}); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) || sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeBusy {
		t.Errorf("past the bound: %v", err)
	}
	// a model call has a place of its own, and its end makes room for no other caller's
	model, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect, Model: true})
	if err != nil {
		t.Fatalf("a model call beside every other session in use: %v", err)
	}
	if _, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect, Model: true}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeBusy {
		t.Errorf("a model call past the model calls' bound: %v", err)
	}
	model.Close()
	if _, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeBusy {
		t.Errorf("past the bound, once a model call ended: %v", err)
	}
	first.Close()
	first.Close()
	if _, err := first.Resolve(context.Background(), testServiceApiHost); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
		t.Errorf("a lookup after close: %v", err)
	}
	if _, err := first.DialPinned(context.Background(), testServiceApiHost, 443, []netip.Addr{netip.MustParseAddr("192.0.2.10")}); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
		t.Errorf("a dial after close: %v", err)
	}
	second, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect})
	if err != nil {
		t.Fatalf("a session once the first closed: %v", err)
	}
	if clientId, country := second.Exit(); clientId != (sidecar.Id{}) || country != "" {
		t.Errorf("a direct session names an exit %s %q", clientId, country)
	}

	// the dialer's end ends its sessions and refuses new ones
	cancel()
	if _, err := second.Resolve(context.Background(), testServiceApiHost); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
		t.Errorf("a lookup after the dialer ended: %v", err)
	}
	second.Close()
	if _, err := direct.Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect}); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
		t.Errorf("a session after the dialer ended: %v", err)
	}
	if len(stack.dialed()) != 0 || len(stack.doh.asked(testServiceApiHost)) != 0 {
		t.Errorf("a refused session reached the stack: %v", stack.dialed())
	}

	unbounded := sidecar.DefaultServiceEgressSettings()
	unbounded.DirectResolveTimeout = 0
	byName := stack.resolverSettings()
	byName.RemoteDohUrlsIpv4 = []string{"https://doh.resolver.example/dns-query"}
	plain := stack.resolverSettings()
	plain.RemoteDohUrlsIpv4 = []string{"http://" + testEgressDohAddr.String() + "/dns-query"}
	none := stack.resolverSettings()
	none.RemoteDohUrlsIpv4 = nil
	for _, args := range []*sidecar.ServiceEgressDirectArgs{
		nil,
		{},
		{Network: network, Settings: unbounded},
		{Network: network, DnsResolverSettings: byName},
		{Network: network, DnsResolverSettings: plain},
		{Network: network, DnsResolverSettings: none},
	} {
		if _, err := sidecar.NewServiceEgressDirect(args); err == nil {
			t.Errorf("built over %+v", args)
		}
	}
}
