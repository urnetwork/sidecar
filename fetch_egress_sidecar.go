//go:build !ios_extension && !sidecar_http

// The sidecar's egress on a Sidecar (DESIGN-COMPUTE §22.4, §3.3; FETCH-M13-01): web fetch's compute component, whose
// SidecarEgress every compute caller that leaves through URnetwork's network takes, each part read at use:
//
//	links     the Sidecar's own auto links, minted under its running client generation (fetch_egress_connect.go)
//	network   the overlay blocks and routed subnets: the Sidecar's newest bridge compile where its bridge runs (the
//	          block in force, the one draining and every link entry of its table), else the config's bridge ledger
//	          opened at its config follower's newest state (the block the head carries in force and its previous, and
//	          every route the ledger holds, a pending one, whose body this device cannot open, leaving them unknown);
//	          and the private suffixes from the network's DNS zone (§12.9's <label>.<root>, its alias and the aliases
//	          still retiring). A Sidecar with neither a compile nor a standing follower (the apps' until CSURF's sdk
//	          host gives a source), or whose zone does not read, knows them not, so every session is refused
//	          egress_network_unknown, closed
//	exits     the host's SidecarEgressExitDialer, which InstallSidecarEgressExitDialer takes (cli/cmd_fetch_egress.go
//	          in the desktop daemon; CSURF's sdk host in the apps): until one is installed, exits is refused
//	          egress_unavailable
//
// It also gives connected services', calendars' and the direct inference path's ServiceEgressDialer (oauth_egress.go)
// over the same egress, which takes auto and exits through it. direct leaves from the device's own address (§25.8,
// §23.7), which this egress never does (§22.4, IC-7), so the dialer takes direct to a route of its caller's beside the
// egress: connected services and calendar links compose CONN's own (oauth_egress_direct.go, QD-1466; on js a stand-in
// that refuses), and a caller that composes none, the direct inference path, has direct refused as
// ErrServiceEgressUnavailable, closed.
//
// The forwarding leg and the page Worker's sidecar_http leg build none of it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The name web fetch registers its component under.
const fetchComponentName = "fetch"

// Registers web fetch's component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(fetchComponentName, newFetchComponent, closeFetchComponent)
}

// Web fetch's parts on one Sidecar.
type fetchComponent struct {
	egress     *SidecarEgress
	exitDialer *sidecarEgressExitDialerHolder
}

// The parts over sidecar's settings, clock and log. Reads nothing of the network: each part reads at use.
func newFetchComponent(sidecar *Sidecar) (*fetchComponent, error) {
	settings := sidecar.settings.Fetch
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	exitDialer := &sidecarEgressExitDialerHolder{}
	egress, err := NewSidecarEgress(&SidecarEgressArgs{
		Ctx:        sidecar.ctx,
		Settings:   settings,
		Links:      &sidecarEgressConnectLinks{sidecar: sidecar, log: sidecar.log},
		Network:    &sidecarEgressSidecarNetwork{sidecar: sidecar},
		ExitDialer: exitDialer.installed,
		Clock:      sidecar.clock,
		Log:        sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	return &fetchComponent{egress: egress, exitDialer: exitDialer}, nil
}

// Ends the egress, and every window with it.
func closeFetchComponent(component *fetchComponent) {
	component.egress.Close()
}

// This Sidecar's egress, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) SidecarEgress() (*SidecarEgress, error) {
	component, err := sidecarComputeComponent[fetchComponent](self, fetchComponentName)
	if err != nil {
		return nil, err
	}
	return component.egress, nil
}

// Installs dialer as this Sidecar's way to the policy's exit under exits (see the file header), replacing any before;
// the answer removes it, if it is still the installed one.
func (self *Sidecar) InstallSidecarEgressExitDialer(dialer SidecarEgressExitDialer) (func(), error) {
	component, err := sidecarComputeComponent[fetchComponent](self, fetchComponentName)
	if err != nil {
		return nil, err
	}
	return component.exitDialer.install(dialer), nil
}

// The exit dialer the host installed, read at each session. Safe for concurrent use.
type sidecarEgressExitDialerHolder struct {
	stateLock sync.Mutex
	dialer    SidecarEgressExitDialer
}

// Installs dialer, replacing any before; the answer removes it, if it is still the installed one.
func (self *sidecarEgressExitDialerHolder) install(dialer SidecarEgressExitDialer) func() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dialer = dialer
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.dialer == dialer {
				self.dialer = nil
			}
		})
	}
}

// The installed dialer, nil for none.
func (self *sidecarEgressExitDialerHolder) installed() SidecarEgressExitDialer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dialer
}

// The network's addresses and names as a Sidecar holds them (the file header's network row). Safe for concurrent use.
type sidecarEgressSidecarNetwork struct {
	sidecar *Sidecar

	stateLock sync.Mutex
	// the ledger's prefixes at the follower's state last read, which a later session at that state takes again
	ledgerState    *ConfigState
	ledgerPrefixes []netip.Prefix
}

// See SidecarEgressNetwork: the newest bridge compile's prefixes, else the config's bridge ledger's.
func (self *sidecarEgressSidecarNetwork) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	if component := self.sidecar.bridgeComponent(); component != nil {
		if compiled := component.Compiled(); compiled != nil && compiled.State != nil {
			prefixes, ok := sidecarEgressBridgePrefixes(compiled.State)
			if !ok {
				return nil, errors.New("the bridge compile's rules do not read")
			}
			return prefixes, nil
		}
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil, errors.New("neither a bridge compile nor a config follower holds the network's addresses")
	}
	client := follower.Client()
	if client == nil {
		return nil, errors.New("the network's config follower does not stand")
	}
	state := client.State()
	if state == nil {
		return nil, errors.New("the network's config holds no state")
	}
	cached := func() []netip.Prefix {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ledgerState == state {
			return slices.Clone(self.ledgerPrefixes)
		}
		return nil
	}()
	if cached != nil {
		return cached, nil
	}
	prefixes, err := sidecarEgressLedgerPrefixes(ctx, state, follower.Heads(), follower.RepoKeyAt)
	if err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ledgerState, self.ledgerPrefixes = state, slices.Clone(prefixes)
	}()
	return prefixes, nil
}

// The prefixes the config's bridge ledger at state holds that the egress refuses: the block the newest base's head
// carries in force and the one it replaces, and every route's prefixes and exposed prefix, in force or withdrawn and
// still kept. A route whose body this device cannot open yet (a pending one) leaves the network's addresses unknown;
// a void one routes nothing. A state whose base names a head that heads cannot read is unknown too.
func sidecarEgressLedgerPrefixes(ctx context.Context, state *ConfigState, heads ConfigHeadReader, repoKeyAt func(generation uint64) *EvsRepoKey) ([]netip.Prefix, error) {
	var head *ConfigHead
	if base := state.Base(); base != nil {
		if heads == nil {
			return nil, errors.New("no head reader for the config's newest base")
		}
		read, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		if err != nil {
			return nil, fmt.Errorf("the config's newest head: %w", err)
		}
		head = read
	}
	rows, err := NewBridgeLedgerHeadRows(head, nil)
	if err != nil {
		return nil, err
	}
	ledger, err := OpenBridgeLedger(rows, &BridgeLedgerReader{State: state, RepoKeyAt: repoKeyAt})
	if err != nil {
		return nil, err
	}
	prefixes := []netip.Prefix{}
	add := func(wire *bridge.BridgeIpv4Prefix) error {
		if wire == nil {
			return nil
		}
		prefix, err := bridgePrefixOf(wire)
		if err != nil {
			return err
		}
		if netipPrefix := prefix.netip(); !slices.Contains(prefixes, netipPrefix) {
			prefixes = append(prefixes, netipPrefix)
		}
		return nil
	}
	if head != nil {
		// a block the head carries that readers refuse is in force nowhere, and every block is private space anyway
		if block, err := readBridgeBlockInForce(head, state); err == nil && block != nil {
			if err := errors.Join(add(block.GetIpv4Prefix()), add(block.GetPreviousPrefix())); err != nil {
				return nil, err
			}
		}
	}
	for _, rule := range ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		switch {
		case rule.Pending:
			return nil, errors.New("a route whose body this device cannot open yet")
		case rule.Void || rule.Route == nil:
			continue
		}
		for _, wire := range rule.Route.GetPrefixes() {
			if err := add(wire); err != nil {
				return nil, err
			}
		}
		if err := add(rule.Route.GetExposedPrefix()); err != nil {
			return nil, err
		}
	}
	return prefixes, nil
}

// The prefixes a compiled state's rules hold that the egress refuses: the block in force, the one draining and every
// prefix its table reaches over a link, the routed subnets and the network's addresses alike. False for rules that do
// not read.
func sidecarEgressBridgePrefixes(state *bridge.BridgeState) ([]netip.Prefix, bool) {
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		return nil, false
	}
	prefixes := []netip.Prefix{}
	add := func(wire *bridge.BridgeIpv4Prefix) bool {
		if wire == nil {
			return true
		}
		prefix, err := bridgePrefixOf(wire)
		if err != nil {
			return false
		}
		if netipPrefix := prefix.netip(); !slices.Contains(prefixes, netipPrefix) {
			prefixes = append(prefixes, netipPrefix)
		}
		return true
	}
	if !add(rules.GetBlock()) || !add(rules.GetPreviousBlock()) {
		return nil, false
	}
	for _, entry := range rules.GetEntries() {
		if entry.GetKind() == bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK && !add(entry.GetPrefix()) {
			return nil, false
		}
	}
	return prefixes, true
}

// A bridge prefix as netip's.
func (self bridgePrefix) netip() netip.Prefix {
	address := netip.AddrFrom4([4]byte{byte(self.address >> 24), byte(self.address >> 16), byte(self.address >> 8), byte(self.address)})
	return netip.PrefixFrom(address, int(self.length))
}

// See SidecarEgressNetwork: the network's DNS zone's apex, its alias zone and the aliases still retiring.
func (self *sidecarEgressSidecarNetwork) PrivateSuffixes(ctx context.Context) ([]string, error) {
	client, err := self.sidecar.Dns()
	if err != nil {
		return nil, err
	}
	zone, err := client.Zone(ctx)
	if err != nil {
		return nil, err
	}
	return sidecarEgressZoneSuffixes(zone), nil
}

// A zone's private suffixes: <label>.<root>, <alias>.<root> and each retiring alias's, lowercase, each once.
func sidecarEgressZoneSuffixes(zone *DnsZone) []string {
	suffixes := []string{}
	add := func(label string) {
		if label == "" || zone.Root == "" {
			return
		}
		suffix := strings.ToLower(strings.TrimSuffix(label+"."+zone.Root, "."))
		if !slices.Contains(suffixes, suffix) {
			suffixes = append(suffixes, suffix)
		}
	}
	add(zone.Label)
	add(zone.Alias)
	for _, retiring := range zone.RetiringAliases {
		add(retiring.Alias)
	}
	return suffixes
}

// FETCH-M13-01's egress as CONN's dialer (the file header): auto and exits through the Sidecar's SidecarEgress, direct
// through the caller's own direct route, refused as unavailable where the caller composed none.
type sidecarServiceEgressDialer struct {
	sidecar *Sidecar
	// For direct alone: connected services' and calendar links' route from the device's own stack (oauth_sidecar.go's
	// composition of oauth_egress_direct.go's); nil for a caller with no direct route, which is refused.
	direct ServiceEgressDialer
}

var _ ServiceEgressDialer = (*sidecarServiceEgressDialer)(nil)

// See ServiceEgressDialer. A pinned exit whose window does not open in time is silent, as CONN's own bound reads it too;
// the device's own country remains a preference. A required model country is enforced. Direct never reaches
// the egress, nor auto or exits the direct route.
func (self *sidecarServiceEgressDialer) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a session without its arguments", ErrServiceEgressUnavailable)
	}
	if args.Egress == AclComputeEgressDirect {
		if self.direct == nil {
			return nil, fmt.Errorf("%w: direct leaves from the device's own address, which this caller has no route for", ErrServiceEgressUnavailable)
		}
		return self.direct.Session(ctx, args)
	}
	egress, err := self.sidecar.SidecarEgress()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrServiceEgressUnavailable, err)
	}
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{
		Egress:   args.Egress,
		Country:  args.RequiredCountry,
		Exit:     args.Exit,
		ClientId: args.ClientId,
		Exclude:  args.Exclude,
		Keep:     args.Keep,
		Model:    args.Model,
	})
	if err != nil {
		if args.ClientId != nil && SidecarEgressCodeOf(err) == SidecarEgressCodeTimeout {
			return nil, fmt.Errorf("%w: %w", ErrServiceEgressExitSilent, err)
		}
		return nil, sidecarServiceEgressError(err)
	}
	return &sidecarServiceEgressDialSession{session: session}, nil
}

// An egress refusal as CONN's seam names it: no window is unavailable, an address refused is refused, and the rest
// stays as it is.
func sidecarServiceEgressError(err error) error {
	switch SidecarEgressCodeOf(err) {
	case SidecarEgressCodeUnavailable, SidecarEgressCodeExitUnknown, SidecarEgressCodeNetworkUnknown, SidecarEgressCodeBusy:
		return fmt.Errorf("%w: %w", ErrServiceEgressUnavailable, err)
	case SidecarEgressCodeAddressRefused, SidecarEgressCodeNameRefused, SidecarEgressCodePortRefused:
		return fmt.Errorf("%w: %w", ErrServiceEgressAddressRefused, err)
	}
	return err
}

// A lookup's refusal as CONN's seam names it, which also says of one that got no address whether the exit was silent or
// answered.
func sidecarServiceEgressLookupError(err error) error {
	switch SidecarEgressCodeOf(err) {
	case SidecarEgressCodeTimeout, SidecarEgressCodeUnreachable, SidecarEgressCodeNoSuchHost:
		if errors.Is(err, ErrSidecarEgressExitSilent) {
			return fmt.Errorf("%w: %w", ErrServiceEgressExitSilent, err)
		}
		return fmt.Errorf("%w: %w", ErrServiceEgressUnresolved, err)
	}
	return sidecarServiceEgressError(err)
}

// One session of the egress as CONN's seam takes it.
type sidecarServiceEgressDialSession struct {
	session *SidecarEgressSession
}

// See ServiceEgressDialSession.
func (self *sidecarServiceEgressDialSession) Exit() (Id, string) {
	return self.session.Exit()
}

// See ServiceEgressDialSession.
func (self *sidecarServiceEgressDialSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := self.session.Resolve(ctx, host)
	if err != nil {
		return nil, sidecarServiceEgressLookupError(err)
	}
	return addrs, nil
}

// See ServiceEgressDialSession.
func (self *sidecarServiceEgressDialSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	connection, err := self.session.DialPinned(ctx, host, port, addrs)
	if err != nil {
		return nil, sidecarServiceEgressError(err)
	}
	return connection, nil
}

// See ServiceEgressDialSession.
func (self *sidecarServiceEgressDialSession) Close() error {
	return self.session.Close()
}

// Whether err is the egress's refusal for want of a window, which callers report as no egress rather than a failure of
// the site.
func sidecarEgressUnavailable(err error) bool {
	switch SidecarEgressCodeOf(err) {
	case SidecarEgressCodeUnavailable, SidecarEgressCodeExitUnknown, SidecarEgressCodeNetworkUnknown, SidecarEgressCodeBusy:
		return true
	}
	return errors.Is(err, ErrComputeComponentUnavailable)
}
