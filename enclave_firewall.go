//go:build !ios_extension && !sidecar_http

// The enclave's host firewall (DESIGN-COMPUTE §11.8, §11.10; R-ENC-4, R-ENC-7, D-ENC-3, D-ENC-4, IC-8; ENC-M14-11): one
// nftables table of the inet family, which `ur enclave boot` installs before anything in the enclave listens, dials or
// starts a container, and the daemon rewrites whole at each change, an egress mode's switch (ENC-M14-12) or a container
// admitted or withdrawn (EnclaveContainerFirewall), each rewrite one nft transaction, so the kernel holds the old table
// or the new one and never half of either.
//
//	input        loopback; replies (ct state established,related) on any interface, so the host interface takes
//	             nothing else; the tun, whose traffic the bridge's own policy already judged; each admitted veth only
//	             from its container's address to the daemon's DNS port at the veth's host address; DHCP's answers and
//	             IPv6's neighbor discovery, which the host interface needs to keep its address. The policy drops the
//	             rest
//	forward      a container's packets only from its own address, never IPv6, never to TCP 25, and only into the tun,
//	             under direct to the host interfaces too, never into another container's veth; replies back to it, and
//	             nothing else for being part of an open connection, so a connection that direct let out ends with
//	             direct. In every mode what a container sends past the tun never goes to an address inside the
//	             provider (enclaveFirewallInsidePrefixes): its metadata service, and with it the launch data and the
//	             machine's own account, is no internet. The interface decides, so the network's own addresses, which go
//	             by the tun, are the bridge's to judge even where they lie in the same ranges. The policy drops the
//	             rest
//	output       loopback; TCP 25 refused on every other interface in every mode, beside the providers' own rule; the
//	             tun; each admitted veth; the daemon's own marked transport, the mark connect puts on every socket of
//	             the daemon's (connect, api, evs, the broker), which ur tun's policy rule keeps off the tun; DHCP's
//	             requests and IPv6's neighbor discovery; and under direct alone everything else but what is inside the
//	             provider, of either family, so no program of the daemon's can be led there for an agent. The marked
//	             transport may go there: the boot reads its launch and the host's resolver there, and the one marked
//	             dial that a caller names an address for checks it first (oauth_egress_direct.go, EgressAddressCheck).
//	             The policy drops the rest, so no process routes around the tun
//	             A container whose network is closed has two rules in front of all of these, which drop what comes from
//	             it and what goes to it, in every mode
//	postrouting  a container's traffic leaving by any interface but its own veth takes that interface's address
//	             (masquerade), so the overlay sees the enclave's own /32 and, under direct, the provider's network the
//	             host's address
//
// DHCP's and neighbor discovery's rules are this file's reading of §11.8's "outbound only the daemon's own marked
// transport": without them the host interface loses its address at its lease's end and the marked transport with it.
// Agents cannot change any of this: their CAP_NET_ADMIN holds only in their container's own namespace (§11.10).
//
// Fail closed. Every rendering is checked before it is applied: an interface name nft cannot take as written, a
// container address that is no IPv4 inside its veth's prefix, or a mark of 0 refuses. An install applies the table,
// reads it back and compares the two, line by line in nft's own listing form (EnclaveFirewallRuleset renders that form);
// one that cannot be applied, read back or compared leaves the firewall failed: every later call refuses, so no
// container starts (the container system asks AdmitContainer first) and `ur enclave boot` starts no role. A rewrite
// that fails first tries to put the closed table back, the plan without direct and without containers, and fails the
// firewall either way.
//
// The table's rendering is data on every leg (TestEnclaveFirewallRuleset holds it to goldens); applying it is the
// enclave leg's (enclave_firewall_linux.go: nft, fed the script on stdin), a test's system elsewhere. An
// EnclaveHostFirewall is safe for concurrent use: its rewrites are serialized, each under its own lock.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// §11.8's egress modes as the enclave's daemon applies them: BridgeEgress's three, which the config names for the
// enclave's tag, and direct, default egress off, which only kind 20's effect sets (ENC-M14-12).
type EnclaveEgressMode string

const (
	// URnetwork's network, the connect client's destination.
	EnclaveEgressAuto EnclaveEgressMode = "auto"
	// An exit of the network, a tag's or a named one.
	EnclaveEgressExits EnclaveEgressMode = "exits"
	// No internet: the overlay alone.
	EnclaveEgressNone EnclaveEgressMode = "none"
	// Default egress off: what the overlay does not carry goes to the internet from the machine's own address, by the
	// provider's network and never to what is inside it (§16.3's kind 20).
	EnclaveEgressDirect EnclaveEgressMode = "direct"
)

// Every mode, in §11.8's order.
var EnclaveEgressModes = []EnclaveEgressMode{EnclaveEgressAuto, EnclaveEgressExits, EnclaveEgressNone, EnclaveEgressDirect}

// The table's name and family, and the ports and types it names: identifiers of nft's and the protocols'.
const (
	enclaveFirewallTableName = "ur_enclave"
	enclaveFirewallFamily    = "inet"
	// SMTP's port, refused outbound in every mode (§11.8).
	enclaveFirewallSmtpPort = 25
	// DHCP's server and client ports.
	enclaveFirewallDhcpServerPort = 67
	enclaveFirewallDhcpClientPort = 68
)

// The interface names nft takes in a rule as this file writes them: letters, digits and . _ -, which need no escape
// inside its quotes.
var enclaveFirewallInterfaceName = &lazyRegexp{expression: `^[A-Za-z0-9][A-Za-z0-9._-]*$`}

// What is no internet, though a provider's network answers there: the special-purpose ranges, link-local with its
// metadata service among them, and Azure's platform address, which is formally a public one. Each sorted as nft lists a
// set, which writes 224.0.0.0/4 and 240.0.0.0/4 as one, and no two of them touch: a set that reads back otherwise fails
// the firewall. IPv6's are the daemon's alone, since a container has no IPv6; they hold the ranges that carry an IPv4
// address inside, NAT64's two and 6to4, by which a gateway could reach the same IPv4 ones.
var (
	enclaveFirewallInsidePrefixes = []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "168.63.129.16", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
	}
	enclaveFirewallInsideIpv6Prefixes = []string{"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8"}
)

var (
	// A plan the firewall cannot render: no tun, an interface name nft cannot take as written, a mark of 0, or a
	// container whose address is no IPv4 inside its veth's prefix. Nothing was applied.
	ErrEnclaveFirewallPlan = errors.New("the enclave firewall's plan is not one it can install")
	// The table could not be applied, read back, or did not read back as rendered: the firewall is failed, and every
	// later call refuses, so no container and no role starts.
	ErrEnclaveFirewallFailed = errors.New("the enclave firewall is not installed")
	// The kernel holds no such table.
	ErrEnclaveFirewallAbsent = errors.New("the kernel holds no enclave firewall table")
	// This build installs no firewall: only the enclave's (linux && ur_enclave) has a system for it.
	ErrEnclaveFirewallUnsupported = errors.New("this build installs no enclave firewall")
)

// The firewall's settings (QD-702).
type EnclaveFirewallSettings struct {
	// The mark on the daemon's own sockets, connect's egress mark, which ur tun's policy rule also keeps off the tun
	// (ur tun's ExitsMark): 0x7572. Nonzero.
	TransportMark uint32
	// nft, in the image (ENC-M14-16).
	NftPath string
	// How long one nft run, an apply or a read back, may take: 30 s.
	CommandTimeout time.Duration
	// The most of nft's own words on a failure an error carries, in bytes: 512.
	CommandOutputMaxByteCount int
	// The longest interface name the kernel takes, IFNAMSIZ less its terminator: 15.
	InterfaceNameMaxByteCount int
	// The most containers the table admits at once: 8, past the agents' and edit containers.
	ContainerMaxCount int
}

// The design's values.
func DefaultEnclaveFirewallSettings() *EnclaveFirewallSettings {
	return &EnclaveFirewallSettings{
		TransportMark:             0x7572,
		NftPath:                   "/usr/sbin/nft",
		CommandTimeout:            30 * time.Second,
		CommandOutputMaxByteCount: 512,
		InterfaceNameMaxByteCount: 15,
		ContainerMaxCount:         8,
	}
}

// What the table is rendered from.
type EnclaveFirewallPlan struct {
	// ur tun's device, by name, which need not exist yet: a rule names an interface by its name.
	TunInterface string
	// The mode the daemon applies: direct opens the host interfaces to the internet, TCP 25 aside; the other three are one
	// table, their difference being ur tun's routes (enclave_egress.go).
	Mode EnclaveEgressMode
	// The containers whose veths the table admits, in admission order.
	Containers []*EnclaveContainerNetwork
}

// A copy, its containers their own.
func (self *EnclaveFirewallPlan) clone() *EnclaveFirewallPlan {
	copied := &EnclaveFirewallPlan{TunInterface: self.TunInterface, Mode: self.Mode}
	for _, network := range self.Containers {
		network := *network
		copied.Containers = append(copied.Containers, &network)
	}
	return copied
}

// The plan's checks: see ErrEnclaveFirewallPlan.
func (self *EnclaveFirewallPlan) check(settings *EnclaveFirewallSettings) error {
	refused := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrEnclaveFirewallPlan, fmt.Sprintf(format, args...))
	}
	interfaceName := func(name string) bool {
		return 0 < len(name) && len(name) <= settings.InterfaceNameMaxByteCount && enclaveFirewallInterfaceName.MatchString(name)
	}
	if settings.TransportMark == 0 {
		return refused("no transport mark")
	}
	if !interfaceName(self.TunInterface) {
		return refused("the tun's name")
	}
	if !slices.Contains(EnclaveEgressModes, self.Mode) {
		return refused("mode %q", self.Mode)
	}
	if settings.ContainerMaxCount < len(self.Containers) {
		return refused("%d containers", len(self.Containers))
	}
	seen := map[string]bool{}
	for _, network := range self.Containers {
		switch {
		case network == nil:
			return refused("no container network")
		case !interfaceName(network.HostInterface) || network.HostInterface == self.TunInterface || network.HostInterface == "lo":
			return refused("a veth's name")
		case seen[network.HostInterface]:
			return refused("a veth admitted twice")
		case !network.HostPrefix.IsValid() || !network.HostPrefix.Addr().Is4():
			return refused("a veth's prefix")
		case !network.ContainerAddress.Is4() || !network.HostPrefix.Masked().Contains(network.ContainerAddress) ||
			network.ContainerAddress == network.HostPrefix.Addr():
			return refused("a container's address")
		case network.DnsPort <= 0 || int(uint16(network.DnsPort)) != network.DnsPort:
			return refused("a DNS port")
		}
		seen[network.HostInterface] = true
	}
	return nil
}

// The table plan renders to, in nft's own listing form, which a read back is compared to (the file header). The
// rendering of a plan is one string whatever renders it.
func EnclaveFirewallRuleset(plan *EnclaveFirewallPlan, settings *EnclaveFirewallSettings) (string, error) {
	if plan == nil || settings == nil {
		return "", fmt.Errorf("%w: no plan", ErrEnclaveFirewallPlan)
	}
	if err := plan.check(settings); err != nil {
		return "", err
	}
	quote := func(name string) string {
		return `"` + name + `"`
	}
	tun := quote(plan.TunInterface)
	mark := fmt.Sprintf("0x%08x", settings.TransportMark)
	inside := "{ " + strings.Join(enclaveFirewallInsidePrefixes, ", ") + " }"
	var out strings.Builder
	line := func(depth int, format string, args ...any) {
		out.WriteString(strings.Repeat("\t", depth))
		fmt.Fprintf(&out, format, args...)
		out.WriteString("\n")
	}
	chain := func(name string, header string, rules func()) {
		line(1, "chain %s {", name)
		line(2, "%s", header)
		rules()
		line(1, "}")
	}

	line(0, "table %s %s {", enclaveFirewallFamily, enclaveFirewallTableName)
	chain("input", "type filter hook input priority filter; policy drop;", func() {
		line(2, `iifname "lo" accept`)
		line(2, "ct state established,related accept")
		line(2, "iifname %s accept", tun)
		for _, network := range plan.Containers {
			veth := quote(network.HostInterface)
			for _, protocol := range []string{"udp", "tcp"} {
				line(2, "iifname %s ip saddr %s ip daddr %s %s dport %d accept", veth, network.ContainerAddress,
					network.HostPrefix.Addr(), protocol, network.DnsPort)
			}
		}
		line(2, "udp sport %d udp dport %d accept", enclaveFirewallDhcpServerPort, enclaveFirewallDhcpClientPort)
		line(2, "icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept")
	})
	out.WriteString("\n")
	chain("forward", "type filter hook forward priority filter; policy drop;", func() {
		for _, network := range plan.Containers {
			veth := quote(network.HostInterface)
			if network.Closed {
				// before every accept, a connection's replies too: nothing passes either way
				line(2, "iifname %s drop", veth)
				line(2, "oifname %s drop", veth)
				continue
			}
			line(2, "iifname %s ip saddr != %s drop", veth, network.ContainerAddress)
			line(2, "iifname %s meta nfproto ipv6 drop", veth)
			line(2, "iifname %s oifname != %s ip daddr %s drop", veth, tun, inside)
		}
		line(2, "tcp dport %d drop", enclaveFirewallSmtpPort)
		for _, network := range plan.Containers {
			if network.Closed {
				continue
			}
			veth := quote(network.HostInterface)
			// the replies alone: what a container sends on a connection of a mode before is judged by this mode
			line(2, "oifname %s ct state established,related accept", veth)
			line(2, "iifname %s oifname %s accept", veth, tun)
			if plan.Mode != EnclaveEgressDirect {
				continue
			}
			// under direct to the host interfaces too, never into another container's veth
			for _, other := range plan.Containers {
				if other != network {
					line(2, "iifname %s oifname %s drop", veth, quote(other.HostInterface))
				}
			}
			line(2, "iifname %s accept", veth)
		}
	})
	out.WriteString("\n")
	chain("output", "type filter hook output priority filter; policy drop;", func() {
		line(2, `oifname "lo" accept`)
		line(2, "tcp dport %d drop", enclaveFirewallSmtpPort)
		line(2, "oifname %s accept", tun)
		for _, network := range plan.Containers {
			line(2, "oifname %s accept", quote(network.HostInterface))
		}
		line(2, "meta mark %s accept", mark)
		line(2, "udp sport %d udp dport %d accept", enclaveFirewallDhcpClientPort, enclaveFirewallDhcpServerPort)
		line(2, "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept")
		if plan.Mode == EnclaveEgressDirect {
			line(2, "ip daddr %s drop", inside)
			line(2, "ip6 daddr { %s } drop", strings.Join(enclaveFirewallInsideIpv6Prefixes, ", "))
			line(2, "accept")
		}
	})
	out.WriteString("\n")
	chain("postrouting", "type nat hook postrouting priority srcnat; policy accept;", func() {
		for _, network := range plan.Containers {
			line(2, "ip saddr %s oifname != %s masquerade", network.HostPrefix.Masked(), quote(network.HostInterface))
		}
	})
	line(0, "}")
	return out.String(), nil
}

// The script one transaction applies: the table created where it is absent, then deleted and made again as rendered,
// so the kernel swaps the whole table at once (nft -f's one transaction).
func enclaveFirewallScript(ruleset string) string {
	table := enclaveFirewallFamily + " " + enclaveFirewallTableName
	return "table " + table + "\ndelete table " + table + "\n" + ruleset
}

// A listing's lines as compared: each trimmed of its indentation, blank lines dropped.
func enclaveFirewallListingLines(listing string) []string {
	lines := []string{}
	for _, line := range strings.Split(listing, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	return lines
}

// What applies and reads the table: nft on the enclave's leg, a test's elsewhere. Safe for concurrent use.
type EnclaveFirewallSystem interface {
	// Applies script, nft's own syntax, as one transaction: all of it or none.
	Apply(ctx context.Context, script string) error
	// The table as the kernel holds it now, in nft's listing form; ErrEnclaveFirewallAbsent where it holds none.
	List(ctx context.Context, family string, table string) (string, error)
}

// The build's system: the enclave's leg sets it (enclave_firewall_linux.go); nil elsewhere.
var enclaveFirewallBuildSystem func(settings *EnclaveFirewallSettings) EnclaveFirewallSystem

// What NewEnclaveHostFirewall takes.
type EnclaveHostFirewallArgs struct {
	// Nil is DefaultEnclaveFirewallSettings.
	Settings *EnclaveFirewallSettings
	// Nil is the build's, and on a build with none every install refuses (ErrEnclaveFirewallUnsupported).
	System EnclaveFirewallSystem
	// Nil is no logging.
	Log Logger
}

// See the file header.
type EnclaveHostFirewall struct {
	settings *EnclaveFirewallSettings
	system   EnclaveFirewallSystem
	log      Logger

	// serializes the rewrites, each a render, an apply and a read back
	rewriteLock sync.Mutex

	stateLock sync.Mutex
	// the plan the kernel holds as read back, nil before the first install
	installed *EnclaveFirewallPlan
	// why the firewall failed, nil while it holds
	failure error
}

var _ EnclaveContainerFirewall = (*EnclaveHostFirewall)(nil)

// A firewall that has installed nothing yet.
func NewEnclaveHostFirewall(args *EnclaveHostFirewallArgs) *EnclaveHostFirewall {
	if args == nil {
		args = &EnclaveHostFirewallArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveFirewallSettings()
	}
	system := args.System
	if system == nil && enclaveFirewallBuildSystem != nil {
		system = enclaveFirewallBuildSystem(settings)
	}
	return &EnclaveHostFirewall{settings: settings, system: system, log: loggerOrDefault(args.Log)}
}

// Installs plan's table, read back and compared before it answers: the first install, at boot, before anything
// listens. An error leaves the firewall failed (the file header).
func (self *EnclaveHostFirewall) Install(ctx context.Context, plan *EnclaveFirewallPlan) error {
	if plan == nil {
		return fmt.Errorf("%w: no plan", ErrEnclaveFirewallPlan)
	}
	return self.rewrite(ctx, func(*EnclaveFirewallPlan) (*EnclaveFirewallPlan, error) {
		return plan.clone(), nil
	})
}

// Switches the table to mode, its containers kept (ENC-M14-12's mode switch). Refused before an install.
func (self *EnclaveHostFirewall) SetMode(ctx context.Context, mode EnclaveEgressMode) error {
	return self.rewrite(ctx, func(installed *EnclaveFirewallPlan) (*EnclaveFirewallPlan, error) {
		if installed == nil {
			return nil, fmt.Errorf("%w: nothing installed to switch", ErrEnclaveFirewallFailed)
		}
		next := installed.clone()
		next.Mode = mode
		return next, nil
	})
}

// Admits a container's veth (EnclaveContainerFirewall): its rules are read back in the kernel before this answers,
// so the container system starts its container only behind them.
func (self *EnclaveHostFirewall) AdmitContainer(ctx context.Context, network *EnclaveContainerNetwork) error {
	if network == nil {
		return fmt.Errorf("%w: no container network", ErrEnclaveFirewallPlan)
	}
	return self.rewrite(ctx, func(installed *EnclaveFirewallPlan) (*EnclaveFirewallPlan, error) {
		if installed == nil {
			return nil, fmt.Errorf("%w: nothing installed to admit a container into", ErrEnclaveFirewallFailed)
		}
		next := installed.clone()
		admitted := *network
		next.Containers = append(next.Containers, &admitted)
		return next, nil
	})
}

// Ends the closed state of an admitted container (EnclaveContainerNetwork.Closed): from here on the mode in force holds
// for it as for any other. Its caller has seen that nothing which started in the closed state still runs. Refused where
// the container isn't admitted; one that is open already stays so.
func (self *EnclaveHostFirewall) OpenContainer(ctx context.Context, network *EnclaveContainerNetwork) error {
	if network == nil {
		return fmt.Errorf("%w: no container network", ErrEnclaveFirewallPlan)
	}
	return self.rewrite(ctx, func(installed *EnclaveFirewallPlan) (*EnclaveFirewallPlan, error) {
		if installed == nil {
			return nil, fmt.Errorf("%w: nothing installed to open a container in", ErrEnclaveFirewallFailed)
		}
		next := installed.clone()
		i := slices.IndexFunc(next.Containers, func(admitted *EnclaveContainerNetwork) bool {
			return admitted.HostInterface == network.HostInterface
		})
		if i < 0 {
			return nil, fmt.Errorf("%w: a container that isn't admitted", ErrEnclaveFirewallPlan)
		}
		next.Containers[i].Closed = false
		return next, nil
	})
}

// Withdraws a container's veth once its container is gone (EnclaveContainerFirewall). One never admitted is no error.
func (self *EnclaveHostFirewall) WithdrawContainer(ctx context.Context, network *EnclaveContainerNetwork) error {
	if network == nil {
		return fmt.Errorf("%w: no container network", ErrEnclaveFirewallPlan)
	}
	return self.rewrite(ctx, func(installed *EnclaveFirewallPlan) (*EnclaveFirewallPlan, error) {
		if installed == nil {
			return nil, fmt.Errorf("%w: nothing installed to withdraw a container from", ErrEnclaveFirewallFailed)
		}
		next := installed.clone()
		next.Containers = slices.DeleteFunc(next.Containers, func(admitted *EnclaveContainerNetwork) bool {
			return admitted.HostInterface == network.HostInterface
		})
		return next, nil
	})
}

// The plan the kernel holds, a copy, and nil with the reason where the firewall failed or installed nothing yet.
func (self *EnclaveHostFirewall) Installed() (*EnclaveFirewallPlan, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.failure != nil:
		return nil, self.failure
	case self.installed == nil:
		return nil, fmt.Errorf("%w: nothing installed yet", ErrEnclaveFirewallFailed)
	}
	return self.installed.clone(), nil
}

// One rewrite: the next plan from the installed one, rendered, applied and read back. A plan that does not render is
// refused with the firewall unchanged; any later failure fails the firewall, after one try at the closed table where a
// table was installed before.
func (self *EnclaveHostFirewall) rewrite(ctx context.Context, next func(installed *EnclaveFirewallPlan) (*EnclaveFirewallPlan, error)) error {
	self.rewriteLock.Lock()
	defer self.rewriteLock.Unlock()
	installed, failure := func() (*EnclaveFirewallPlan, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.installed, self.failure
	}()
	if failure != nil {
		return failure
	}
	plan, err := next(installed)
	if err != nil {
		return err
	}
	ruleset, err := EnclaveFirewallRuleset(plan, self.settings)
	if err != nil {
		return err
	}
	testHookBarrier("enclave.firewall.apply.before", string(plan.Mode))
	err = self.applyAndReadBack(ctx, ruleset)
	testHookBarrier("enclave.firewall.apply.after", string(plan.Mode))
	if err == nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.installed = plan
		}()
		return nil
	}
	if installed != nil {
		// the closed table: no direct, no container. Its caller's end is no reason to leave the table before it in force
		closed := &EnclaveFirewallPlan{TunInterface: installed.TunInterface, Mode: EnclaveEgressNone}
		if closedRuleset, renderErr := EnclaveFirewallRuleset(closed, self.settings); renderErr == nil {
			if closedErr := self.applyAndReadBack(context.WithoutCancel(ctx), closedRuleset); closedErr != nil {
				err = errors.Join(err, fmt.Errorf("the closed table: %w", closedErr))
			}
		}
	}
	failed := fmt.Errorf("%w: %w", ErrEnclaveFirewallFailed, err)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.installed = nil
		self.failure = failed
	}()
	self.log.Errorf("[enclave]the host firewall failed, so nothing more starts: %v", err)
	return failed
}

// Applies ruleset's table and reads it back, each run bounded by CommandTimeout; nil only where the kernel's listing is
// the rendering line for line.
func (self *EnclaveHostFirewall) applyAndReadBack(ctx context.Context, ruleset string) error {
	if self.system == nil {
		return ErrEnclaveFirewallUnsupported
	}
	applyCtx, applyCancel := context.WithTimeout(ctx, self.settings.CommandTimeout)
	defer applyCancel()
	if err := self.system.Apply(applyCtx, enclaveFirewallScript(ruleset)); err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	listCtx, listCancel := context.WithTimeout(ctx, self.settings.CommandTimeout)
	defer listCancel()
	listing, err := self.system.List(listCtx, enclaveFirewallFamily, enclaveFirewallTableName)
	if err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	if !slices.Equal(enclaveFirewallListingLines(listing), enclaveFirewallListingLines(ruleset)) {
		return errors.New("the table read back is not the one rendered")
	}
	return nil
}
