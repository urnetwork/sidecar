package scriptevs

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
)

// The interface's name on a device that has no tunnel of its own to name.
const tunnelName = "ur"

type TunnelSettings struct {
	// How many of a list ifconfig shows before it says how many more there are: 8. With -v it shows them all.
	ListCount int
}

func DefaultTunnelSettings() *TunnelSettings {
	return &TunnelSettings{ListCount: 8}
}

// What ifconfig shows of ur's tunnel: the one interface, up or not, and after what the real one prints a line for each
// thing of ur's that is known, always in one order. Each line begins with its name and has two spaces between its parts,
// as the real ones do. Nil settings are the defaults.
func Interfaces(view *sidecar.TunnelView, settings *TunnelSettings) []*bash.Interface {
	if settings == nil {
		settings = DefaultTunnelSettings()
	}
	made := &bash.Interface{Name: view.Name, IsUp: view.Tunnel == sidecar.TunnelUp, Mtu: view.Mtu}
	if made.Name == "" {
		made.Name = tunnelName
	}
	for _, text := range view.Addresses {
		if address, err := netip.ParseAddr(text); err == nil {
			made.Addresses = append(made.Addresses, netip.PrefixFrom(address, networkBits(address, view.Block, view.PreviousBlock)))
		}
	}
	if carried := view.Carried; carried != nil {
		if address, err := netip.ParseAddr(carried.Ipv6Address); err == nil {
			made.Addresses = append(made.Addresses, netip.PrefixFrom(address, address.BitLen()))
		}
		made.Received, made.Sent = traffic(&carried.Received), traffic(&carried.Sent)
	}
	made.Notes = (&tunnelNotes{view: view, listCount: settings.ListCount}).lines()
	made.AllNotes = (&tunnelNotes{view: view, listCount: -1}).lines()
	return []*bash.Interface{made}
}

// The length of the block that an address is in, and its own for one that is in neither.
func networkBits(address netip.Addr, blocks ...string) int {
	for _, text := range blocks {
		if block, err := netip.ParsePrefix(text); err == nil && block.Contains(address) {
			return block.Bits()
		}
	}
	return address.BitLen()
}

func traffic(counted *sidecar.TunnelTraffic) *bash.Traffic {
	return &bash.Traffic{PacketCount: counted.PacketCount, ByteCount: counted.ByteCount, ErrorCount: counted.ErrorCount, DroppedCount: counted.DroppedCount}
}

// The lines after the real one's.
type tunnelNotes struct {
	view *sidecar.TunnelView
	// How many of a list there are lines for, below 0 for all.
	listCount int
	notes     []string
}

// A line of its name and its parts, the empty ones left out; no line without any.
func (self *tunnelNotes) add(name string, parts ...string) {
	parts = slices.DeleteFunc(parts, func(part string) bool { return part == "" })
	if len(parts) != 0 {
		// a name in it is somebody's words, and stays on its line
		self.notes = append(self.notes, sidecar.HarnessSanitizeLine(name+" "+strings.Join(parts, "  ")))
	}
}

// A line for each of a list's first, and one for how many more there are.
func (self *tunnelNotes) list(name string, count int, parts func(i int) []string) {
	shownCount := count
	if 0 <= self.listCount {
		shownCount = min(count, self.listCount)
	}
	for i := range shownCount {
		self.add(name, parts(i)...)
	}
	if shownCount < count {
		self.add(name, fmt.Sprintf("%d more: ifconfig -v lists them", count-shownCount))
	}
}

func (self *tunnelNotes) lines() []string {
	view := self.view
	self.add("tunnel", self.tunnelWords()...)
	state, meaning := view.State, tunnelStateMeanings[view.State]
	switch {
	case state == "":
		self.add("bridge", "none running here now, so this is all that is known")
	case meaning == "":
		self.add("bridge", state)
	default:
		self.add("bridge", state+": "+meaning)
	}
	self.add("waits", tunnelWaitWords(view.Waits))

	self.add("network", view.Network, view.NetworkId)
	replaces := ""
	if view.PreviousBlock != "" {
		replaces = "replaces " + view.PreviousBlock + untilWords(view.PreviousBlockUntilMs)
	}
	self.add("block", view.Block, replaces)
	self.list("shared", len(view.SharedBlocks), func(i int) []string { return []string{sharedWords(view.SharedBlocks[i])} })
	if view.Block != "" && len(view.Addresses) == 0 {
		self.add("address", "none: a person claims one with ur tun ip auto")
	}
	self.add("ipv6", self.ipv6Words()...)
	self.carriedNames()
	self.carriedRoutes()

	required := ""
	if choice := view.Default; choice != nil {
		egress := "default egress " + onOff(choice.IsEgress || choice.IsEgressRequired)
		switch {
		case choice.IsEgressRequired && !choice.IsEgress:
			egress += ", which the network requires where the person chose off"
		case choice.IsEgressRequired:
			egress += ", which the network requires"
		}
		required = egress + "  route local " + onOff(choice.IsLocal)
	}
	if view.EgressMode != "" {
		self.add("egress", view.EgressMode, required)
	}
	if view.Carried != nil {
		self.add("default", self.defaultWords())
	}

	self.list("device", len(view.Devices), func(i int) []string { return self.deviceWords(view.Devices[i]) })
	self.list("paired", len(view.Paired), func(i int) []string { return self.pairedWords(view.Paired[i]) })
	self.list("forward", len(view.Forwards), func(i int) []string { return self.forwardWords(view.Forwards[i]) })
	self.list("exposed", len(view.Exposed), func(i int) []string { return exposedWords(view.Exposed[i]) })
	if 0 < view.ServiceCount {
		self.add("services", fmt.Sprintf("%d of other devices: ur bridge devices lists them", view.ServiceCount))
	}

	if carried := view.Carried; carried != nil {
		self.add("dropped", droppedWords(&carried.Dropped))
	}
	self.list("alarm", len(view.Alarms), func(i int) []string {
		kind := view.Alarms[i]
		if meaning := tunnelAlarmMeanings[kind]; meaning != "" {
			return []string{kind + ": " + meaning}
		}
		return []string{kind}
	})
	if carried := view.Carried; carried != nil && carried.IsBehind {
		self.add("change", "not applied whole yet, and tried again"+reasonWords(carried.BehindError))
	}
	return self.notes
}

func (self *tunnelNotes) tunnelWords() []string {
	view := self.view
	way := "ur tun"
	if view.IsApp {
		way = "the VPN of the URnetwork app"
	}
	switch view.Tunnel {
	case sidecar.TunnelUp:
		since := ""
		if view.UpSinceMs != 0 {
			since = "since " + timeWords(view.UpSinceMs)
		}
		return []string{"up", since}
	case sidecar.TunnelDown:
		return []string{"down: a person brings it up with " + way}
	case sidecar.TunnelElsewhere:
		return []string{"down here: it carries another network, and a person ends that with ur tun down"}
	case sidecar.TunnelNone:
		if view.IsApp {
			return []string{"none: a browser has none, and this page reaches devices by links of its own"}
		}
		return []string{"none: ur has none on this system"}
	}
	return []string{"unknown: the URnetwork app says whether its VPN is on"}
}

// What each state of the bridge means, by its word in the other tools.
var tunnelStateMeanings = map[string]string{
	"pending":         "the network's rules aren't here yet, and nothing private is reached until they are",
	"legacy":          "this device isn't set up for the network yet, so it has no address there and reaches no device",
	"enforcing_doc":   "the network's rules are in force, with an access list that says who reaches what",
	"enforcing_nodoc": "the network's rules are in force, with no access list, so its devices all reach each other",
}

// What the bridge waits for, by its kinds.
var tunnelWaitMeanings = map[string]struct{ one, more string }{
	"link":       {"link to be made", "links to be made"},
	"delegation": {"link to be signed by this device", "links to be signed by this device"},
	"seal":       {"rule whose key this device doesn't have yet", "rules whose key this device doesn't have yet"},
}

func tunnelWaitWords(waits map[string]int) string {
	parts := []string{}
	for _, kind := range slices.Sorted(maps.Keys(waits)) {
		meaning, ok := tunnelWaitMeanings[kind]
		switch {
		case kind == "state":
			parts = append(parts, "the network's rules")
		case !ok:
			parts = append(parts, fmt.Sprintf("%d %s", waits[kind], kind))
		case waits[kind] == 1:
			parts = append(parts, "1 "+meaning.one)
		default:
			parts = append(parts, fmt.Sprintf("%d %s", waits[kind], meaning.more))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "for " + strings.Join(parts, ", ")
}

// What the bridge holds back, by its kinds. The others are of states of the network that it refused.
var tunnelAlarmMeanings = map[string]string{
	"rules_refused":      "the network's rules don't read here, so none is in force",
	"principal_mismatch": "connections were refused whose device isn't the one that they say",
	"carved_address":     "an address of the network is taken here, so its device isn't reached: ur bridge block cycle moves the network",
	"route_conflict":     "a route of the network isn't in the tunnel",
	"narrowing_overdue":  "a change that closes something waits too long to be applied",
	"store_unreadable":   "what this device keeps of the network's rules doesn't read",
	"store_unverified":   "what this device keeps of the network's rules doesn't verify",
	"store_failed":       "this device can't keep the network's rules",
	"store_rolled_back":  "what this device keeps of the network's rules is older than what it had",
}

func sharedWords(shared *sidecar.TunnelSharedBlock) string {
	other := "another network of this device"
	if shared.NetworkId != "" {
		other = "network " + shared.NetworkId
	}
	if shared.IsFirst {
		return shared.Block + " is also of " + other + ", which isn't reached there, since this one joined first"
	}
	return shared.Block + " is also of " + other + ", which joined first, so this one isn't reached there: ur bridge block cycle moves it"
}

// That there is no IPv6 address, or what the one there is reaches, and what becomes of other IPv6 traffic.
func (self *tunnelNotes) ipv6Words() []string {
	view, carried := self.view, self.view.Carried
	other := ""
	switch {
	case view.Tunnel == sidecar.TunnelUp && carried == nil, view.Tunnel == "":
	case carried == nil || !carried.IsDefaultRoute:
		other = "goes outside the tunnel"
	case carried.DefaultTraffic == "egress" && view.EgressMode != "exits":
		other = "goes where other default traffic does"
	case carried.DefaultTraffic == "refused":
		other = "is refused, as other default traffic is"
	default:
		other = "is refused, as no exit carries it, and programs fall back to IPv4"
	}
	if carried != nil && carried.Ipv6Prefix != "" {
		if other != "" {
			other = "other IPv6 traffic " + other
		}
		return []string{carried.Ipv6Prefix + " for the services that discovery finds", other}
	}
	text := "none: the network's addresses are IPv4"
	if other != "" {
		text += ", and IPv6 traffic " + other
	}
	if carried != nil && carried.Ipv6Unset {
		return []string{text, "the services that discovery finds have none" + reasonWords(carried.Ipv6Error)}
	}
	return []string{text}
}

// The resolver, and what it was asked.
func (self *tunnelNotes) carriedNames() {
	carried, nameCount := self.view.Carried, self.view.NameCount
	switch {
	case (carried == nil || carried.Resolver == "") && nameCount == 0:
		return
	case carried == nil:
		self.add("names", strconv.Itoa(nameCount)+", which resolve while the tunnel is up")
		return
	case carried.Resolver == "":
		self.add("names", strconv.Itoa(nameCount)+", which don't resolve here now")
		return
	}
	zones, unset := "", ""
	if 0 < len(carried.Zones) {
		zones = "zones " + strings.Join(carried.Zones, " ")
	}
	if carried.ResolverUnset {
		unset = "not asked by this computer" + reasonWords(carried.ResolverStep)
	}
	self.add("resolver", carried.Resolver, zones, "names "+strconv.Itoa(nameCount), unset)
	if 0 < carried.AnsweredCount+carried.PassedCount+carried.UnreadCount {
		self.add("queries", fmt.Sprintf("answered %d", carried.AnsweredCount), fmt.Sprintf("passed on %d", carried.PassedCount), fmt.Sprintf("dropped %d", carried.UnreadCount))
	}
}

func (self *tunnelNotes) carriedRoutes() {
	carried := self.view.Carried
	if carried == nil {
		return
	}
	self.list("route", len(carried.Routes), func(i int) []string {
		route, via := carried.Routes[i], ""
		if 0 < len(route.Via) {
			via = "via " + self.deviceNames(route.Via)
		}
		return []string{route.Prefix, via}
	})
	self.list("route", len(carried.HeldRoutes), func(i int) []string {
		return []string{carried.HeldRoutes[i], "not in the tunnel: another route of this computer has it"}
	})
	if 0 < carried.LeftRouteCount {
		self.add("route", fmt.Sprintf("%d not in the tunnel: this computer has the same addresses beside it", carried.LeftRouteCount))
	}
	if 0 < carried.UntoldRouteCount {
		self.add("route", fmt.Sprintf("%d not in the tunnel%s", carried.UntoldRouteCount, reasonWords("")))
	}
	if 0 < carried.LostRouteCount {
		self.add("route", fmt.Sprintf("%d in the tunnel, but no device is left that serves it", carried.LostRouteCount))
	}
}

// Where default traffic goes: by an exit, the way it went without a tunnel, or nowhere.
func (self *tunnelNotes) defaultWords() string {
	const own = "by this computer's own way"
	carried, isExits := self.view.Carried, self.view.EgressMode == "exits"
	exits := []string{}
	for _, one := range self.view.Devices {
		if one.IsExit {
			exits = append(exits, one.SidecarId)
		}
	}
	switch {
	case carried.DefaultHeld:
		return own + ": the exits are held and tried again" + reasonWords(carried.DefaultHeldReason)
	case carried.DefaultTraffic == "egress" && isExits && 0 < len(exits):
		return "via " + self.deviceNames(exits)
	case carried.DefaultTraffic == "egress" && isExits:
		return "via an exit"
	case carried.DefaultTraffic == "egress":
		return "via a public exit"
	case carried.DefaultTraffic == "refused" && isExits:
		return "refused: no exit is usable now"
	case carried.DefaultTraffic == "refused":
		return "refused: there is no exit"
	case carried.DefaultTraffic == "local" && isExits:
		return own + ": no exit is usable now"
	case carried.DefaultTraffic == "local", carried.DefaultTraffic == "off":
		return own
	}
	return ""
}

func (self *tunnelNotes) deviceWords(device *sidecar.TunnelDevice) []string {
	exit, shared, sent, roundTrip, path := "", "", "", "", ""
	if device.IsExit {
		exit = "exit"
	}
	if device.IsShared {
		shared = "of another network, which shares it"
	}
	if device.SentMs != 0 {
		sent = "last used " + timeWords(device.SentMs)
	}
	if device.RoundTripMs != 0 {
		roundTrip = fmt.Sprintf("round trip %d ms", device.RoundTripMs)
	}
	link := map[string]string{
		sidecar.TunnelLinkUp: "link up", sidecar.TunnelLinkMaking: "link being made", sidecar.TunnelLinkNone: "no link until something is sent to it",
		sidecar.TunnelLinkFailed: "link failed, tried again with what is sent next",
	}[device.Link]
	if device.Link == sidecar.TunnelLinkFailed && device.RetryMs != 0 {
		link = "link failed, tried again with what is sent after " + timeWords(device.RetryMs)
	}
	if device.Address != "" {
		path = "by relay"
		if device.IsDirect {
			path = "direct or by relay"
		}
	}
	names := []string{device.Name, device.Address}
	if device.Address == "" {
		names = []string{device.SidecarId}
	}
	return append(names, exit, shared, link, roundTrip, sent, path)
}

func (self *tunnelNotes) pairedWords(paired *sidecar.TunnelPaired) []string {
	refused, left, meets := "", "", ""
	if paired.IsRefused {
		refused = "not reached: it gives an address that isn't its own"
	}
	if 0 < len(paired.LeftRoutes) {
		left = "routes left out: " + strings.Join(paired.LeftRoutes, ", ")
	}
	if paired.MeetsSidecarId != "" {
		meets = fmt.Sprintf("has the address of %s, and %s takes another", self.deviceNames([]string{paired.MeetsSidecarId}), self.deviceNames([]string{paired.MoverSidecarId}))
	}
	return []string{self.deviceNames([]string{paired.SidecarId}), refused, left, meets}
}

func (self *tunnelNotes) forwardWords(forward *sidecar.TunnelForward) []string {
	here := "port " + strconv.Itoa(forward.LocalPort)
	if 0 < len(forward.LocalAddresses) {
		here = strings.Join(forward.LocalAddresses, " ")
	}
	reach := ""
	if forward.IsLanExposed {
		reach = "open to others than this computer"
	}
	connections := fmt.Sprintf("%d connections", forward.ConnectionCount)
	if forward.ConnectionCount == 1 {
		connections = "1 connection"
	}
	return []string{forward.Protocol + " " + here, fmt.Sprintf("to %s port %d", self.deviceNames([]string{forward.SidecarId}), forward.Port), connections, reach, strings.TrimSpace(untilWords(forward.UntilMs))}
}

func exposedWords(exposed *sidecar.TunnelExposed) []string {
	until := strings.TrimSpace(untilWords(exposed.UntilMs))
	switch exposed.Kind {
	case sidecar.TunnelExposedPort:
		to := ""
		if exposed.Target != "" {
			to = "to " + exposed.Target
		}
		return []string{strings.Join(exposed.Ports, " "), to, until}
	case sidecar.TunnelExposedExit:
		return []string{"as an exit", until}
	}
	as, rule := "", ""
	if exposed.Exposed != "" {
		as = "as " + exposed.Exposed
	}
	if exposed.Prefix == "" && exposed.Exposed == "" {
		rule = "rule " + exposed.Id
	}
	return []string{strings.TrimSpace("subnet " + exposed.Prefix), as, rule, until}
}

func droppedWords(dropped *sidecar.TunnelDropped) string {
	parts := []string{}
	for _, one := range []struct {
		count uint64
		why   string
	}{
		{dropped.LinkCount, "while a link was being made or was full"},
		{dropped.DefaultCount, "with no way out"},
		{dropped.SharedCount, "to a block that another network has here"},
		{dropped.RefusedCount, "to where nothing answers or isn't open to this device"},
		{dropped.Ipv6Count, "of IPv6, which no exit carries"},
		{dropped.TranslateCount, "that didn't translate between IPv6 and IPv4"},
	} {
		if 0 < one.count {
			parts = append(parts, fmt.Sprintf("%d %s", one.count, one.why))
		}
	}
	return strings.Join(parts, ", ")
}

// Each device by its name, else its address, else its id.
func (self *tunnelNotes) deviceNames(sidecarIds []string) string {
	names := []string{}
	for _, sidecarId := range sidecarIds {
		name := sidecarId
		for _, one := range self.view.Devices {
			switch {
			case one.SidecarId != sidecarId:
			case one.Name != "":
				name = one.Name
			case one.Address != "":
				name = one.Address
			}
		}
		names = append(names, name)
	}
	return strings.Join(names, " ")
}

// Why, for a person. An agent isn't told, as it may name something of the computer.
func reasonWords(reason string) string {
	if reason == "" {
		return ". A person sees why with ur bash ifconfig"
	}
	return ": " + reason
}

func onOff(isOn bool) string {
	if isOn {
		return "on"
	}
	return "off"
}

func untilWords(ms int64) string {
	if ms == 0 {
		return ""
	}
	return " until " + timeWords(ms)
}

func timeWords(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}
