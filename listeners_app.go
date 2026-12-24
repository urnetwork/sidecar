//go:build !ios_extension && !sidecar_http

// The apps' listeners (DESIGN-COMPUTE §26.4's devices table, §26.5's own state, §26.6, §26.8's List answer, §26.10,
// §15.3's Listeners(); R-LSTN-1, R-LSTN-4, R-LSTN-9, D-LSTN-14; LSTN-M13-14): what the sdk's Listeners() reads on a
// local Sidecar, and what ur daemon answers a desktop app's remote backend with (listeners.view, listeners.prompt), so
// both backends answer the same JSON.
//
//	host      BindListenersApp binds a network's component to an app, the app's sidecar role beside its device role:
//	          the OS's tables where a desktop app's platform lets it read them, none on a phone (R-LSTN-9); the VPN
//	          component's maps and forwards from its status (§26.5's own state: the component runs them and writes no
//	          EVS); the sidecar services the app runs, its socket names and tls publishes; the device role's listed set
//	          as the hook's sink and device's BridgeListenerReach as the viewer's, which the sdk adapts, since the root
//	          may not import device/ (D-SDK-20); and no address claim, since an app device claims none (owner decision
//	          484). It serves the live ask while bound
//	list      ListenersComponent.AppList: §26.8's List answer over the viewer's view: the person's acknowledgment of
//	          listeners:publish and its current version, the store scope, and every device with its name, private name,
//	          address, whose it is, whether it is online, its list's time, its withheld reason and its badge, and its
//	          entries with address, private name, description, kind, protocol, badge and the rule the badge names; the
//	          own-view and hidden entries only where include_own_view asks; each entry's openable mark (§26.10); and
//	          where the bound host's discovery views (a ur daemon's, ListenersHost.LanDevices), each other device's
//	          lan_devices, the LAN devices it shares as its watch answered this viewer (QD-1863), none on a phone
//	open      an entry opens in the system browser where it is a tls entry, a TCP entry its person labeled http or
//	          https, or one on a common web port (WebPorts): judged by port and label, never by connecting (IC-21)
//	prompt    ListenersComponent.DisclosurePrompt: listeners:publish's ui_request of kind disclosure, its id and version
//	          alone (§7.6), at the first start after the feature ships and at the Listeners section's first open
//	          (§26.6), each once a version, kept in the listeners' sealed store (prompts.json); raised only where the
//	          person's acknowledgment covers this device and stands below the current version, never on a tagged
//	          device, at which no person sits. Only the person's own act answers it (AckDisclosure)
//
// Showing changes nothing (R-LSTN-6). A Community island lists its own store and held live answers ("own").
// A network store lists every admitted device ("all"). Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The format version of List's answer (§26.8's v).
const ListenersAppListVersion = 1

// The words of List's answer that are not a file's (§26.8).
const (
	ListenersAppDisclosureAcknowledged = "acknowledged"
	ListenersAppDisclosureRequired     = "required"
	ListenersAppDisclosureGrace        = "grace"
	// every device's stored list
	ListenersAppListsAll = "all"
	// a Community island's: this device's store holds only its own island's files, every peer's coming by the live
	// ask (D-LSTN-14; ListenersView.Island)
	ListenersAppListsOwn = "own"
)

// The prompts' file in the listeners' sealed store, and its format.
const (
	listenersPromptsName    = "prompts.json"
	listenersPromptsVersion = 1
)

// The schemes an openable entry opens with.
const (
	listenersSchemeHttp  = "http"
	listenersSchemeHttps = "https"
)

// A port List's or an act's caller named that the listeners cannot take: not 1 to 65535, or a protocol not tcp or udp.
var ErrListenersAppParams = errors.New("listeners: a port is 1 to 65535 and a protocol tcp or udp")

// One map an app's VPN component holds, as its status reports it: one port range of a BridgeMap (§17.8).
type ListenersAppMap struct {
	// The IP protocol number: 6, 17 or 1.
	Protocol uint32
	// The range's ports; 0 and 0 for an every-port or ICMP map, which no list holds.
	FirstPort uint32
	LastPort  uint32
	// Where it leads, its person's choice.
	Target netip.Addr
	// 0 keeps the port; the range maps by offset.
	TargetPort uint32
	// When it ends, zero for none.
	Until time.Time
}

// What an app's VPN component reports for the list (§26.5's own state): its overlay addresses and the maps and forwards
// it runs, from the device role's status, which the sdk keeps.
type ListenersAppStatus struct {
	Addresses []netip.Addr
	Maps      []*ListenersAppMap
	Forwards  []*ListenersForward
}

// What an app binds its network's listeners over (the file's host row).
type ListenersAppHostArgs struct {
	// The OS's tables where a desktop app's platform lets it read them (NewListenersDiscoverer); nil on a phone and on
	// a desktop whose sandbox keeps them, which then lists as a phone (§26.4).
	Discoverer ListenersDiscoverer
	// The VPN component's report at each build, on the publisher's loop, so it must not block: the sdk answers the
	// status it keeps from the device role's listener. Nil reads none.
	Status func() *ListenersAppStatus
	// The device role's listed set; nil lists nothing to a hook, so the listeners rule admits no flow on this host.
	Sink ListenersHookSink
	// device's BridgeListenerReach, which the sdk adapts; nil leaves no entry reachable in the viewer.
	Reach ListenersReachFunction
	// Whether the app's VPN carries the network now; nil reads it does not.
	Overlay func() bool
}

// Binds this Sidecar's listeners component to an app (the file's host row) and serves the live ask; the answer unbinds
// both. ErrListenersBound while a host is bound, ErrSidecarNoIdentity before the Sidecar has its identity. A refused
// host's Discoverer is its caller's to close.
func (self *Sidecar) BindListenersApp(args *ListenersAppHostArgs) (func(), error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no app host", errInvalidSettings)
	}
	component, err := self.Listeners()
	if err != nil {
		return nil, err
	}
	unbind, err := component.Bind(&ListenersHost{
		Discoverer: args.Discoverer,
		Inputs: func() *ListenersInputs {
			return self.listenersAppInputs(args)
		},
		Sink:    args.Sink,
		Reach:   args.Reach,
		Overlay: args.Overlay,
	})
	if err != nil {
		return nil, err
	}
	removeAsk, err := self.ServeListenersAsk()
	if err != nil {
		unbind()
		return nil, err
	}
	return func() {
		removeAsk()
		unbind()
	}, nil
}

// The host's own state at one build: the VPN component's report beside the sockets' listens and the tls publishes this
// Sidecar runs. Reads no I/O.
func (self *Sidecar) listenersAppInputs(args *ListenersAppHostArgs) *ListenersInputs {
	var status *ListenersAppStatus
	if args.Status != nil {
		status = args.Status()
	}
	inputs := ListenersAppInputsOf(status)
	if sockets := self.socketComponent(); sockets != nil {
		inputs.Socks = ListenersSocksOf(sockets.Listens(), nil)
	}
	if tls := self.tlsComponent(); tls != nil {
		inputs.Publishes = ListenersPublishesOf(tls.Publishes())
	}
	return inputs
}

// The host's own state a VPN component's report gives (§26.5's own state): its overlay addresses as its own, each map's
// range as the compiled state holds a map, and its forwards. Pure.
func ListenersAppInputsOf(status *ListenersAppStatus) *ListenersInputs {
	inputs := &ListenersInputs{}
	if status == nil {
		return inputs
	}
	for _, address := range status.Addresses {
		if address.IsValid() {
			inputs.LocalAddresses = append(inputs.LocalAddresses, address.Unmap())
		}
	}
	for _, appMap := range status.Maps {
		if appMap == nil || !appMap.Target.IsValid() || appMap.FirstPort == 0 || appMap.LastPort < appMap.FirstPort {
			continue
		}
		ruleMap := &bridge.BridgeRuleMap{
			Protocol:   appMap.Protocol,
			Ports:      []*bridge.BridgePortRange{{First: appMap.FirstPort, Last: appMap.LastPort}},
			Target:     appMap.Target.Unmap().AsSlice(),
			TargetPort: appMap.TargetPort,
		}
		if !appMap.Until.IsZero() {
			ruleMap.Expires = appMap.Until.UnixMilli()
		}
		inputs.Maps = append(inputs.Maps, ruleMap)
	}
	for _, forward := range status.Forwards {
		if forward != nil {
			inputs.Forwards = append(inputs.Forwards, forward)
		}
	}
	return inputs
}

// A port and protocol as an app or a remote call names them, "tcp" or "udp", an empty protocol tcp's.
func ListenersAppPort(port int64, proto string) (protocol.ListenersProtocol, uint16, error) {
	if port <= 0 || 0xffff < port {
		return 0, 0, ErrListenersAppParams
	}
	switch proto {
	case "", listenersProtocolWords[protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP]:
		return protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, uint16(port), nil
	case listenersProtocolWords[protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP]:
		return protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP, uint16(port), nil
	}
	return 0, 0, ErrListenersAppParams
}

// A port as `ur listeners` and the daemon's methods write it: "<port>", or "<port>/udp".
func ListenersPortText(proto protocol.ListenersProtocol, port uint16) string {
	text := fmt.Sprint(port)
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		text += "/udp"
	}
	return text
}

// List's options (§26.8): {"include_own_view": false} leaves out own-view and hidden entries, which true adds for this
// device's own and the person's other devices' as the live ask gave them.
type ListenersAppListOptions struct {
	IncludeOwnView bool `json:"include_own_view,omitempty"`
}

// The person's listeners:publish as List's answer names it.
type ListenersAppDisclosure struct {
	// acknowledged, required or grace (§26.8)
	State string
	// the text's current version, 0 where no verified policy holds it
	Version uint32
}

// §26.8's List answer (the file's list row).
type ListenersAppList struct {
	V int `json:"v"`
	// acknowledged, required or grace
	Disclosure string `json:"disclosure"`
	// listeners:publish's current version, which a request names; absent where none reads
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	// all: every device's stored list; own: a Community island's (D-LSTN-14)
	Lists   string                `json:"lists"`
	Devices []*ListenersAppDevice `json:"devices"`
	// More visible subnets than this answer can carry. The optional column is left out whole.
	SubnetsIncomplete bool `json:"subnets_incomplete,omitempty"`
}

// One device of List's answer.
type ListenersAppDevice struct {
	Sidecar     string `json:"sidecar"`
	Name        string `json:"name,omitempty"`
	PrivateName string `json:"private_name,omitempty"`
	// the config's overlay address, never a file's; absent where it holds none
	Address string `json:"address,omitempty"`
	// this_device, own, member or tagged, which gives the order
	Whose string `json:"whose"`
	// its list is younger than OfflineAge or it answered a live ask as young; this device always
	Online bool `json:"online"`
	// An answer from another island, held only for this view.
	AskedLive bool `json:"asked_live,omitempty"`
	// its list's write time, or a live answer's, UTC to the minute; "" for none
	Updated string `json:"updated"`
	// §26.6's word, or null
	Withheld *string `json:"withheld"`
	// waiting, offline, no_address or not_from_here; "" for none
	Badge string `json:"badge"`
	// a waiting device's missing act: disclosure, device or network_ack
	Waiting   string `json:"waiting,omitempty"`
	Truncated bool   `json:"truncated"`
	// admitted and suspended: its list is ignored
	Suspended bool `json:"suspended,omitempty"`
	// A listed peer's subnet routes at the view's pin, in the form a sender addresses. No reach is implied.
	Subnets []string `json:"subnets,omitempty"`
	// The LAN devices this host shares that this viewer may reach, as discovery's watch answers them (QD-1863): only
	// where this device runs ur daemon's discovery and views, so never on a phone, which shows a shared device's /32
	// in subnets alone until DESIGN §17.7.1's Later gives it a DNS-SD view.
	LanDevices []*ListenersAppLanDevice `json:"lan_devices,omitempty"`
	Entries    []*ListenersAppEntry     `json:"entries"`
}

// One LAN device of a device row (QD-1863), the host's words: its host label, the name its host shares it by (DESIGN
// §17.7.1's share row), and the address this viewer reaches it at, its route's or the host's for a map.
type ListenersAppLanDevice struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// One entry of List's answer.
type ListenersAppEntry struct {
	Kind  string `json:"kind"`
	Proto string `json:"proto"`
	Port  uint32 `json:"port,omitempty"`
	// where a client reaches it: <overlay>:<port>, a tls entry's name and port, a sock entry's sock:<net>:<name>, an
	// own-view entry's own bind and port; absent where its host's address is not known
	Address string `json:"address,omitempty"`
	// <client>.<net>.<root>:<port>
	PrivateName string `json:"private_name,omitempty"`
	// a sock entry's socket name, a tls entry's label
	Name string `json:"name,omitempty"`
	// the listing device's words, cleaned again here (R-LSTN-8)
	Desc   string `json:"desc,omitempty"`
	DescBy string `json:"desc_by,omitempty"`
	// a map's, tls's or sock's target, a forward's destination
	Target string `json:"target,omitempty"`
	To     string `json:"to,omitempty"`
	// when a map, forward or tls entry ends, UTC to the minute
	Until       string `json:"until,omitempty"`
	Audience    string `json:"audience,omitempty"`
	Shared      bool   `json:"shared,omitempty"`
	Shadowed    bool   `json:"shadowed,omitempty"`
	V4Uncertain bool   `json:"v4_uncertain,omitempty"`
	// §26.7's word: reachable, blocked, shared_port, not_from_here, no_address, offline; this device's listed; an
	// own-view entry's this_device_only, not_over_overlay or map_it; a hidden entry's hidden
	Badge string `json:"badge"`
	// what admits a reachable entry, or for a blocked one the rule that would open it; absent where none is known
	Rule string `json:"rule,omitempty"`
	// a requests rule lets this device ask for a blocked entry (DESIGN §8.6)
	Ask    bool `json:"ask,omitempty"`
	Hidden bool `json:"hidden,omitempty"`
	// an own-view entry its person's map would open (Q-LSTN-5)
	MapIt bool `json:"map_it,omitempty"`
	// it opens in the system browser (§26.10), and where its address is known, the url
	Openable bool   `json:"openable,omitempty"`
	OpenUrl  string `json:"open_url,omitempty"`
}

// The badges' words in List's answer: §26.7's, the own view's not_over_overlay among them.
var listenersAppBadgeWords = map[ListenersBadgeKind]string{
	ListenersBadgeReachable:         "reachable",
	ListenersBadgeBlocked:           "blocked",
	ListenersBadgeSharedPort:        "shared_port",
	ListenersBadgeNotFromHere:       "not_from_here",
	ListenersBadgeNoAddress:         "no_address",
	ListenersBadgeWaiting:           "waiting",
	ListenersBadgeOffline:           "offline",
	ListenersBadgeThisDeviceOnly:    "this_device_only",
	ListenersBadgeNotOverTheOverlay: "not_over_overlay",
	ListenersBadgeMapIt:             "map_it",
	ListenersBadgeListed:            "listed",
	ListenersBadgeHidden:            "hidden",
}

// The word List's answer gives a badge kind (§26.8), "" for one it names not: what a surface reading the answer, as `ur
// listeners` does, compares a badge with.
func ListenersAppBadgeWord(kind ListenersBadgeKind) string {
	return listenersAppBadgeWords[kind]
}

// The word List's answer's rule gives what would open a blocked entry (§26.8), "" for one it names not.
func ListenersAppFixWord(fix ListenersBlockedFix) string {
	return listenersAppFixWords[fix]
}

// A time List's answer writes, updated or until, as the time it names; false for one that does not read.
func ListenersAppTime(text string) (time.Time, bool) {
	ms, ok := listenersFileTime(text)
	if !ok {
		return time.Time{}, false
	}
	return time.UnixMilli(ms), true
}

// What admits a reachable entry, in a person's words.
var listenersAppAdmitsWords = map[ListenersAdmits]string{
	ListenersAdmitsNoPolicy:      "no policy",
	ListenersAdmitsListenersRule: "listeners rule",
	ListenersAdmitsRule:          "rule",
	ListenersAdmitsAudience:      "audience",
	ListenersAdmitsSocketRule:    "socket rule",
}

// What would open a blocked entry, in a person's words; an unevaluated one names nothing.
var listenersAppFixWords = map[ListenersBlockedFix]string{
	ListenersFixNoListenersRule: "listeners rule",
	ListenersFixNarrowed:        "narrowed",
	ListenersFixNetworkAck:      "network acknowledgment",
}

// Optional beside ListenersAcknowledgments: listeners:publish's verdict for this sidecar, CTRUST's check, which List's
// answer and the disclosure's request read for the current version and the person's.
type ListenersDisclosureVerdicts interface {
	PublishVerdict(ctx context.Context) (*ComputeDisclosureVerdict, error)
}

// See ListenersDisclosureVerdicts.
func (self *listenersSidecarAcknowledgments) PublishVerdict(ctx context.Context) (*ComputeDisclosureVerdict, error) {
	check, err := self.sidecar.ComputeDisclosureCheck()
	if err != nil {
		return nil, err
	}
	return check.Check(ctx, ListenersDisclosureId)
}

// The person's listeners:publish as List names it, from a verdict: acknowledged where it covers at the current
// version, grace where only the previous version's grace does, required otherwise and where none reads.
func ListenersAppDisclosureOf(verdict *ComputeDisclosureVerdict) *ListenersAppDisclosure {
	disclosure := &ListenersAppDisclosure{State: ListenersAppDisclosureRequired}
	if verdict == nil {
		return disclosure
	}
	disclosure.Version = verdict.Version
	switch {
	case verdict.Covered && verdict.InGrace:
		disclosure.State = ListenersAppDisclosureGrace
	case verdict.Covered:
		disclosure.State = ListenersAppDisclosureAcknowledged
	}
	return disclosure
}

// listeners:publish's verdict through the component's acknowledgments, nil where they give none.
func (self *ListenersComponent) publishVerdict(ctx context.Context) *ComputeDisclosureVerdict {
	verdicts, ok := self.args.Acknowledgments.(ListenersDisclosureVerdicts)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.AcknowledgmentReadTimeout)
	defer cancel()
	verdict, err := verdicts.PublishVerdict(ctx)
	if err != nil {
		return nil
	}
	return verdict
}

// Whether the bound host can send into the overlay now; false while none is bound.
func (self *ListenersComponent) overlayNow() bool {
	if binding := self.currentBinding(); binding != nil {
		return binding.host.Overlay != nil && binding.host.Overlay()
	}
	// a view alone asks for this viewer's devices, which send into it
	return self.currentAlone() != nil
}

// §26.8's List answer now (the file's list row): the viewer's view of every device, with the person's listeners:publish.
func (self *ListenersComponent) AppList(ctx context.Context, options *ListenersAppListOptions) (*ListenersAppList, error) {
	if options == nil {
		options = &ListenersAppListOptions{}
	}
	viewer, err := self.Viewer()
	if err != nil {
		return nil, err
	}
	subnets := &listenersAppSubnets{maxCount: self.settings.ViewSubnetMaxCount}
	defer func() { *subnets = listenersAppSubnets{} }()
	view, err := viewer.List(context.WithValue(ctx, listenersAppSubnetsKey{}, subnets))
	// whatever was read: a view with no host may have ended under it
	if over := self.checkAloneOver(); over != nil {
		return nil, over
	}
	if err != nil {
		return nil, err
	}
	disclosure := ListenersAppDisclosureOf(self.publishVerdict(ctx))
	answer := ListenersAppListOf(view, disclosure, options, self.overlayNow(), self.settings)
	subnets.addTo(answer, self)
	self.addLanDevices(answer)
	return answer, nil
}

// Joins the bound host's discovery view into the answer's device rows as lan_devices (QD-1863): each other device's
// shared LAN devices as its watch answered this viewer, a suspended device's left out. Nothing where the host binds no
// such source, a phone's or a desktop's whose daemon runs no discovery.
func (self *ListenersComponent) addLanDevices(answer *ListenersAppList) {
	binding := self.currentBinding()
	if binding == nil || binding.host.LanDevices == nil {
		return
	}
	byHost := map[string][]*ListenersAppLanDevice{}
	for hostId, devices := range binding.host.LanDevices() {
		byHost[hostId.String()] = devices
	}
	for _, device := range answer.Devices {
		if device.Whose == string(ListenersGroupThisDevice) || device.Suspended {
			continue
		}
		for _, lanDevice := range byHost[device.Sidecar] {
			if lanDevice != nil {
				copied := *lanDevice
				device.LanDevices = append(device.LanDevices, &copied)
			}
		}
	}
}

// Discovery's view changed (BridgeDiscoveryArgs.OnView): every open view is told, so List's lan_devices follow it. Off
// the caller's goroutine, since a view's listener may read the list.
func (self *ListenersComponent) LanDevicesChanged() {
	if self.viewer != nil {
		go self.viewer.changed()
	}
}

// §26.8's List answer over a view (the file's list row). Pure.
func ListenersAppListOf(view *ListenersView, disclosure *ListenersAppDisclosure, options *ListenersAppListOptions, overlay bool, settings *ListenersSettings) *ListenersAppList {
	if disclosure == nil {
		disclosure = &ListenersAppDisclosure{State: ListenersAppDisclosureRequired}
	}
	if options == nil {
		options = &ListenersAppListOptions{}
	}
	list := &ListenersAppList{
		V:                 ListenersAppListVersion,
		Disclosure:        disclosure.State,
		DisclosureVersion: disclosure.Version,
		Lists:             ListenersAppListsAll,
		Devices:           []*ListenersAppDevice{},
	}
	if view == nil {
		return list
	}
	if view.Island {
		list.Lists = ListenersAppListsOwn
	}
	for _, deviceView := range view.Devices {
		list.Devices = append(list.Devices, listenersAppDeviceOf(deviceView, options, overlay, settings))
	}
	return list
}

// One device of the answer.
func listenersAppDeviceOf(deviceView *ListenersDeviceView, options *ListenersAppListOptions, overlay bool, settings *ListenersSettings) *ListenersAppDevice {
	thisDevice := deviceView.Group == ListenersGroupThisDevice
	device := &ListenersAppDevice{
		Sidecar:     deviceView.SidecarId.String(),
		Name:        deviceView.ClientName,
		PrivateName: deviceView.PrivateName,
		Whose:       string(deviceView.Group),
		AskedLive:   deviceView.AskedLive,
		Truncated:   deviceView.Truncated,
		Suspended:   deviceView.Suspended,
		Badge:       listenersAppBadgeWords[deviceView.Badge.Kind],
		Waiting:     listenersWithheldWords[deviceView.Badge.Waiting],
		Entries:     []*ListenersAppEntry{},
	}
	if deviceView.Address.IsValid() {
		device.Address = deviceView.Address.String()
	}
	if !deviceView.Updated.IsZero() {
		device.Updated = listenersFileTimeText(deviceView.Updated.UnixMilli())
	}
	if word, ok := listenersWithheldWords[deviceView.Withheld]; ok {
		device.Withheld = &word
	}
	device.Online = thisDevice || (deviceView.Listed && !deviceView.Suspended && deviceView.Badge.Kind != ListenersBadgeOffline)
	if device.Badge == "" && !thisDevice && deviceView.Listed && !deviceView.Suspended && device.Withheld == nil {
		// what keeps every overlay entry of the device from this one, as its entries' badges say it
		switch {
		case !deviceView.Address.IsValid():
			device.Badge = listenersAppBadgeWords[ListenersBadgeNoAddress]
		case !overlay:
			device.Badge = listenersAppBadgeWords[ListenersBadgeNotFromHere]
		}
	}
	for _, entryView := range deviceView.Entries {
		if entryView.Entry.GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED && !options.IncludeOwnView {
			continue
		}
		device.Entries = append(device.Entries, listenersAppEntryOf(entryView, settings))
	}
	return device
}

// One entry of the answer.
func listenersAppEntryOf(entryView *ListenersEntryView, settings *ListenersSettings) *ListenersAppEntry {
	entry := entryView.Entry
	appEntry := &ListenersAppEntry{
		Kind:        listenersKindWords[entry.GetKind()],
		Proto:       listenersProtocolWords[entry.GetProto()],
		Port:        entry.GetPort(),
		Address:     entryView.Endpoint,
		PrivateName: entryView.Named,
		Name:        entry.GetName(),
		Desc:        entry.GetDesc(),
		DescBy:      listenersSourceWords[entry.GetDescBy()],
		Target:      entry.GetTarget(),
		To:          entry.GetTo(),
		Audience:    listenersAudienceWords[entry.GetAudience()],
		Shared:      entry.GetShared(),
		Shadowed:    entry.GetShadowed(),
		V4Uncertain: entry.GetV4Uncertain(),
		Badge:       listenersAppBadgeWords[entryView.Badge.Kind],
		Hidden:      entry.GetOwnView() == protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN,
		MapIt:       entryView.Badge.MapIt,
	}
	if until := entry.GetUntil(); until != 0 && listenersFileTimeValid(until) {
		appEntry.Until = listenersFileTimeText(until)
	}
	appEntry.Rule, appEntry.Ask = listenersAppRuleOf(entryView.Badge)
	if scheme, ok := ListenersOpenable(entry, settings); ok {
		appEntry.Openable = true
		if entryView.Endpoint != "" {
			appEntry.OpenUrl = scheme + "://" + entryView.Endpoint
		}
	}
	return appEntry
}

// The rule a badge names: what admits a reachable entry, a requested grant by its id; or for a blocked one, what would
// open it and whether this device may ask.
func listenersAppRuleOf(badge ListenersBadge) (string, bool) {
	switch badge.Kind {
	case ListenersBadgeReachable:
		if badge.Admits == ListenersAdmitsRule && 0 < len(badge.GrantId) {
			return "grant " + hex.EncodeToString(badge.GrantId), false
		}
		return listenersAppAdmitsWords[badge.Admits], false
	case ListenersBadgeBlocked:
		return listenersAppFixWords[badge.Fix], badge.Ask
	}
	return "", false
}

// Whether an entry opens in the system browser, and with which scheme (the file's open row): a tls entry; a TCP socket,
// map or forward its person labeled http or https; or one on a common web port (WebPorts), WebHttpsPorts by https.
// Judged by port and label alone, never by connecting.
func ListenersOpenable(entry *protocol.ListenersEntry, settings *ListenersSettings) (string, bool) {
	switch entry.GetKind() {
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS:
		return listenersSchemeHttps, true
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP,
		protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD:
	default:
		return "", false
	}
	if entry.GetProto() != protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP || entry.GetPort() == 0 || 0xffff < entry.GetPort() {
		return "", false
	}
	if entry.GetDescBy() == protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_LABEL {
		words := strings.FieldsFunc(strings.ToLower(entry.GetDesc()), func(character rune) bool {
			return !unicode.IsLetter(character) && !unicode.IsDigit(character)
		})
		switch {
		case slices.Contains(words, listenersSchemeHttps):
			return listenersSchemeHttps, true
		case slices.Contains(words, listenersSchemeHttp):
			return listenersSchemeHttp, true
		}
	}
	port := uint16(entry.GetPort())
	if settings == nil || !slices.Contains(settings.WebPorts, port) {
		return "", false
	}
	if slices.Contains(settings.WebHttpsPorts, port) {
		return listenersSchemeHttps, true
	}
	return listenersSchemeHttp, true
}

// When listeners:publish's request is raised (§26.6).
type ListenersPromptMoment string

const (
	// the first start after the feature ships: the first listener the app adds in a run
	ListenersPromptStart ListenersPromptMoment = "start"
	// the Listeners section's first open: its Refresh of every device
	ListenersPromptOpen ListenersPromptMoment = "open"
)

// The prompts' file: the disclosure version each moment last raised a request at.
type listenersPromptsFile struct {
	Version  int                              `json:"version"`
	Prompted map[ListenersPromptMoment]uint32 `json:"prompted"`
}

// listeners:publish's request at moment (the file's prompt row), nil where none is due: this device's person has
// acknowledged the current version, its acknowledgment is the network's, no verified policy holds the text, or the
// moment raised one at this version before. The moment is recorded before the request is answered; a record that does
// not write still answers it, so the person is asked again rather than never.
func (self *ListenersComponent) DisclosurePrompt(ctx context.Context, moment ListenersPromptMoment) (*HarnessUiRequest, error) {
	if moment != ListenersPromptStart && moment != ListenersPromptOpen {
		return nil, fmt.Errorf("%w: a prompt is at start or open", ErrListenersAppParams)
	}
	if self.currentAlone() != nil {
		// it tells others nothing of itself, so there is nothing to ask the person
		return nil, nil
	}
	verdict := self.publishVerdict(ctx)
	if verdict == nil || verdict.Scope != ComputeDisclosureScopePerson || !verdict.Asks || verdict.Version == 0 ||
		verdict.Version <= verdict.Acknowledged {
		return nil, nil
	}
	self.promptLock.Lock()
	defer self.promptLock.Unlock()
	prompts := self.readPrompts()
	if verdict.Version <= prompts.Prompted[moment] {
		return nil, nil
	}
	prompts.Prompted[moment] = verdict.Version
	if err := self.writePrompts(prompts); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[listeners] the disclosure's prompt was not recorded; it is raised again at its next moment")
	}
	return &HarnessUiRequest{
		Id:                NewId().String(),
		Method:            HarnessUiDisclosure,
		DisclosureId:      ListenersDisclosureId,
		DisclosureVersion: verdict.Version,
	}, nil
}

// The prompts' file, an empty one where it is absent or does not read.
func (self *ListenersComponent) readPrompts() *listenersPromptsFile {
	empty := &listenersPromptsFile{Version: listenersPromptsVersion, Prompted: map[ListenersPromptMoment]uint32{}}
	if self.args.Store == nil {
		return empty
	}
	store, err := self.args.Store()
	if err != nil {
		return empty
	}
	reader, err := store.Open(listenersPromptsName)
	if err != nil {
		return empty
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return empty
	}
	file := &listenersPromptsFile{}
	if err := json.Unmarshal(data, file); err != nil || file.Version != listenersPromptsVersion || file.Prompted == nil {
		return empty
	}
	return file
}

// Writes the prompts' file, durably.
func (self *ListenersComponent) writePrompts(file *listenersPromptsFile) error {
	if self.args.Store == nil {
		return errors.New("listeners: no store")
	}
	store, err := self.args.Store()
	if err != nil {
		return err
	}
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	writer, err := store.Create(listenersPromptsName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Asks the network's devices for their lists now, as opening the Listeners section does (§26.8, §26.10): this
// device's own tables dumped at once, and the person's other devices asked live, each one that does not answer keeping
// the list it had. sidecarId names one device alone, a live ask of it.
func (self *ListenersComponent) AppRefresh(ctx context.Context, sidecarId string) error {
	viewer, err := self.Viewer()
	if err != nil {
		return err
	}
	if sidecarId != "" {
		hostId, err := ParseId(sidecarId)
		if err != nil {
			return ErrListenersDeviceNotFound
		}
		return viewer.Refresh(ctx, hostId)
	}
	if viewerId, ok := self.args.SidecarId(); ok {
		if err := viewer.Refresh(ctx, viewerId); err != nil && !errors.Is(err, ErrListenersUnbound) {
			return err
		}
	}
	if err := viewer.RefreshOwn(ctx); err != nil && self.log.V(1).Enabled() {
		// a device that does not answer shows offline, never as a device with no listeners
		self.log.Infof("[listeners] a live ask of this person's other devices was not answered")
	}
	return nil
}
