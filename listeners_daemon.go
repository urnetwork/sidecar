//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's listeners (DESIGN-COMPUTE §26.6, §26.8, §26.10's ur row, §15.1; R-LSTN-1, R-LSTN-4; LSTN-M13-13): each
// hosted network's listeners component bound beside the network's bridge, and the control methods `ur listeners` calls.
//
//	bind      BindListenersDaemon binds a network's component to its daemon host (cli's startUrListeners, one call from
//	          the network's bridge build): the OS's tables; the host's own state as its Sidecar holds it (the bridge
//	          compile's maps, overlay addresses, names and rule 0's binds, the sockets' listens, the tls publishes)
//	          beside what only the daemon knows (its interfaces, its forwards); the device role's sink and reach, which
//	          cli adapts from device.Bridge since the root may not import device/ (D-SDK-20); the address claim; and the
//	          hides in discovery's one set. It serves the live ask (listeners_ask.go) while bound
//	hides     one set for both views (D-LSTN-12): a hide or unhide written by ur listeners goes to discovery's sealed set,
//	          which ur bridge discovery hide writes too, and the list reads both it and the component's own earlier hides,
//	          an unhide clearing both; labels stay the listeners' own. Discovery's change of the set rebuilds the list at
//	          once (BridgeDiscoveryArgs.HidesChanged). While discovery's set is not in hand the device reads hidden and
//	          nothing is written (ListenersLabelsReady), so no entry a discovery hide covers is listed or opened meanwhile
//	lan       discovery's view is the list's lan_devices (QD-1863): each host's shared devices as its watch answered this
//	          viewer, joined into that host's row of listeners.view and listeners.watch's answer, and each change of the
//	          view tells the open views (ListenersComponent.LanDevicesChanged, from discovery's OnView)
//	methods   listeners.list, listeners.refresh and listeners.status read; listeners.hide and listeners.hide_device's
//	          hide take effect from any caller; the Confirm methods listeners.label, listeners.unhide and
//	          listeners.confirm, and listeners.hide_device's unhide, are each the person's own act, from control with
//	          ur's confirmation and refused to a caller with a harness process among its ancestors (§26.6)
//	app       listeners.view answers §26.8's List answer and listeners.prompt listeners:publish's request at a moment,
//	          each as the root's listeners_app.go builds it for a local Sidecar, so a desktop app's remote backend reads
//	          what a phone's local one does, and `ur listeners` prints that answer too, as every surface shows it
//	          (D-LSTN-14; LSTN-M13-14), listeners.list's own shape no longer its; listeners.watch is a long poll of that
//	          answer by its cursor, the digest of its JSON, over a view of the network's lists the daemon holds open
//	          while any caller polls, as an app's local listener holds one: a change the view is told answers at once,
//	          and the answer is read again at DaemonWatchWait's end, so a change by time alone reaches the caller too
//	island    on a Community island (D-LSTN-14) listeners.refresh and listeners.list's --device take another island's
//	          device by its sidecar id, or by the private name its last answer's asker_view gave, and ask it over the
//	          restricted session (listeners_ask.go's viewer row); list's reply marks the island's lists, and each such
//	          device shows its asker_view's address, name and badges while its answer is held, never stored
//	enclave   on an enclave's daemon the bind takes its agents' container, whose sockets its own view lists for its
//	          sponsor, and its SSH server (listeners_enclave.go); listeners.map, a Confirm method, runs "map it" on an
//	          enclave over the sponsor's root session (listeners_enclave_session.go), refused where this device's
//	          bridge has installed no SSH client
//
// Replies carry the network's addresses from the config, never a file's, and each description as the listing device's
// words (listing_device_description), which a person reads; no MCP tool calls these (listeners_list is the agents' own).
// Errors name no value. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The listeners' control methods.
const (
	DaemonMethodListenersList       = "listeners.list"
	DaemonMethodListenersRefresh    = "listeners.refresh"
	DaemonMethodListenersStatus     = "listeners.status"
	DaemonMethodListenersLabel      = "listeners.label"
	DaemonMethodListenersHide       = "listeners.hide"
	DaemonMethodListenersUnhide     = "listeners.unhide"
	DaemonMethodListenersHideDevice = "listeners.hide_device"
	DaemonMethodListenersConfirm    = "listeners.confirm"
	DaemonMethodListenersView       = "listeners.view"
	DaemonMethodListenersPrompt     = "listeners.prompt"
	DaemonMethodListenersMap        = "listeners.map"
	DaemonMethodListenersWatch      = "listeners.watch"
	DaemonMethodListenersPlanRule   = "listeners.plan_rule"
	DaemonMethodListenersAddRule    = "listeners.add_rule"

	DaemonMethodListenersPlanAccess   = "listeners.plan_access"
	DaemonMethodListenersAskAccess    = "listeners.ask_access"
	DaemonMethodListenersCancelAccess = "listeners.cancel_access"
)

var (
	// A port as a person writes it, or a label's, that the methods cannot take.
	ErrDaemonListenersParams = errors.New("listeners: a port is <port> or <port>/udp")
	// A call that reached a listeners method with no hosted network's Sidecar.
	errDaemonListenersNoSidecar = errors.New("listeners: the call names no hosted network")
)

// The words of an own-view entry's reason.
var listenersOwnViewWords = map[protocol.ListenersOwnView]string{
	protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK:    "loopback",
	protocol.ListenersOwnView_LISTENERS_OWN_VIEW_ONE_ADDRESS: "one_address",
	protocol.ListenersOwnView_LISTENERS_OWN_VIEW_IPV6_ONLY:   "ipv6_only",
	protocol.ListenersOwnView_LISTENERS_OWN_VIEW_DAEMON:      "daemon",
	protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN:      "hidden",
	protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER:   "container",
}

// One badge as `ur listeners` shows it (listeners_badge.go's kinds and words).
type DaemonListenersBadge struct {
	Kind string `json:"kind"`
	// reachable: what admits it, and a requested grant's id, hex
	Admits  string `json:"admits,omitempty"`
	GrantId string `json:"grant_id,omitempty"`
	// blocked: its fix, and whether this device may ask for it
	Fix string `json:"fix,omitempty"`
	Ask bool   `json:"ask,omitempty"`
	// waiting: the act the host still waits for: disclosure, device or network_ack
	Waiting string `json:"waiting,omitempty"`
	MapIt   bool   `json:"map_it,omitempty"`
}

// One entry as `ur listeners` lists it: `ip:port (description)`, the private name beside it, and this device's badge.
type DaemonListenersEntry struct {
	Kind     string `json:"kind"`
	Protocol string `json:"protocol"`
	Port     uint32 `json:"port,omitempty"`
	// where a client reaches it, from the config (never a file's): <overlay>:<port>, sock:<net>:<name>, a tls name and its
	// port; an own-view entry's own bind and port; empty where its host's address is not known
	Endpoint string `json:"endpoint,omitempty"`
	// <client>.<net>.<root>:<port>, empty where none
	Named string `json:"named,omitempty"`
	// the listing device's words, cleaned again here: its person's label, its program's name or its target; never
	// this device's judgment of the service (R-LSTN-8)
	ListingDeviceDescription string `json:"listing_device_description,omitempty"`
	DescriptionBy            string `json:"description_by,omitempty"`
	// a map's, tls's or sock's target, a forward's to
	Target string `json:"target,omitempty"`
	To     string `json:"to,omitempty"`
	// when a map, forward or tls entry ends, ms since the epoch
	UntilMs     int64 `json:"until_ms,omitempty"`
	Shared      bool  `json:"shared,omitempty"`
	Shadowed    bool  `json:"shadowed,omitempty"`
	V4Uncertain bool  `json:"v4_uncertain,omitempty"`
	// why it stays in its person's own view: loopback, one_address, ipv6_only, daemon, hidden; empty for an entry the
	// network sees
	OwnView string                `json:"own_view,omitempty"`
	Badge   *DaemonListenersBadge `json:"badge"`
}

// One device as `ur listeners` lists it.
type DaemonListenersDevice struct {
	SidecarId   Id     `json:"sidecar_id"`
	ClientName  string `json:"client_name,omitempty"`
	PrivateName string `json:"private_name,omitempty"`
	// this_device, own, member or tagged
	Group    string `json:"group"`
	MemberId *Id    `json:"member_id,omitempty"`
	TagIds   []Id   `json:"tag_ids,omitempty"`
	// the config's overlay address, empty where it holds none
	Address string `json:"address,omitempty"`
	Listed  bool   `json:"listed"`
	// An answer from another island, held only for this view.
	AskedLive bool `json:"asked_live,omitempty"`
	// its list's time and age, the writer's clock and this device's
	UpdatedMs int64  `json:"updated_ms,omitempty"`
	AgeMs     int64  `json:"age_ms,omitempty"`
	Withheld  string `json:"withheld,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Suspended bool   `json:"suspended,omitempty"`
	// the device's own badge where its list carries none of its entries': offline, or waiting
	Badge   *DaemonListenersBadge   `json:"badge,omitempty"`
	Entries []*DaemonListenersEntry `json:"entries"`
}

// listeners.list's params.
type DaemonListenersListParams struct {
	Network string `json:"network,omitempty"`
	// also every device's own-view and hidden entries: this device's from its own discovery, and the person's other
	// devices' by asking each live first
	All bool `json:"all,omitempty"`
	// one device alone: its client name, private name or sidecar id
	Device string `json:"device,omitempty"`
}

// listeners.list's reply.
type DaemonListenersListReply struct {
	AtMs int64 `json:"at_ms"`
	// the network holds a listeners repo yet
	RepoStands bool `json:"repo_stands"`
	// a Community island's lists: this device's store holds only its own island's files, every other island's device
	// showing by its live answer alone (D-LSTN-14; ListenersView.Island)
	Island  bool                     `json:"island,omitempty"`
	Devices []*DaemonListenersDevice `json:"devices"`
	// how many of the devices --all asked did not answer: the person's others, and on an island its peers
	UnansweredCount int `json:"unanswered_count,omitempty"`
}

// listeners.refresh's params: one device by its client name, private name or sidecar id; empty asks every other device
// of the person's and dumps this one's own tables.
type DaemonListenersRefreshParams struct {
	Network string `json:"network,omitempty"`
	Device  string `json:"device,omitempty"`
}

// listeners.status's params.
type DaemonListenersStatusParams struct {
	Network string `json:"network,omitempty"`
}

// listeners.status's reply: what this device's publishing waits for, and its fix, with counts alone (I-13).
type DaemonListenersStatusReply struct {
	// a host is bound, so this device lists; false where its bridge has not started
	Bound bool `json:"bound"`
	// why its file is withheld: disclosure, device, network_ack, hidden or network; empty where it publishes
	Withheld string `json:"withheld,omitempty"`
	// the acknowledgment that covers it is the network's: a tagged or cloud sidecar
	Network      bool `json:"network,omitempty"`
	ListsSockets bool `json:"lists_sockets,omitempty"`
	Confirmed    bool `json:"confirmed,omitempty"`
	// what it waits for and how its person ends the wait, in words; empty where it publishes
	Waits string `json:"waits,omitempty"`
	Fix   string `json:"fix,omitempty"`
	// when the last write that landed began, ms since the epoch; and the ports the hook holds
	LandedMs    int64 `json:"landed_ms,omitempty"`
	ListedCount int   `json:"listed_count"`
}

// listeners.hide's and listeners.unhide's params.
type DaemonListenersPortParams struct {
	Network string `json:"network,omitempty"`
	// "<port>" or "<port>/udp"
	Port string `json:"port"`
}

// listeners.label's params: a label's text and Bonjour type for a port, or with Clear none.
type DaemonListenersLabelParams struct {
	Network string `json:"network,omitempty"`
	Port    string `json:"port"`
	Text    string `json:"text,omitempty"`
	// a DNS-SD service type, "none", or empty for the port's own
	Type  string `json:"type,omitempty"`
	Clear bool   `json:"clear,omitempty"`
}

// listeners.hide_device's params: the device hidden whole, or with Hidden false shown again.
type DaemonListenersHideDeviceParams struct {
	Network string `json:"network,omitempty"`
	Hidden  bool   `json:"hidden"`
}

// listeners.confirm's params.
type DaemonListenersConfirmParams struct {
	Network string `json:"network,omitempty"`
}

// listeners.view's params: List's options (ListenersAppListOptions).
type DaemonListenersViewParams struct {
	Network        string `json:"network,omitempty"`
	IncludeOwnView bool   `json:"include_own_view,omitempty"`
}

// listeners.prompt's params: the moment, start or open.
type DaemonListenersPromptParams struct {
	Network string `json:"network,omitempty"`
	Moment  string `json:"moment"`
}

// listeners.prompt's reply: the request, absent where none is due.
type DaemonListenersPromptReply struct {
	UiRequest *HarnessUiRequest `json:"ui_request,omitempty"`
}

// listeners.map's params: an enclave by its client name, private name or sidecar id, and its container's port,
// "<port>" or "<port>/udp".
type DaemonListenersMapParams struct {
	Network string `json:"network,omitempty"`
	Device  string `json:"device"`
	Port    string `json:"port"`
}

// listeners.map's reply: how the expose on the enclave ended.
type DaemonListenersMapReply struct {
	ExitCode int `json:"exit_code"`
}

// listeners.watch's params: List's options, and the cursor the last answer gave, "" for the first call, which answers
// the cursor alone.
type DaemonListenersWatchParams struct {
	Network        string `json:"network,omitempty"`
	IncludeOwnView bool   `json:"include_own_view,omitempty"`
	Cursor         string `json:"cursor,omitempty"`
}

// listeners.watch's reply: the cursor of List's answer now, and whether it moved from the caller's.
type DaemonListenersWatchReply struct {
	Cursor  string `json:"cursor"`
	Changed bool   `json:"changed"`
}

// What the daemon's listeners methods are built over.
type DaemonListenersArgs struct {
	// Whether the call's process has a harness among its ancestors, which the person's acts refuse (§26.6). Nil asks the
	// call's Sidecar by the pid its socket gave, refusing where there is none.
	HarnessAncestor func(ctx context.Context, call *DaemonCall) bool
	// The call's network's listeners component. Nil reads the call's Sidecar's.
	Component func(call *DaemonCall) (*ListenersComponent, error)
	// Runs "map it" on an enclave over the sponsor's own root session. Nil, as ur daemon passes, is the component's own,
	// SSH's client on the call's Sidecar (listeners_enclave_session.go).
	RootSession ListenersRootSession
}

// The daemon's listeners methods.
type DaemonListeners struct {
	args *DaemonListenersArgs
	// the views listeners.watch holds open
	hub *daemonListenersHub
}

// The methods over args, nil reading the call's Sidecar alone.
func NewDaemonListeners(args *DaemonListenersArgs) *DaemonListeners {
	if args == nil {
		args = &DaemonListenersArgs{}
	}
	return &DaemonListeners{args: args, hub: newDaemonListenersHub()}
}

// Whether call comes from under a harness: the args' answer, else the Sidecar's, and true where neither can tell, the
// closed direction.
func (self *DaemonListeners) underHarness(ctx context.Context, call *DaemonCall) bool {
	if self.args.HarnessAncestor != nil {
		return self.args.HarnessAncestor(ctx, call)
	}
	if call.Sidecar == nil || call.Hello == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, int(call.Hello.PeerPid))
}

// The call's network's listeners component: the args', else its Sidecar's.
func (self *DaemonListeners) component(call *DaemonCall) (*ListenersComponent, error) {
	if self.args.Component != nil {
		return self.args.Component(call)
	}
	if call.Sidecar == nil {
		return nil, errDaemonListenersNoSidecar
	}
	return call.Sidecar.Listeners()
}

// The call's params as params, an empty params object read as none.
func decodeDaemonListenersParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 || string(call.Params) == "null" {
		return nil
	}
	if err := json.Unmarshal(call.Params, params); err != nil {
		return fmt.Errorf("%w: %w", ErrDaemonListenersParams, err)
	}
	return nil
}

// The methods, each on one network.
func (self *DaemonListeners) Methods() []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodListenersList, Network: true, Handler: self.list},
		{Name: DaemonMethodListenersRefresh, Network: true, Handler: self.refresh},
		{Name: DaemonMethodListenersStatus, Network: true, Handler: self.status},
		{Name: DaemonMethodListenersView, Network: true, Handler: self.view},
		{Name: DaemonMethodListenersPrompt, Network: true, Handler: self.prompt},
		{Name: DaemonMethodListenersWatch, Network: true, Handler: self.watch},
		{Name: DaemonMethodListenersHide, Network: true, Handler: self.hide},
		{Name: DaemonMethodListenersHideDevice, Network: true, Handler: self.hideDevice},
		{Name: DaemonMethodListenersLabel, Network: true, Confirm: true, Handler: self.label},
		{Name: DaemonMethodListenersUnhide, Network: true, Confirm: true, Handler: self.unhide},
		{Name: DaemonMethodListenersConfirm, Network: true, Confirm: true, Handler: self.confirm},
		// waits as long as the sponsor takes to approve, within MapTimeout, which RequestTimeout would cut
		{Name: DaemonMethodListenersMap, Network: true, Confirm: true, Long: true, Handler: self.mapIt},
		{Name: DaemonMethodListenersPlanRule, Network: true, Handler: self.planRule},
		{Name: DaemonMethodListenersAddRule, Network: true, Confirm: true, Handler: self.addRule},
		{Name: DaemonMethodListenersPlanAccess, Network: true, Handler: self.planAccess},
		{Name: DaemonMethodListenersAskAccess, Network: true, Confirm: true, Handler: self.askAccess},
		{Name: DaemonMethodListenersCancelAccess, Network: true, Confirm: true, Handler: self.cancelAccess},
	}
}

// listeners.list: the network's lists, this device's badges, one device alone where asked; with All, the person's other
// devices asked live first and every own-view entry kept.
func (self *DaemonListeners) list(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersListParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	viewer, err := component.Viewer()
	if err != nil {
		return nil, err
	}
	reply := &DaemonListenersListReply{Devices: []*DaemonListenersDevice{}}
	var only Id
	if params.Device != "" {
		if only, err = viewer.resolveDevice(ctx, params.Device); err != nil {
			return nil, err
		}
	}
	if params.All {
		if err := viewer.RefreshOwn(ctx); err != nil {
			// each unanswered device keeps the list it had; the reply counts them, naming none
			reply.UnansweredCount = daemonListenersJoinedCount(err)
		}
	}
	view, err := viewer.ListSeen(ctx)
	if err != nil {
		return nil, err
	}
	reply.AtMs, reply.RepoStands, reply.Island = view.At.UnixMilli(), view.RepoStands, view.Island
	for _, device := range view.Devices {
		if params.Device != "" && device.SidecarId != only {
			continue
		}
		reply.Devices = append(reply.Devices, daemonListenersDeviceOf(device, params.All))
	}
	return reply, nil
}

// How many devices' asks err joins: one for a plain error, none for an island's peers' source that did not answer.
func daemonListenersJoinedCount(err error) int {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return 1
	}
	count := 0
	for _, each := range joined.Unwrap() {
		// an island's peers' source that did not answer is no device's ask
		if !errors.Is(each, ErrListenersIslandPeers) {
			count += 1
		}
	}
	return count
}

// listeners.refresh: one device asked live, or the person's others and this one's own tables.
func (self *DaemonListeners) refresh(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersRefreshParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	viewer, err := component.Viewer()
	if err != nil {
		return nil, err
	}
	reply := &DaemonListenersListReply{Devices: []*DaemonListenersDevice{}}
	if params.Device != "" {
		hostId, err := viewer.resolveDevice(ctx, params.Device)
		if err != nil {
			return nil, err
		}
		if err := viewer.Refresh(ctx, hostId); err != nil {
			return nil, err
		}
		return reply, nil
	}
	if viewerId, ok := component.args.SidecarId(); ok {
		if err := viewer.Refresh(ctx, viewerId); err != nil && !errors.Is(err, ErrListenersUnbound) {
			return nil, err
		}
	}
	if err := viewer.RefreshOwn(ctx); err != nil {
		reply.UnansweredCount = daemonListenersJoinedCount(err)
	}
	return reply, nil
}

// listeners.status: what this device's publishing waits for (DaemonListenersStatusReply).
func (self *DaemonListeners) status(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersStatusParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return DaemonListenersStatusOf(component.Status()), nil
}

// listeners.view: §26.8's List answer, as a local Sidecar's Listeners().List gives it.
func (self *DaemonListeners) view(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersViewParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return component.AppList(ctx, &ListenersAppListOptions{IncludeOwnView: params.IncludeOwnView})
}

// listeners.prompt: listeners:publish's request at a moment, as a local Sidecar raises it.
func (self *DaemonListeners) prompt(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersPromptParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	request, err := component.DisclosurePrompt(ctx, ListenersPromptMoment(params.Moment))
	if err != nil {
		return nil, err
	}
	return &DaemonListenersPromptReply{UiRequest: request}, nil
}

// listeners.watch: List's answer's cursor, at once where it differs from the caller's or the caller gave none, else once
// it changes, DaemonWatchWait passes, the caller's session ends or ctx does (the file's app row).
func (self *DaemonListeners) watch(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersWatchParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return self.hub.wait(ctx, component, call.SessionDone, params)
}

// List's answer's cursor: its JSON's digest with this device's updated left out, which is the answer's own time and so
// moves by time alone (the viewer's own row); two answers alike otherwise share one.
func daemonListenersCursorOf(list *ListenersAppList) (string, error) {
	keyed := *list
	keyed.Devices = make([]*ListenersAppDevice, 0, len(list.Devices))
	for _, device := range list.Devices {
		if device != nil && device.Whose == string(ListenersGroupThisDevice) {
			copied := *device
			copied.Updated = ""
			device = &copied
		}
		keyed.Devices = append(keyed.Devices, device)
	}
	data, err := json.Marshal(&keyed)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

// The views listeners.watch holds open, one a component while any caller polls (the file's app row), as agents.watch's
// hub holds its watches. Safe for concurrent use.
type daemonListenersHub struct {
	stateLock sync.Mutex
	watches   map[*ListenersComponent]*daemonListenersHubWatch
}

// An empty hub.
func newDaemonListenersHub() *daemonListenersHub {
	return &daemonListenersHub{watches: map[*ListenersComponent]*daemonListenersHubWatch{}}
}

// One component's view as the hub holds it open: a channel closed at each change its view is told, the callers polling
// now, and when the last one left.
type daemonListenersHubWatch struct {
	component *ListenersComponent
	// ends the view, its lease of the network's files with it once no other view is open
	closeView func()

	stateLock sync.Mutex
	updated   chan struct{}
	waiting   int
	lastUsed  time.Time
}

// The view's callback: closes the channel the next change closes and arms another. It must not block.
func (self *daemonListenersHubWatch) changed() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	close(self.updated)
	self.updated = make(chan struct{})
}

// The channel the next change closes.
func (self *daemonListenersHubWatch) next() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.updated
}

// The watch of component where one is held, counted waiting under the hub's lock, so an idle close, which takes the same
// lock, never closes a watch a caller holds; nil for none.
func (self *daemonListenersHub) join(component *ListenersComponent) *daemonListenersHubWatch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	watch := self.watches[component]
	if watch != nil {
		func() {
			watch.stateLock.Lock()
			defer watch.stateLock.Unlock()
			watch.waiting += 1
		}()
	}
	return watch
}

// The watch of component, counted waiting, its view opened where none is held. The view opens outside every lock,
// since it takes the lease of the network's files; of two first callers racing, the first kept wins and the other's
// view closes.
func (self *daemonListenersHub) watchOf(component *ListenersComponent) (*daemonListenersHubWatch, error) {
	if watch := self.join(component); watch != nil {
		return watch, nil
	}
	viewer, err := component.Viewer()
	if err != nil {
		return nil, err
	}
	watch := &daemonListenersHubWatch{component: component, updated: make(chan struct{}), waiting: 1}
	closeView, err := viewer.Open(watch.changed)
	if err != nil {
		return nil, err
	}
	watch.closeView = closeView
	kept := func() *daemonListenersHubWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if held := self.watches[component]; held != nil {
			func() {
				held.stateLock.Lock()
				defer held.stateLock.Unlock()
				held.waiting += 1
			}()
			return held
		}
		self.watches[component] = watch
		return watch
	}()
	if kept != watch {
		closeView()
	}
	return kept, nil
}

// Answers params' poll on component's watch (DaemonListeners.watch), leaving the watch as it answers.
func (self *daemonListenersHub) wait(ctx context.Context, component *ListenersComponent, sessionDone <-chan struct{},
	params *DaemonListenersWatchParams) (*DaemonListenersWatchReply, error) {
	watch, err := self.watchOf(component)
	if err != nil {
		return nil, err
	}
	defer self.leave(watch)
	options := &ListenersAppListOptions{IncludeOwnView: params.IncludeOwnView}
	// the cursor now, and the channel the next change closes, taken before the read so no change between them is lost
	read := func() (string, <-chan struct{}, error) {
		updated := watch.next()
		list, err := component.AppList(ctx, options)
		if err != nil {
			return "", nil, err
		}
		cursor, err := daemonListenersCursorOf(list)
		return cursor, updated, err
	}
	cursor, updated, err := read()
	if err != nil {
		return nil, err
	}
	if params.Cursor == "" || cursor != params.Cursor {
		return &DaemonListenersWatchReply{Cursor: cursor, Changed: params.Cursor != ""}, nil
	}
	elapsed := make(chan struct{})
	stop := component.clock.AfterFunc(component.settings.DaemonWatchWait, func() { close(elapsed) })
	defer stop()
	for {
		select {
		case <-updated:
		case <-elapsed:
			// read again at the wait's end: a change by time alone tells no view
			cursor, _, err := read()
			if err != nil {
				return nil, err
			}
			return &DaemonListenersWatchReply{Cursor: cursor, Changed: cursor != params.Cursor}, nil
		case <-sessionDone:
			return &DaemonListenersWatchReply{Cursor: params.Cursor}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if cursor, updated, err = read(); err != nil {
			return nil, err
		}
		if cursor != params.Cursor {
			return &DaemonListenersWatchReply{Cursor: cursor, Changed: true}, nil
		}
	}
}

// One caller left: once none has polled for twice DaemonWatchWait, the watch's view closes.
func (self *daemonListenersHub) leave(watch *daemonListenersHubWatch) {
	clock, idle := watch.component.clock, 2*watch.component.settings.DaemonWatchWait
	func() {
		watch.stateLock.Lock()
		defer watch.stateLock.Unlock()
		watch.waiting -= 1
		watch.lastUsed = clock.Now()
	}()
	clock.AfterFunc(idle, func() {
		closing := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			watch.stateLock.Lock()
			defer watch.stateLock.Unlock()
			if watch.waiting != 0 || clock.Now().Sub(watch.lastUsed) < idle || self.watches[watch.component] != watch {
				return false
			}
			delete(self.watches, watch.component)
			return true
		}()
		if closing {
			watch.closeView()
		}
	})
}

// listeners.hide: a port out of the list and the hook at once, from any caller.
func (self *DaemonListeners) hide(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersPortParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	proto, port, err := ParseListenersPort(params.Port)
	if err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	if err := component.Hide(proto, port); err != nil {
		return nil, err
	}
	return DaemonListenersStatusOf(component.Status()), nil
}

// listeners.hide_device: the device hidden whole from any caller, or shown again by the person's own confirmed act.
func (self *DaemonListeners) hideDevice(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersHideDeviceParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	harness := !params.Hidden && self.underHarness(ctx, call)
	if err := component.HideDevice(daemonBridgeOrigin(call).Act, harness, params.Hidden); err != nil {
		return nil, err
	}
	return DaemonListenersStatusOf(component.Status()), nil
}

// listeners.label: the person's word for a port, a Confirm method.
func (self *DaemonListeners) label(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersLabelParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	proto, port, err := ParseListenersPort(params.Port)
	if err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	var label *ListenersLabel
	if !params.Clear {
		if params.Text == "" {
			return nil, fmt.Errorf("%w: a label names its text, or is cleared", ErrDaemonListenersParams)
		}
		label = &ListenersLabel{Text: params.Text, Type: params.Type}
	}
	if err := component.Label(daemonBridgeOrigin(call).Act, self.underHarness(ctx, call), proto, port, label); err != nil {
		return nil, err
	}
	return DaemonListenersStatusOf(component.Status()), nil
}

// listeners.unhide: a port opened to the listeners rule again, a Confirm method.
func (self *DaemonListeners) unhide(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersPortParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	proto, port, err := ParseListenersPort(params.Port)
	if err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	if err := component.Unhide(daemonBridgeOrigin(call).Act, self.underHarness(ctx, call), proto, port); err != nil {
		return nil, err
	}
	return DaemonListenersStatusOf(component.Status()), nil
}

// listeners.confirm: the person's confirmation of this device's own first list, a Confirm method.
func (self *DaemonListeners) confirm(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersConfirmParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	if err := component.Confirm(daemonBridgeOrigin(call).Act, self.underHarness(ctx, call)); err != nil {
		return nil, err
	}
	return DaemonListenersStatusOf(component.Status()), nil
}

// listeners.map: "map it" on an enclave's container socket, a Confirm method (listeners_enclave.go's map it row).
func (self *DaemonListeners) mapIt(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersMapParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	proto, port, err := ParseListenersPort(params.Port)
	if err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	viewer, err := component.Viewer()
	if err != nil {
		return nil, err
	}
	enclaveId, err := viewer.resolveDevice(ctx, params.Device)
	if err != nil {
		return nil, err
	}
	run, err := component.Map(ctx, daemonBridgeOrigin(call).Act, self.underHarness(ctx, call), enclaveId, proto, port, self.args.RootSession)
	if err != nil {
		return nil, err
	}
	return &DaemonListenersMapReply{ExitCode: run.ExitCode}, nil
}

// A port as a person writes it, "<port>", "<port>/tcp" or "<port>/udp", as its protocol and number.
func ParseListenersPort(text string) (protocol.ListenersProtocol, uint16, error) {
	portText, proto := text, protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	if cut, isUdp := strings.CutSuffix(text, "/udp"); isUdp {
		portText, proto = cut, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	} else if cut, isTcp := strings.CutSuffix(text, "/tcp"); isTcp {
		portText = cut
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return 0, 0, ErrDaemonListenersParams
	}
	return proto, uint16(port), nil
}

// What a status shows: its waits and fix in words (§26.6's acts and where each is made).
func DaemonListenersStatusOf(status *ListenersPublishStatus) *DaemonListenersStatusReply {
	reply := &DaemonListenersStatusReply{
		Bound:        status.Bound,
		Withheld:     listenersWithheldWords[status.Withheld],
		Network:      status.Network,
		ListsSockets: status.ListsSockets,
		Confirmed:    status.Confirmed,
		ListedCount:  status.ListedCount,
	}
	if !status.LandedAt.IsZero() {
		reply.LandedMs = status.LandedAt.UnixMilli()
	}
	// each act a person makes before the list is published
	act := func(on string) string {
		return heldWaitOn(&HarnessWait{Row: "K-79", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: on}, status.LandedAt)
	}
	switch {
	case !status.Bound:
		reply.Waits, reply.Fix = "its bridge, which lists this device once the network's config follower stands", "ur daemon starts it"
	case status.Withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE && status.Network:
		reply.Waits = act("an Owner's or Admin's acknowledgment of listeners:publish for the network")
		reply.Fix = "ur disclosures ack listeners:publish --network, on an Owner's or Admin's device"
	case status.Withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE:
		reply.Waits = act("its person's acknowledgment of listeners:publish")
		reply.Fix = "ur listeners, or ur disclosures ack listeners:publish, at a terminal; or the app's Listeners section"
	case status.Withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK:
		reply.Waits = act("an Owner's or Admin's acknowledgment of listeners:publish for the network")
		reply.Fix = "ur disclosures ack listeners:publish --network, on an Owner's or Admin's device"
	case status.Withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE:
		reply.Waits = act("its person's confirmation of this device's own first list")
		reply.Fix = "ur listeners at this device's terminal, or the desktop app's Listeners section"
	case status.Withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN:
		reply.Waits, reply.Fix = "nothing: its person hid this device", "ur listeners unhide device"
	case status.Withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK:
		reply.Waits, reply.Fix = "nothing: the network's listeners block leaves this device out", "an admin's policy change"
	}
	return reply
}

// A device's reply from its view, its own-view entries kept only where all.
func daemonListenersDeviceOf(device *ListenersDeviceView, all bool) *DaemonListenersDevice {
	reply := &DaemonListenersDevice{
		SidecarId:   device.SidecarId,
		ClientName:  device.ClientName,
		PrivateName: device.PrivateName,
		Group:       string(device.Group),
		TagIds:      device.TagIds,
		Listed:      device.Listed,
		AskedLive:   device.AskedLive,
		Withheld:    listenersWithheldWords[device.Withheld],
		Truncated:   device.Truncated,
		Suspended:   device.Suspended,
		Entries:     []*DaemonListenersEntry{},
	}
	if device.MemberId != (Id{}) {
		memberId := device.MemberId
		reply.MemberId = &memberId
	}
	if device.Address.IsValid() {
		reply.Address = device.Address.String()
	}
	if !device.Updated.IsZero() {
		reply.UpdatedMs, reply.AgeMs = device.Updated.UnixMilli(), device.Age.Milliseconds()
	}
	if device.Badge.Kind != "" {
		reply.Badge = daemonListenersBadgeOf(device.Badge)
	}
	for _, entryView := range device.Entries {
		entry := entryView.Entry
		if !all && entry.GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED {
			continue
		}
		reply.Entries = append(reply.Entries, &DaemonListenersEntry{
			Kind:                     listenersKindWords[entry.GetKind()],
			Protocol:                 listenersProtocolWords[entry.GetProto()],
			Port:                     entry.GetPort(),
			Endpoint:                 entryView.Endpoint,
			Named:                    entryView.Named,
			ListingDeviceDescription: entry.GetDesc(),
			DescriptionBy:            listenersSourceWords[entry.GetDescBy()],
			Target:                   entry.GetTarget(),
			To:                       entry.GetTo(),
			UntilMs:                  entry.GetUntil(),
			Shared:                   entry.GetShared(),
			Shadowed:                 entry.GetShadowed(),
			V4Uncertain:              entry.GetV4Uncertain(),
			OwnView:                  listenersOwnViewWords[entry.GetOwnView()],
			Badge:                    daemonListenersBadgeOf(entryView.Badge),
		})
	}
	return reply
}

// A badge's reply.
func daemonListenersBadgeOf(badge ListenersBadge) *DaemonListenersBadge {
	reply := &DaemonListenersBadge{
		Kind:    string(badge.Kind),
		Admits:  string(badge.Admits),
		Fix:     string(badge.Fix),
		Ask:     badge.Ask,
		Waiting: listenersWithheldWords[badge.Waiting],
		MapIt:   badge.MapIt,
	}
	if 0 < len(badge.GrantId) {
		reply.GrantId = hex.EncodeToString(badge.GrantId)
	}
	return reply
}

// What a daemon host binds a network's listeners component over beside what its Sidecar holds (the file's bind row):
// what only the daemon and the device role know, which cli supplies.
type ListenersDaemonHostArgs struct {
	// The OS's tables (NewListenersDiscoverer's); nil where this OS shows none, so the host lists no sockets.
	Discoverer ListenersDiscoverer
	// The device role's listed set, cli's adapter to device.Bridge.SetListedPorts and RemoveListedPorts. Nil lists
	// nothing to the hook, so the listeners rule admits no flow here.
	Sink ListenersHookSink
	// The hook's own evaluation, cli's adapter to device.BridgeListenerReach. Nil leaves no entry reachable in the
	// viewer.
	Reach ListenersReachFunction
	// This host's interface addresses, which the root does not read: a target there is on the host. Nil reads none.
	InterfaceAddresses func() []netip.Addr
	// The daemon's forwards for the network (DaemonBridges.Forwards). Nil reads none.
	Forwards func() []*DaemonBridgeForwardStatus
	// Claims this desktop's overlay address where it holds none, as ur tun ip auto would. Nil claims none.
	ClaimAddress func(ctx context.Context) error
	// Whether ur tun carries the network now. Nil reads it does not.
	Overlay func() bool
	// The network's discovery component, whose one hide set the list shares (D-LSTN-12) and whose view List joins into
	// its device rows as lan_devices (QD-1863; its OnView calls the component's LanDevicesChanged); nil keeps the
	// component's own hides alone and lists no LAN device.
	Discovery *BridgeDiscoveryComponent
	// Hears each set the hook takes, so discovery's view follows it (§26.8). Nil for none.
	OnListed func(set *ListenersListedSet)
	// On an enclave's daemon, its agents' container (§26.4's Enclaves; ListenersContainerOf), whose namespace's sockets
	// its own view lists for its sponsor beside the Discoverer's; nil on any other host.
	Container ListenersContainer
	// The host runs an enclave's SSH server (§12.4), listed ssh at port 22, and it admits no one, the indexer enclave's
	// (§11.10).
	SshServer     bool
	SshAdmitsNone bool
}

// Binds this Sidecar's listeners component to its daemon host (the file's bind row) and serves the live ask; the answer
// unbinds both. ErrListenersBound while a host is bound.
func (self *Sidecar) BindListenersDaemon(args *ListenersDaemonHostArgs) (func(), error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no daemon host", errInvalidSettings)
	}
	component, err := self.Listeners()
	if err != nil {
		return nil, err
	}
	var labels ListenersLabelStore
	var lanDevices func() map[Id][]*ListenersAppLanDevice
	if args.Discovery != nil {
		labels = &listenersDiscoveryLabels{own: component.ownLabels(), discovery: args.Discovery}
		lanDevices = args.Discovery.LanDevices
	}
	discoverer := args.Discoverer
	if args.Container != nil {
		// an enclave's daemon: its own namespaces' tables and its agents' container's
		if discoverer, err = NewListenersEnclaveDiscoverer(args.Discoverer, args.Container, component.settings, component.log); err != nil {
			return nil, err
		}
	}
	unbind, err := component.Bind(&ListenersHost{
		Discoverer: discoverer,
		Inputs: func() *ListenersInputs {
			return self.listenersDaemonInputs(args)
		},
		Sink:         args.Sink,
		ClaimAddress: args.ClaimAddress,
		Labels:       labels,
		OnListed:     args.OnListed,
		Reach:        args.Reach,
		Overlay:      args.Overlay,
		LanDevices:   lanDevices,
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

// The host's own state at one build (ListenersHost.Inputs): the bridge compile's maps, overlay addresses and rule 0's
// binds, the forwards with their targets' client names from the compile's names, the sockets' listens and the tls
// publishes, beside the interfaces' addresses. Reads no I/O: each part is what its component holds now.
func (self *Sidecar) listenersDaemonInputs(args *ListenersDaemonHostArgs) *ListenersInputs {
	inputs := &ListenersInputs{SshServer: args.SshServer, SshAdmitsNone: args.SshAdmitsNone}
	if args.InterfaceAddresses != nil {
		for _, addr := range args.InterfaceAddresses() {
			inputs.LocalAddresses = append(inputs.LocalAddresses, addr.Unmap())
		}
	}
	var state *bridge.BridgeState
	rules := &bridge.BridgeRules{}
	if component := self.bridgeComponent(); component != nil {
		if compiled := component.Compiled(); compiled != nil && compiled.State != nil {
			if err := proto.Unmarshal(compiled.State.GetRules(), rules); err == nil {
				state = compiled.State
			}
		}
	}
	if state != nil {
		inputs.Maps = rules.GetMaps()
		inputs.DaemonListeners = state.GetDaemonListeners()
		for _, address := range rules.GetAddresses() {
			inputs.LocalAddresses = append(inputs.LocalAddresses, bridgeRuleAddress(address))
		}
	}
	if args.Forwards != nil {
		for _, forward := range args.Forwards() {
			if listed := listenersForwardOf(forward, state, rules); listed != nil {
				inputs.Forwards = append(inputs.Forwards, listed)
			}
		}
	}
	if sockets := self.socketComponent(); sockets != nil {
		inputs.Socks = ListenersSocksOf(sockets.Listens(), nil)
	}
	if tls := self.tlsComponent(); tls != nil {
		inputs.Publishes = ListenersPublishesOf(tls.Publishes())
	}
	return inputs
}

// An overlay address as the compile holds it, a big-endian IPv4.
func bridgeRuleAddress(address uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(address >> 24), byte(address >> 16), byte(address >> 8), byte(address)})
}

// A daemon forward as the list holds it: its listener's port and binds, its protocol, its end and where it carries
// each connection, `<client>:<port>` by the compile's names where its target holds a named overlay address, else
// `<sidecar id>:<port>`. Nil for a forward with no listener yet or of no protocol the list takes.
func listenersForwardOf(forward *DaemonBridgeForwardStatus, state *bridge.BridgeState, rules *bridge.BridgeRules) *ListenersForward {
	proto, ok := listenersWordValue(listenersProtocolWords, forward.Protocol)
	if !ok || forward.LocalPort <= 0 || 65535 < forward.LocalPort || forward.Port == 0 || 65535 < forward.Port {
		return nil
	}
	listed := &ListenersForward{Protocol: proto, Port: uint16(forward.LocalPort)}
	for _, local := range forward.LocalAddresses {
		if bind, err := netip.ParseAddrPort(local); err == nil {
			listed.Binds = append(listed.Binds, bind.Addr().Unmap())
		}
	}
	if 0 < forward.ExpiresMs {
		listed.Until = time.UnixMilli(forward.ExpiresMs)
	}
	target := forward.Target.String()
	if name, ok := listenersSidecarName(forward.Target, state, rules); ok {
		target = name
	}
	listed.To = target + ":" + strconv.FormatUint(uint64(forward.Port), 10)
	return listed
}

// A sidecar's client name as the compile holds it: the name its overlay address takes in the state's names, its
// address the /32 overlay entry the router links to it by. False where either is not there.
func listenersSidecarName(sidecarId Id, state *bridge.BridgeState, rules *bridge.BridgeRules) (string, bool) {
	if state == nil {
		return "", false
	}
	for _, entry := range rules.GetEntries() {
		prefix := entry.GetPrefix()
		if entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || prefix.GetLength() != 32 {
			continue
		}
		for _, link := range entry.GetLinks() {
			if len(link.GetRuleId()) != 0 || !bytes.Equal(link.GetTargetSidecarId(), sidecarId.Bytes()) {
				continue
			}
			for name, address := range state.GetNames() {
				if address == prefix.GetAddress() {
					return name, true
				}
			}
		}
	}
	return "", false
}

// The listeners' labels joined with discovery's one hide set (the file's hides row): labels from the component's own
// store, hides read from both and written to discovery's, an unhide clearing both.
type listenersDiscoveryLabels struct {
	own       *ListenersLabels
	discovery *BridgeDiscoveryComponent
}

// The transport words discovery's set keys a protocol by.
func listenersDiscoveryTransport(proto protocol.ListenersProtocol) string {
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		return "udp"
	}
	return "tcp"
}

// See ListenersLabelSet.
func (self *listenersDiscoveryLabels) Label(proto protocol.ListenersProtocol, port uint16) (*ListenersLabel, bool) {
	return self.own.Label(proto, port)
}

// See ListenersLabelSet: discovery's set, which reads the device hidden too, or the component's own.
func (self *listenersDiscoveryLabels) HidesPort(proto protocol.ListenersProtocol, port uint16) bool {
	return self.discovery.HidesPort(listenersDiscoveryTransport(proto), port) || self.own.HidesPort(proto, port)
}

// See ListenersLabelSet: hidden while discovery's set is not in hand.
func (self *listenersDiscoveryLabels) HidesDevice() bool {
	hidden, ready := self.discovery.HidesDevice()
	return hidden || !ready || self.own.HidesDevice()
}

// See ListenersLabelsReady.
func (self *listenersDiscoveryLabels) LabelsReady() bool {
	_, ready := self.discovery.HidesDevice()
	return ready
}

// See ListenersLabelStore.
func (self *listenersDiscoveryLabels) SetLabel(proto protocol.ListenersProtocol, port uint16, label *ListenersLabel) error {
	return self.own.SetLabel(proto, port, label)
}

// See ListenersLabelStore: a hide into discovery's set; an unhide out of both.
func (self *listenersDiscoveryLabels) SetHidden(proto protocol.ListenersProtocol, port uint16, hidden bool) error {
	value := strconv.FormatUint(uint64(port), 10)
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		value += "/udp"
	}
	if err := self.discovery.Set(DaemonBridgeDiscoveryHide, value, !hidden); err != nil {
		return err
	}
	if hidden {
		return nil
	}
	return self.own.SetHidden(proto, port, false)
}

// See ListenersLabelStore: the device hidden in discovery's set; shown again in both.
func (self *listenersDiscoveryLabels) SetDeviceHidden(hidden bool) error {
	if err := self.discovery.Set(DaemonBridgeDiscoveryHide, DaemonBridgeDiscoveryDevice, !hidden); err != nil {
		return err
	}
	if hidden {
		return nil
	}
	return self.own.SetDeviceHidden(false)
}

// Discovery's one hide set changed (BridgeDiscoveryArgs.HidesChanged): the list is built again, a hide's write at once.
func (self *ListenersComponent) HideSetChanged(hidden bool) {
	self.rebuild(hidden)
}
