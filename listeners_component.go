//go:build !ios_extension && !sidecar_http

// The listeners component (DESIGN-COMPUTE §26.5, §26.6, §3.3; R-LSTN-3, R-LSTN-4, R-LSTN-7, D-LSTN-4, D-LSTN-10, IC-21,
// CF-20; LSTN-M13-10): a compute component every Sidecar of the daemon and the sdk holds (registerComputeComponent), one
// a network, which publishes this device's list once its host binds it.
//
//	bind      a host binds what only it knows (ListenersHost): the OS's tables where it lists sockets, its own maps,
//	          forwards, sock and tls entries, rule 0's binds and addresses, the hook's sink, and on a desktop the claim
//	          of its overlay address; the daemon beside each network's bridge (LSTN-M13-13), the apps from their
//	          bridge status (LSTN-M13-14). Until a host binds, nothing is listed and nothing is written. Bind starts
//	          the poll (ListenersPoller), the publisher (listeners_publish.go) and the watch below before any reader or
//	          the close can find the binding, and its unbind ends them; one host at a time
//	build     each dump, each change the host names (Changed), each label or hide and each change of the gate's inputs
//	          rebuild the list: BuildListenersList over the last dump and the host's own state, then the gate
//	          (listeners_gate.go), which withholds the whole file where it must
//	watch     one goroutine reads listeners:publish's acknowledgments every AcknowledgmentRecheckInterval, and at once
//	          after a Confirm, and rebuilds where they changed; and once a desktop holds both the acknowledgment and
//	          the person's confirmation of its first list here, it claims the desktop's overlay address where it holds
//	          none (ListenersHost.ClaimAddress, as ur tun ip auto would claim one), retried each
//	          AddressClaimRetryInterval after a failure; an app device binds no claim and claims none (owner decision
//	          484)
//	acts      Confirm, Label and Unhide, and HideDevice's unhide, open an entry or a device to the network, so each is
//	          the person's confirmed act alone, never MCP, a hook, a run or a caller with a harness process among its
//	          ancestors (§26.6); Hide and HideDevice's hide take effect at once from any caller, and their write goes
//	          out at once. Each is the device's own sealed state: the labels and hides in the listeners store's
//	          labels.json (ListenersLabels) or, on a daemon, discovery's one hide set the host binds (D-LSTN-12), and
//	          the confirmation in its confirmed.json
//	ask       DumpNow, the live ask's (LSTN-M13-12): a dump at once, then the list as it would publish it and the own
//	          view; a write follows on the schedule where it changed
//	view      the component's viewer of the network's lists (Viewer, listeners_view.go) takes the bound host's reach
//	          function and overlay, and this device's own list from the newest build, its entries before the gate; a
//	          build that moves what this device's own view shows is told to every open view, as a file written is
//	alone     ViewAlone opens that viewer with no host, for a browser's page, which has no ports and no overlay of its
//	          own (listeners_view_alone.go); one of the two at a time
//
// Nothing of a dump reaches a log but counts (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The component's name, and its sealed store's directory and class.
const (
	listenersComponentName = "listeners"
	listenersStoreName     = "listeners"
)

var (
	// No host is bound, so this device lists nothing yet.
	ErrListenersUnbound = errors.New("listeners: no host is bound to list this device's listeners")
	// A host is bound already: one host at a time.
	ErrListenersBound = errors.New("listeners: a host is bound already")
)

// Where the labels and hides are kept: ListenersLabels, or on a daemon discovery's one hide set joined to them
// (D-LSTN-12; LSTN-M13-13).
type ListenersLabelStore interface {
	ListenersLabelSet
	// Sets the person's label for proto and port, or clears it with nil.
	SetLabel(proto protocol.ListenersProtocol, port uint16, label *ListenersLabel) error
	// Hides proto and port, or with hidden false unhides it.
	SetHidden(proto protocol.ListenersProtocol, port uint16, hidden bool) error
	// Hides the device whole, or with hidden false unhides it.
	SetDeviceHidden(hidden bool) error
}

// Optional beside ListenersLabelStore: whether its hides are in hand. A store that is not, as a daemon's join with
// discovery's hide set before discovery has read it (listeners_daemon.go), holds back every write until it is, and
// reads its device hidden meanwhile.
type ListenersLabelsReady interface {
	LabelsReady() bool
}

// The labels a build reads are in hand: a store that does not say is.
func listenersLabelsReady(labels ListenersLabelStore) bool {
	ready, ok := labels.(ListenersLabelsReady)
	return !ok || ready.LabelsReady()
}

// What a host binds the component to (the file's bind row).
type ListenersHost struct {
	// The OS's tables, which the component's poll takes and closes with its unbind; nil on a device that lists no
	// sockets, a phone or the browser (R-LSTN-9), which then needs no confirmation of its first list.
	Discoverer ListenersDiscoverer
	// The host's own state at each build: Maps, LocalAddresses, Forwards, Socks, Publishes, DaemonListeners and
	// SshServer. The component sets SidecarId, Now, Dump and Labels over it. Called on the publisher's loop; it must
	// not block. Nil holds none.
	Inputs func() *ListenersInputs
	// The device role's listed set; nil lists nothing to a hook, so the listeners rule admits no flow here.
	Sink ListenersHookSink
	// Claims this device's overlay address where it holds none, as ur tun ip auto would: a desktop's. Nil on an app
	// device, which claims none (owner decision 484).
	ClaimAddress func(ctx context.Context) error
	// The labels and hides the list reads and the acts write: discovery's one hide set on a daemon (D-LSTN-12). Nil
	// keeps the component's own, in its sealed store.
	Labels ListenersLabelStore
	// Called with each set the hook takes, an addition as its write lands and a removal at once, so DESIGN §17.7.1's
	// DNS-SD view follows the same set (§26.8; ListenersListedSet.DiscoveryEntries). On the publisher's loop; it must not
	// block. Nil for none.
	OnListed func(set *ListenersListedSet)
	// The hook's own evaluation of a viewer's badge (device's BridgeListenerReach), which cli and the sdk link and the
	// root may not (D-SDK-20): the viewer's. Nil evaluates nothing, so no entry another device lists reads reachable.
	Reach ListenersReachFunction
	// Whether this device can send into the overlay now: ur tun up on a desktop, the app's VPN on. Nil reads it cannot,
	// so the viewer shows every overlay entry not from here.
	Overlay func() bool
	// The LAN devices each host shares that this viewer may reach, by the host's sidecar id, as DESIGN §17.7.1's
	// discovery holds its watch answers now (BridgeDiscoveryComponent.LanDevices; QD-1863): a ur daemon's, which List
	// joins into its device rows as lan_devices. Called as List answers; it must not block. Nil on a phone, which holds
	// no DNS-SD view, so its rows carry none.
	LanDevices func() map[Id][]*ListenersAppLanDevice
}

// What NewListenersComponent takes.
type ListenersComponentArgs struct {
	// This device's sidecar id, false before it has one; read as a host binds.
	SidecarId func() (Id, bool)
	// Nil is DefaultListenersSettings.
	Settings *ListenersSettings
	// Nil reads real time.
	Clock Clock
	// Nil is the default logger.
	Log Logger
	// The local support log; nil drops events.
	SupportLog SupportLogWriter
	// The listeners' sealed store, read as it is first needed, since a Sidecar enrolls after it starts.
	Store func() (SidecarStore, error)
	// listeners:publish's acknowledgments. Nil reads none standing, so a device withholds disclosure.
	Acknowledgments ListenersAcknowledgments
	// The network's listeners block. Nil reads no state, so nothing publishes.
	Network ListenersNetworkPolicy
	// Where the file goes. Nil writes nothing, every write failing.
	Files ListenersFileWriter
	// What the viewer reads (listeners_view.go): the network's config and its listeners repo. Either nil leaves the
	// component no viewer.
	ViewNetwork ListenersViewNetwork
	ViewFiles   ListenersViewFiles
	// Raises the viewer's listeners_alarm; nil drops it.
	Emit SidecarEventFunction
	// What the viewer asks a host live with (listeners_ask.go). Nil leaves the viewer no live ask.
	Ask ListenersAsker
	// Runs "map it"'s command on an enclave as root where Map is given no session of its own (listeners_enclave_session.go).
	// Nil runs none, so a map refuses.
	RootSession ListenersRootSession
	// What Bridge's blocked endpoint plans a rule over and adds it with (listeners_rule_plan.go). Nil plans and adds
	// none.
	Rules ListenersRules
	// What a person asks for access to a blocked entry through (listeners_access.go). Nil asks for none.
	Access ListenersAccessRequests
}

// A host's binding: what Bind started. Bind sets every field before it publishes the binding, and none changes after, so
// whoever finds it (currentBinding) finds its poll, its publisher and its watch running and reads it with no lock; only
// its end (unbound) comes later.
type listenersBinding struct {
	host      *ListenersHost
	sidecarId Id
	labels    ListenersLabelStore
	ctx       context.Context
	cancel    context.CancelFunc
	// nil where the host lists no sockets
	poller    *ListenersPoller
	publisher *listenersPublisher
	// woken after a Confirm, holding at most one wake
	watchWake chan struct{}
	watchDone chan struct{}
	// the host's unbind and the component's close each end the binding; the first does
	unbound sync.Once
}

// The listeners component (the file's comment).
type ListenersComponent struct {
	args         *ListenersComponentArgs
	settings     *ListenersSettings
	clock        Clock
	log          Logger
	confirmation *listenersConfirmation
	// nil where the args name no network or repo to view
	viewer *ListenersViewer
	// one disclosure prompt's read and record of its moments at a time (listeners_app.go)
	promptLock sync.Mutex
	// see onSocketsRead
	socketsReadCallbacks *CallbackList[func()]

	stateLock sync.Mutex
	// the component's own labels, opened as first needed
	labels  *ListenersLabels
	binding *listenersBinding
	// the view with no host, in place of a binding (ViewAlone); nil for none
	alone *listenersViewAlone
	// such a view ended and nothing took its place, so what it showed is not current
	aloneOver bool
	// the newest acknowledgment read, nil before the first; closed once the first is
	ack      *ListenersAck
	ackReady chan struct{}
	ackKnown bool // the newest reading succeeded, so its withholding can be reported
	// the overlay address claimed on this desktop, and the last claim's start
	addressClaimed bool
	lastClaimAt    time.Time
	closed         bool
	// the watch's rounds, a reading and its claim each, begun and ended; closed as each ends, and replaced
	watchRoundsBegun uint64
	watchRoundsEnded uint64
	watchRoundEnded  chan struct{}
	// the rules PlanRule planned and AddRule has not taken, by plan id (listeners_rule_plan.go)
	rulePlans map[string]*listenersRulePlanHeld
	// held by the one ask for access, or its cancel, that runs (listeners_access.go)
	accessTurn chan struct{}
}

// A component over args, bound to no host yet.
func NewListenersComponent(args *ListenersComponentArgs) (*ListenersComponent, error) {
	if args == nil || args.SidecarId == nil {
		return nil, fmt.Errorf("%w: a listeners component needs its sidecar id", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultListenersSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	component := &ListenersComponent{
		args:                 args,
		settings:             settings,
		clock:                clock,
		log:                  loggerOrDefault(args.Log),
		confirmation:         &listenersConfirmation{store: args.Store},
		ackReady:             make(chan struct{}),
		watchRoundEnded:      make(chan struct{}),
		socketsReadCallbacks: NewCallbackList[func()](),
		accessTurn:           make(chan struct{}, 1),
	}
	if args.ViewNetwork != nil && args.ViewFiles != nil {
		viewer, err := NewListenersViewer(&ListenersViewerArgs{
			ViewerId: args.SidecarId,
			Settings: settings,
			Clock:    clock,
			Log:      args.Log,
			Network:  args.ViewNetwork,
			Files:    args.ViewFiles,
			Reach: func() ListenersReachFunction {
				if binding := component.currentBinding(); binding != nil {
					return binding.host.Reach
				}
				if alone := component.currentAlone(); alone != nil {
					return alone.reach
				}
				return nil
			},
			Overlay: component.overlayNow,
			Own:     component.ownList,
			Emit:    args.Emit,
			Ask:     args.Ask,
			DumpOwn: func(ctx context.Context) error {
				_, err := component.DumpNow(ctx)
				return err
			},
		})
		if err != nil {
			return nil, err
		}
		component.viewer = viewer
	}
	return component, nil
}

// Registers the listeners component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(listenersComponentName, newSidecarListenersComponent, func(component *ListenersComponent) {
		component.Close()
	})
}

// The component on sidecar: its identity, settings, clock and log, the listeners directory of its sealed store, CTRUST's
// acknowledgments, its config follower's listeners block and its evs client's listeners repo, each read at use.
func newSidecarListenersComponent(sidecar *Sidecar) (*ListenersComponent, error) {
	return NewListenersComponent(&ListenersComponentArgs{
		SidecarId: func() (Id, bool) {
			identity := sidecar.Identity()
			if identity == nil {
				return Id{}, false
			}
			return identity.SidecarId, true
		},
		Settings:   sidecar.settings.Listeners,
		Clock:      sidecar.clock,
		Log:        sidecar.log,
		SupportLog: sidecar.settings.SupportLog,
		Store: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(listenersStoreName, listenersStoreName)
		},
		Acknowledgments: &listenersSidecarAcknowledgments{sidecar: sidecar},
		Network:         &listenersSidecarNetworkPolicy{sidecar: sidecar},
		Files:           &listenersSidecarFiles{sidecar: sidecar},
		ViewNetwork:     newListenersAppNetwork(sidecar),
		ViewFiles:       &listenersSidecarViewFiles{sidecar: sidecar, settings: listenersSettingsOrDefault(sidecar.settings.Listeners)},
		Emit:            sidecar.emitEvent,
		Ask:             &listenersSidecarAsker{sidecar: sidecar, settings: listenersSettingsOrDefault(sidecar.settings.Listeners)},
		RootSession:     newListenersRootSession(sidecar),
		Rules:           &listenersSidecarRules{sidecar: sidecar},
		Access:          &listenersSidecarAccess{sidecar: sidecar},
	})
}

// settings, or DefaultListenersSettings where nil.
func listenersSettingsOrDefault(settings *ListenersSettings) *ListenersSettings {
	if settings == nil {
		return DefaultListenersSettings()
	}
	return settings
}

// This Sidecar's listeners component, or why it has none.
func (self *Sidecar) Listeners() (*ListenersComponent, error) {
	return sidecarComputeComponent[ListenersComponent](self, listenersComponentName)
}

// The component's own labels, opened from its store at the first call, outside every lock: a file that does not read
// hides the device whole until the person's own unhide (ListenersLabels' header), and a store that does not open hides it
// too. Of two first calls racing, the first kept wins.
func (self *ListenersComponent) ownLabels() *ListenersLabels {
	held := func() *ListenersLabels {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.labels
	}()
	if held != nil {
		return held
	}
	var store SidecarStore
	var err error
	if self.args.Store != nil {
		store, err = self.args.Store()
	}
	labels, openErr := OpenListenersLabels(store, self.settings)
	if err != nil {
		// no store reads as a file that does not read: hidden whole, the closed direction
		labels.stateErr = err
	}
	if (err != nil || openErr != nil) && self.log.V(1).Enabled() {
		self.log.Infof("[listeners] the labels do not read; the device is hidden until its person unhides it")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.labels == nil {
		self.labels = labels
	}
	return self.labels
}

// The labels the list reads and the acts write: the bound host's, else the component's own.
func (self *ListenersComponent) labelStore() ListenersLabelStore {
	binding := self.currentBinding()
	if binding != nil {
		return binding.labels
	}
	return self.ownLabels()
}

// The binding in force, nil for none.
func (self *ListenersComponent) currentBinding() *listenersBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.binding
}

// Binds host (the file's bind row) and starts listing; the returned function unbinds it, ending the poll, the publisher
// and the watch. ErrListenersBound while another host is bound, or a view stands alone. A refused host is left as it
// came: nothing of it was started, and its Discoverer is its caller's to close.
func (self *ListenersComponent) Bind(host *ListenersHost) (func(), error) {
	if host == nil {
		return nil, fmt.Errorf("%w: no host", errInvalidSettings)
	}
	sidecarId, ok := self.args.SidecarId()
	if !ok {
		return nil, ErrSidecarNoIdentity
	}
	labels := host.Labels
	if labels == nil {
		labels = self.ownLabels()
	}
	writer := self.args.Files
	if writer == nil {
		writer = listenersNoFiles{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	binding := &listenersBinding{
		host:      host,
		sidecarId: sidecarId,
		labels:    labels,
		ctx:       ctx,
		cancel:    cancel,
		watchWake: make(chan struct{}, 1),
		watchDone: make(chan struct{}),
	}
	testHookBarrier("listeners_component.bind.before", sidecarId.String())
	// the binding is started and published in one hold of the lock, so whoever finds it, a reader or the close, finds it
	// whole. Starting it waits on nothing and calls nothing of the host's: each part runs on a goroutine of its own, which
	// waits for the lock as it first needs the component
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.closed:
			return fmt.Errorf("%w: %s: %w", ErrComputeComponentUnavailable, listenersComponentName, ErrSidecarClosed)
		case self.binding != nil, self.alone != nil:
			return ErrListenersBound
		}
		if host.Discoverer != nil {
			// first, since it alone may be refused
			poller, err := NewListenersPoller(ctx, &ListenersPollerArgs{
				Discoverer: host.Discoverer,
				OnDump: func(dump *ListenersDump) {
					// through the lock, since the first dump may end before the publisher is made
					self.rebuild(false)
					for _, callback := range self.socketsReadCallbacks.Get() {
						callback()
					}
				},
				Clock:    self.clock,
				Log:      self.log,
				Settings: self.settings,
			})
			if err != nil {
				return err
			}
			binding.poller = poller
		}
		binding.publisher = newListenersPublisher(ctx, &listenersPublisherArgs{
			build: func(now time.Time) *listenersPublication {
				return self.build(binding, now)
			},
			writer:   writer,
			sink:     host.Sink,
			onListed: host.OnListed,
			onViewChanged: func() {
				// this device's own list moved: every open view is told, off the loop, since a view's listener may read
				// the list, which waits for the loop
				if self.viewer != nil {
					go self.viewer.changed()
				}
			},
			settings:   self.settings,
			clock:      self.clock,
			log:        self.log,
			supportLog: SupportLogOrNone(self.args.SupportLog),
		})
		go self.watch(binding)
		self.binding, self.aloneOver = binding, false
		return nil
	}()
	if err != nil {
		cancel()
		return nil, err
	}
	testHookBarrier("listeners_component.bind.after", sidecarId.String())
	return func() { self.unbind(binding) }, nil
}

// Ends binding's poll, publisher and watch, and forgets it, once: the poll's end closes the host's discoverer, whose
// second close could close a descriptor the process has reused since.
func (self *ListenersComponent) unbind(binding *listenersBinding) {
	binding.unbound.Do(func() { self.unbindOnce(binding) })
}

// unbind's work.
func (self *ListenersComponent) unbindOnce(binding *listenersBinding) {
	binding.cancel()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.binding == binding {
			self.binding = nil
		}
	}()
	if binding.poller != nil {
		binding.poller.Close()
	}
	binding.publisher.Close()
	<-binding.watchDone
}

// Unbinds the host, ends the viewer's lease and refuses every later Bind and view: the Sidecar's close. Where the view
// stood alone, its open views are told, and read that it is over.
func (self *ListenersComponent) Close() {
	binding, alone := func() (*listenersBinding, *listenersViewAlone) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		return self.binding, self.alone
	}()
	if binding != nil {
		self.unbind(binding)
	}
	if self.viewer != nil {
		if alone != nil {
			self.endAlone(alone)
		}
		self.viewer.close()
	}
}

// One build at now (the file's build row), on the publisher's loop.
func (self *ListenersComponent) build(binding *listenersBinding, now time.Time) *listenersPublication {
	inputs := &ListenersInputs{}
	if binding.host.Inputs != nil {
		if held := binding.host.Inputs(); held != nil {
			copied := *held
			inputs = &copied
		}
	}
	inputs.SidecarId = binding.sidecarId
	inputs.Now = now
	inputs.Labels = binding.labels
	inputs.Dump = nil
	if binding.poller != nil {
		inputs.Dump = binding.poller.Last()
	}
	list := BuildListenersList(inputs, self.settings)
	// the acknowledgment and whether one has been read at all, in one reading, so a build never pairs a gate read
	// before the first reading with the readiness of one after it
	ack, ackRead, ackKnown := self.currentAck()
	publishes, policyKnown := false, false
	if self.args.Network != nil {
		held, err := self.args.Network.Publishes(now)
		policyKnown = err == nil
		publishes = policyKnown && held
	}
	// A daemon's hides becoming ready during the build can leave an earlier fail-closed hide in the file.
	labelsWereReady := self.args.SupportLog != nil && listenersLabelsReady(binding.labels)
	withheld := listenersGate(&listenersGateInput{
		ack:          ack,
		now:          now,
		listsSockets: binding.host.Discoverer != nil,
		confirmed:    self.confirmation.Confirmed(),
		hiddenDevice: binding.labels.HidesDevice(),
		publishes:    publishes,
	})
	file := listenersWithheldFile(list.File, withheld)
	listed := list.Listed
	if withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED {
		listed = nil
	}
	// when this build changes by time alone: the first end of an entry, a map's leaving the list and the hook as it ends,
	// and a grace's end, at which the acknowledgment stands no more
	changesAt := listenersFirstEnd(list, now)
	if ack.standsAt(now) && !ack.GraceEnd.IsZero() {
		changesAt = listenersEarlier(changesAt, ack.GraceEnd)
	}
	publication := newListenersPublication(file, list.Own, listed, changesAt)
	// nothing is written before the gate's inputs, and the hides a daemon reads in discovery's set, are in hand
	publication.ready = ackRead && listenersLabelsReady(binding.labels)
	publication.waitKnown = publication.ready && ackKnown && labelsWereReady &&
		self.supportWaitKnown(binding.labels, withheld, policyKnown)
	publication.whole = list.File
	publication.viewKey = listenersViewKeyOf(publication)
	return publication
}

// The first end after now of an entry the list holds, in its file or its own view: a map's, a forward's or a tls name's.
// Zero for none.
func listenersFirstEnd(list *ListenersList, now time.Time) time.Time {
	first := time.Time{}
	take := func(entries []*protocol.ListenersEntry) {
		for _, entry := range entries {
			if until := entry.GetUntil(); until != 0 {
				if end := time.UnixMilli(until); now.Before(end) {
					first = listenersEarlier(first, end)
				}
			}
		}
	}
	take(list.File.GetEntries())
	take(list.Own)
	return first
}

// The earlier of two times, a zero one reading as none.
func listenersEarlier(a time.Time, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero() || a.Before(b):
		return a
	}
	return b
}

// Only report an observed wait. The gate also withholds while an input cannot be read.
func (self *ListenersComponent) supportWaitKnown(labels ListenersLabelStore, withheld protocol.ListenersWithheld, policyKnown bool) bool {
	switch withheld {
	case protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE:
		self.confirmation.stateLock.Lock()
		defer self.confirmation.stateLock.Unlock()
		return self.confirmation.read && !self.confirmation.confirmed
	case protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN:
		verified, ok := labels.(interface{ verifiedDeviceHide() bool })
		return ok && verified.verifiedDeviceHide()
	case protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK:
		return policyKnown
	}
	return true
}

// Whether the sealed local labels record a device hide.
func (self *ListenersLabels) verifiedDeviceHide() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stateErr == nil && self.state.HiddenDevice
}

// The newest acknowledgment, whether a reading has finished, and whether that reading succeeded.
func (self *ListenersComponent) currentAck() (*ListenersAck, bool, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ack == nil {
		return &ListenersAck{}, false, false
	}
	copied := *self.ack
	return &copied, true, self.ackKnown
}

// The watch (the file's watch row): the acknowledgments read again each AcknowledgmentRecheckInterval and at a wake,
// a build asked where they changed, and the desktop's address claimed once both acts stand.
func (self *ListenersComponent) watch(binding *listenersBinding) {
	defer close(binding.watchDone)
	for {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.watchRoundsBegun += 1
		}()
		self.readAck(binding)
		self.claimAddress(binding)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.watchRoundsEnded += 1
			close(self.watchRoundEnded)
			self.watchRoundEnded = make(chan struct{})
		}()
		recheck := make(chan struct{})
		stop := ClockAfterFuncAt(self.clock, self.clock.Now().Add(self.settings.AcknowledgmentRecheckInterval), func() {
			close(recheck)
		})
		select {
		case <-binding.ctx.Done():
			stop()
			return
		case <-binding.watchWake:
		case <-recheck:
		}
		stop()
	}
}

// Reads the acknowledgments once, within AcknowledgmentReadTimeout, and asks for a build where they changed.
func (self *ListenersComponent) readAck(binding *listenersBinding) {
	ack := &ListenersAck{}
	known := false
	if self.args.Acknowledgments != nil {
		ctx, cancel := context.WithTimeout(binding.ctx, self.settings.AcknowledgmentReadTimeout)
		read, err := self.args.Acknowledgments.Publish(ctx)
		cancel()
		if read != nil {
			ack = read
			known = self.args.SupportLog != nil && err == nil
		}
		if err != nil {
			// none stands where they do not read; whose would cover it stays as read
			ack = &ListenersAck{Network: ack.Network}
		}
	}
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ack != nil && *self.ack == *ack && self.ackKnown == known {
			return false
		}
		if self.ack == nil {
			close(self.ackReady)
		}
		self.ack, self.ackKnown = ack, known
		return true
	}()
	if changed {
		binding.publisher.Rebuild(false)
	}
}

// Claims the desktop's overlay address once the person's acknowledgment and its confirmation both stand (the file's
// watch row), once, retried after a failure.
func (self *ListenersComponent) claimAddress(binding *listenersBinding) {
	if binding.host.ClaimAddress == nil || binding.host.Discoverer == nil {
		return
	}
	now := self.clock.Now()
	ack, _, _ := self.currentAck()
	if ack.Network || !ack.standsAt(now) || !self.confirmation.Confirmed() {
		return
	}
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.addressClaimed || (!self.lastClaimAt.IsZero() && now.Before(self.lastClaimAt.Add(self.settings.AddressClaimRetryInterval))) {
			return false
		}
		self.lastClaimAt = now
		return true
	}()
	if !due {
		return
	}
	testHookBarrier("listeners_component.claim.before", "")
	err := binding.host.ClaimAddress(binding.ctx)
	testHookBarrier("listeners_component.claim.after", "")
	if err != nil {
		self.log.Warningf("[listeners] this desktop's overlay address was not claimed; it is tried again")
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.addressClaimed = true
	}()
}

// Asks the binding's publisher for a build, urgent where it follows a hide; nothing while no host is bound.
func (self *ListenersComponent) rebuild(urgent bool) {
	if binding := self.currentBinding(); binding != nil {
		binding.publisher.Rebuild(urgent)
	}
}

// The host's own state changed, a map, a forward, a sock or tls name or an address: the list is built again.
func (self *ListenersComponent) Changed() {
	self.rebuild(false)
}

// The host's hook lost the listed set it held, a rebuilt bridge or a restarted VPN component, which hold none
// (LSTN-M13-14): the set in force goes to its sink whole again on the publisher's loop, retried as any sink call is.
// Nothing while no host is bound.
func (self *ListenersComponent) ResendListed() {
	if binding := self.currentBinding(); binding != nil {
		binding.publisher.Resend()
	}
}

// Records the person's confirmation of this desktop's own first list (§26.6's each desktop's own list), once a network:
// their own confirmed act alone, on /dev/tty or in the app, never a run, MCP or a caller with a harness process among its
// ancestors.
func (self *ListenersComponent) Confirm(origin SidecarActOrigin, harnessAncestor bool) error {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return err
	}
	if err := self.confirmation.Confirm(self.clock.Now()); err != nil {
		return err
	}
	self.rebuild(false)
	if binding := self.currentBinding(); binding != nil {
		select {
		case binding.watchWake <- struct{}{}:
		default:
		}
	}
	return nil
}

// Whether the person has confirmed this device's own first list.
func (self *ListenersComponent) Confirmed() bool {
	return self.confirmation.Confirmed()
}

// Sets the person's label for proto and port, or clears it with nil: their word to the network, so their own confirmed
// act alone (§26.6), as `ur listeners label` on /dev/tty or the app's Label.
func (self *ListenersComponent) Label(origin SidecarActOrigin, harnessAncestor bool, proto protocol.ListenersProtocol, port uint16, label *ListenersLabel) error {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return err
	}
	if err := self.labelStore().SetLabel(proto, port, label); err != nil {
		return err
	}
	self.rebuild(false)
	return nil
}

// Hides proto and port at once, from any caller: it leaves the hook before the next write, which goes out at once.
func (self *ListenersComponent) Hide(proto protocol.ListenersProtocol, port uint16) error {
	if err := self.labelStore().SetHidden(proto, port, true); err != nil {
		return err
	}
	self.rebuild(true)
	return nil
}

// Unhides proto and port: it opens the entry to the listeners rule again, so the person's own confirmed act alone.
func (self *ListenersComponent) Unhide(origin SidecarActOrigin, harnessAncestor bool, proto protocol.ListenersProtocol, port uint16) error {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return err
	}
	if err := self.labelStore().SetHidden(proto, port, false); err != nil {
		return err
	}
	self.rebuild(false)
	return nil
}

// Hides the device whole, at once from any caller; with hidden false unhides it, the person's own confirmed act alone.
func (self *ListenersComponent) HideDevice(origin SidecarActOrigin, harnessAncestor bool, hidden bool) error {
	if !hidden {
		if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
			return err
		}
	}
	if err := self.labelStore().SetDeviceHidden(hidden); err != nil {
		return err
	}
	self.rebuild(hidden)
	return nil
}

// The live ask's answer (the file's ask row): a dump at once where this device lists sockets, then the list as it would
// publish it, File withheld where the gate withholds, with its own view and the listed set it would give. A write
// follows on the schedule where it changed. ErrListenersUnbound while no host is bound.
func (self *ListenersComponent) DumpNow(ctx context.Context) (*ListenersList, error) {
	binding := self.currentBinding()
	if binding == nil {
		return nil, ErrListenersUnbound
	}
	if binding.poller != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-binding.poller.Ask():
		}
	}
	publication, err := binding.publisher.Rebuilt(ctx, binding.publisher.Rebuild(false))
	if err != nil {
		return nil, err
	}
	return &ListenersList{File: publication.file, Own: publication.own, Listed: publication.listed}, nil
}

// The OS's sockets as they are now, on a device that lists them; ErrListenersNoDiscovery on one that doesn't.
func (self *ListenersComponent) socketsNow(ctx context.Context) ([]*ListenersSocket, error) {
	binding := self.currentBinding()
	if binding == nil {
		return nil, ErrListenersUnbound
	}
	if binding.poller == nil {
		return nil, ErrListenersNoDiscovery
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-binding.poller.Ask():
	}
	sockets, read := self.socketsRead()
	if !read {
		return nil, ErrListenersNoDiscovery
	}
	return sockets, nil
}

// The OS's sockets as the component's own poll last read them, and whether it has.
func (self *ListenersComponent) socketsRead() ([]*ListenersSocket, bool) {
	binding := self.currentBinding()
	if binding == nil || binding.poller == nil {
		return nil, false
	}
	dump := binding.poller.Last()
	if dump == nil {
		return nil, false
	}
	return dump.Sockets, true
}

// Calls callback after each read of the component's own poll, on its goroutine, so it must not block; the answer
// removes it.
func (self *ListenersComponent) onSocketsRead(callback func()) func() {
	id := self.socketsReadCallbacks.Add(callback)
	return func() { self.socketsReadCallbacks.Remove(id) }
}

// What this device's publishing stands at, for ur status and the apps' Listeners section (LSTN-M13-13, LSTN-M13-14):
// no entry, address or program of the list, only why it waits and counts (I-13).
type ListenersPublishStatus struct {
	// A host is bound, so this device lists; false on a Sidecar no host bound yet, which lists nothing.
	Bound bool
	// The newest build's reason to withhold the file, the act still missing where it is disclosure, device or
	// network_ack: unspecified where it publishes, and disclosure before the acknowledgments have read once.
	Withheld protocol.ListenersWithheld
	// The acknowledgment that covers this device is the network's, a tagged or cloud sidecar's.
	Network bool
	// This device lists its sockets, so it waits for its person's confirmation of its own first list (§26.6).
	ListsSockets bool
	Confirmed    bool
	// When the last write that landed began, and what its file withheld; zero before one.
	LandedAt       time.Time
	LandedWithheld protocol.ListenersWithheld
	// The ports the hook holds in force.
	ListedCount int
	Counts      *ListenersPublishCounts
}

// This device's publishing as it stands (ListenersPublishStatus).
func (self *ListenersComponent) Status() *ListenersPublishStatus {
	ack, _, _ := self.currentAck()
	status := &ListenersPublishStatus{
		Network:   ack.Network,
		Confirmed: self.confirmation.Confirmed(),
		Withheld:  protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE,
		Counts:    &ListenersPublishCounts{},
	}
	binding := self.currentBinding()
	if binding == nil {
		return status
	}
	status.Bound = true
	status.ListsSockets = binding.host.Discoverer != nil
	if current := binding.publisher.Current(); current != nil {
		status.Withheld = current.withheld()
	}
	status.LandedAt, status.LandedWithheld = binding.publisher.Landed()
	status.ListedCount = len(binding.publisher.InForce().Entries)
	status.Counts = binding.publisher.Counts()
	return status
}

// What the bound publisher has done, in counts alone (I-13); zero counts while no host is bound.
func (self *ListenersComponent) PublishCounts() *ListenersPublishCounts {
	if binding := self.currentBinding(); binding != nil {
		return binding.publisher.Counts()
	}
	return &ListenersPublishCounts{}
}

// The viewer of the network's lists (listeners_view.go), or ErrComputeComponentUnavailable where the component was
// built with no network or repo to view.
func (self *ListenersComponent) Viewer() (*ListenersViewer, error) {
	if self.viewer == nil {
		return nil, fmt.Errorf("%w: %s has no viewer", ErrComputeComponentUnavailable, listenersComponentName)
	}
	return self.viewer, nil
}

// This device's own list for the viewer (ListenersViewerArgs.Own): the newest build, made again now with no dump asked,
// its entries before the gate beside its own view. ErrListenersUnbound while no host is bound.
func (self *ListenersComponent) ownList(ctx context.Context) (*ListenersOwnList, error) {
	binding := self.currentBinding()
	if binding == nil {
		return nil, ErrListenersUnbound
	}
	publication, err := binding.publisher.Rebuilt(ctx, binding.publisher.Rebuild(false))
	if err != nil {
		return nil, err
	}
	return &ListenersOwnList{File: publication.whole, Own: publication.own, Withheld: publication.withheld()}, nil
}

// The set the hook holds in force, which DESIGN §17.7.1's view follows (§26.8): empty while no host is bound.
func (self *ListenersComponent) ListedSet() *ListenersListedSet {
	if binding := self.currentBinding(); binding != nil {
		return binding.publisher.InForce()
	}
	return &ListenersListedSet{Entries: []*ListenersListedEntry{}}
}

// A ListenersFileWriter that writes nothing: a component built with no repo.
type listenersNoFiles struct{}

// See ListenersFileWriter.
func (self listenersNoFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	return fmt.Errorf("%w: no listeners repo is wired", ErrListenersRepoUnwired)
}
