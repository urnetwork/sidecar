// The enclave daemon's side of its egress modes (DESIGN-COMPUTE §11.8, §22.8, D-ENC-3, IC-8; ENC-1, IMP-10, IMP-11,
// PAR-15), which the enclave's build alone composes (cmd_enclave_daemon.go): the bridge's gate, the tun's default
// routes and the destination behind them, moved together for each mode the enclave's plan applies
// (sidecar.EnclaveEgressPlan, whose firewall table is the plan's own).
//
//	none     the gate closed, the destination closed and the default routes off; the block, the granted prefixes and
//	         the private names stay the tun's
//	auto     the gate at auto, then the enclave's window to a public exit (sidecar.EnclaveEgressWindow) opened as the
//	         tun's destination, without which the gate passes nothing, then the default routes on
//	exits    the gate at exits, so the bridge routes to the exits its rules name, then the default routes on
//	direct   as none: what leaves then leaves by the enclave's own interface, which the plan's table opens and the
//	         kernel forwards the containers' replies from; under every other mode it forwards none from there
//	order    a mode closes before it opens, so nothing of one mode's rides another's way, and route local traffic is
//	         off throughout, so a destination that goes leaves default traffic refused rather than on the host's routes
//	check    a mode is applied only where the tun says it is: the bridge's rules in force carry it, the routes are on or
//	         off as it wants and the last sync failed nowhere. Anything else is an error, and the plan then closes
//	fetches  under exits the daemon's own fetches open their links to the exits the gate stands open for, and to the
//	         one the plan's route names alone; a policy's other exit resolves to none here
//
// Safe for concurrent use.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DNS's port, where the overlay's resolver answers: a fact of the protocol.
const urEnclaveResolverPort = 53

// The tun's destination under auto: a window while the mode is auto, none otherwise. Safe for concurrent use.
type urEnclaveDestination struct {
	// Opens a window, which ends with its Close (sidecar.EnclaveEgressWindow).
	open func() (connect.UserNatClient, error)

	// serializes opening and closing, each of which may wait
	operationLock sync.Mutex

	stateLock sync.Mutex
	window    connect.UserNatClient
	callbacks *connect.CallbackList[func()]
}

var _ urTunDestination = (*urEnclaveDestination)(nil)

// A destination whose windows open opens.
func newUrEnclaveDestination(open func() (connect.UserNatClient, error)) *urEnclaveDestination {
	return &urEnclaveDestination{open: open, callbacks: connect.NewCallbackList[func()]()}
}

// See urTunDestination.
func (self *urEnclaveDestination) Client() connect.UserNatClient {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.window == nil {
		return nil
	}
	return self.window
}

// See urTunDestination.
func (self *urEnclaveDestination) AddChangeCallback(changed func()) func() {
	callbackId := self.callbacks.Add(changed)
	return func() {
		self.callbacks.Remove(callbackId)
	}
}

// Opens the window, or closes it and joins it; the tun hears of either before it returns.
func (self *urEnclaveDestination) set(on bool) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if (self.Client() != nil) == on {
		return nil
	}
	var next connect.UserNatClient
	if on {
		opened, err := self.open()
		if err != nil {
			return err
		}
		next = opened
	}
	previous := func() connect.UserNatClient {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous := self.window
		self.window = next
		return previous
	}()
	for _, callback := range self.callbacks.Get() {
		connect.HandleError(callback)
	}
	if previous != nil {
		previous.Close()
	}
	return nil
}

// What a measured enclave's bridge gives its daemon beside the tun's methods.
type urEnclaveBridge struct {
	// Opens the bridge's default egress at a mode, or closes it with none (device.Bridge.SetEnclaveEgress); false on a
	// bridge that is no enclave's.
	gate func(mode bridge.BridgeEgressMode) bool
	// The tun's destination under auto.
	destination *urEnclaveDestination
}

// The enclave daemon's sidecar.EnclaveEgressModeTun over its bridge daemon's tun (the file's comment).
type urEnclaveEgressTun struct {
	networkId sidecar.Id
	running   *sidecar.Sidecar
	// Turns the kernel's forwarding on for the tun's device, which the containers' replies need, and for the host's own
	// interfaces where direct is true, off there otherwise (sidecar.EnclaveEgressForward); nil for none.
	forward func(tunInterface string, direct bool) error

	// serializes modes
	modeLock sync.Mutex
	// the kernel may forward on the host's own interfaces since direct was last applied, read under modeLock
	forwardsDirect bool

	stateLock sync.Mutex
	// the daemon's bridges, nil until they are composed: every mode is then refused
	bridges *urBridgeDaemon
}

var _ sidecar.EnclaveEgressModeTun = (*urEnclaveEgressTun)(nil)

// Takes the daemon's bridges once they are composed.
func (self *urEnclaveEgressTun) setBridges(bridges *urBridgeDaemon) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bridges = bridges
}

// The daemon's bridges, nil before they are composed.
func (self *urEnclaveEgressTun) held() *urBridgeDaemon {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.bridges
}

// See sidecar.EnclaveEgressTun: the default routes off, whatever the mode; on names no mode, so it is refused.
func (self *urEnclaveEgressTun) SetDefaultEgress(ctx context.Context, on bool) error {
	if on {
		return fmt.Errorf("%w: default egress on names no mode", sidecar.ErrEnclaveEgressNotApplied)
	}
	return self.SetEgressMode(ctx, sidecar.EnclaveEgressNone)
}

// See sidecar.EnclaveEgressModeTun and the file's comment.
func (self *urEnclaveEgressTun) SetEgressMode(ctx context.Context, mode sidecar.EnclaveEgressMode) error {
	self.modeLock.Lock()
	defer self.modeLock.Unlock()
	bridges := self.held()
	if bridges == nil || bridges.tunStatus() == nil {
		return fmt.Errorf("%w: ur tun is not up", sidecar.ErrEnclaveEgressNotApplied)
	}
	network, err := bridges.bridgeNetwork(self.networkId, self.running)
	if err != nil {
		return err
	}
	if network.enclave == nil {
		return fmt.Errorf("%w: the network's bridge is no enclave's", sidecar.ErrEnclaveEgressNotApplied)
	}
	// closed first, on every path and with no regard to ctx, which bounds what opens
	if err := self.apply(bridges, network, sidecar.EnclaveEgressNone); err != nil {
		return err
	}
	if self.forwardsDirect {
		if err := self.setForward(bridges, false); err != nil {
			return err
		}
	}
	switch mode {
	case sidecar.EnclaveEgressNone:
		return nil
	case sidecar.EnclaveEgressAuto, sidecar.EnclaveEgressExits, sidecar.EnclaveEgressDirect:
	default:
		return fmt.Errorf("%w: mode %q", sidecar.ErrEnclaveEgressNotApplied, mode)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.setForward(bridges, mode == sidecar.EnclaveEgressDirect); err != nil {
		return err
	}
	if mode == sidecar.EnclaveEgressDirect {
		return nil
	}
	return self.apply(bridges, network, mode)
}

// Has the kernel forward for the tun's device, and for the host's own interfaces with direct alone. Under modeLock.
func (self *urEnclaveEgressTun) setForward(bridges *urBridgeDaemon, direct bool) error {
	if self.forward == nil {
		return nil
	}
	status := bridges.tunStatus()
	if status == nil {
		return fmt.Errorf("%w: ur tun went down", sidecar.ErrEnclaveEgressNotApplied)
	}
	self.forwardsDirect = self.forwardsDirect || direct
	if err := self.forward(status.Device, direct); err != nil {
		return err
	}
	self.forwardsDirect = direct
	return nil
}

// Moves the gate, the destination and the choices to mode, one of none, auto and exits, and holds the tun to it.
func (self *urEnclaveEgressTun) apply(bridges *urBridgeDaemon, network *urBridgeNetwork, mode sidecar.EnclaveEgressMode) error {
	on, off := mode != sidecar.EnclaveEgressNone, false
	gateMode := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	switch mode {
	case sidecar.EnclaveEgressAuto:
		gateMode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	case sidecar.EnclaveEgressExits:
		gateMode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
	}
	gated := network.enclave.gate(gateMode)
	destinationErr := network.enclave.destination.set(mode == sidecar.EnclaveEgressAuto)
	if on && destinationErr != nil {
		return fmt.Errorf("%w: no way out opened: %w", sidecar.ErrEnclaveEgressNotApplied, destinationErr)
	}
	if _, err := bridges.tunUp(self.networkId, self.running, &urTunChoiceChange{DefaultEgress: &on, RouteLocal: &off}); err != nil {
		return err
	}
	status := bridges.tunSynced()
	if !gated || status == nil {
		return fmt.Errorf("%w: ur tun went down", sidecar.ErrEnclaveEgressNotApplied)
	}
	if reason := urEnclaveTunDiffers(status, mode); reason != "" {
		return fmt.Errorf("%w: %s", sidecar.ErrEnclaveEgressNotApplied, reason)
	}
	return nil
}

// See sidecar.EnclaveEgressModeTun: read from the tun as it stands, with no sync of its own.
func (self *urEnclaveEgressTun) EgressModeStands(mode sidecar.EnclaveEgressMode) bool {
	bridges := self.held()
	if bridges == nil {
		return false
	}
	status := bridges.tunStatus()
	if mode == sidecar.EnclaveEgressDirect {
		mode = sidecar.EnclaveEgressNone
	}
	return status != nil && urEnclaveTunDiffers(status, mode) == ""
}

// How the tun differs from mode, one of none, auto and exits; empty where it does not.
func urEnclaveTunDiffers(status *urTunStatus, mode sidecar.EnclaveEgressMode) string {
	on := mode != sidecar.EnclaveEgressNone
	switch {
	case status.EgressMode != string(mode):
		return fmt.Sprintf("the bridge's rules in force carry %s, not %s", status.EgressMode, mode)
	case status.RouteLocal:
		return "default traffic could keep the enclave's own routes"
	case status.DefaultEgress != on:
		return "the tun's choice for default traffic did not take"
	case status.ExitsHeld:
		return "the default routes are held: " + status.ExitsHeldReason
	case status.DefaultRoute != on:
		return "the default routes did not follow"
	case mode == sidecar.EnclaveEgressAuto && !status.Destination:
		return "the tun has no destination"
	case status.SyncError != "":
		return "the tun did not sync: " + status.SyncError
	}
	return ""
}

// The status of the instance's tun after a sync of its own, nil while it is down.
func (self *urBridgeDaemon) tunSynced() *urTunStatus {
	tun := func() *urTun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tun
	}()
	if tun == nil {
		return nil
	}
	return tun.synced()
}

// Where the overlay's resolver answers the container's private names, as the tun carries it: its address in the block
// and its zones, the block's reverse zone among them; nil while the tun carries none.
func urEnclavePrivateNames(status *urTunStatus) *sidecar.EnclaveResolverPrivate {
	if status == nil || len(status.Zones) == 0 {
		return nil
	}
	resolver, err := netip.ParseAddr(status.Resolver)
	if err != nil {
		return nil
	}
	return &sidecar.EnclaveResolverPrivate{Resolver: netip.AddrPortFrom(resolver, urEnclaveResolverPort), Zones: status.Zones}
}

// What an enclave's exit links resolve over: its bridge (device.Bridge).
type urEnclaveExitSource interface {
	EnclaveExitLinks() []*bridge.BridgeRuleLink
	AddChangeCallback(callback func()) func()
	Decision() device.PostureDecision
}

// The exit links of a measured enclave's own fetches (the file's fetches row): the exits its gate stands open for, for
// the selector its plan's route names now and for no other.
type urEnclaveExitLinkSource struct {
	urEnclaveExitSource
	// The exit the plan's route names, empty for none.
	exit func() string
}

var _ urFetchExitLinkSource = (*urEnclaveExitLinkSource)(nil)

// See urFetchExitLinkSource.
func (self *urEnclaveExitLinkSource) ComputeExitLinks(selector string) []*bridge.BridgeRuleLink {
	links := []*bridge.BridgeRuleLink{}
	if exit := self.exit(); exit == "" || urEnclaveExitSelector(exit) != selector {
		return links
	}
	for _, link := range self.EnclaveExitLinks() {
		sidecarId, err := sidecar.IdFromBytes(link.GetTargetSidecarId())
		if err == nil && (!strings.HasPrefix(selector, "sidecar:") || selector == "sidecar:"+sidecarId.String()) {
			links = append(links, link)
		}
	}
	return links
}

// An enclave route's exit as the exit links spell it: a sidecar's id in its text form, where the route holds it in hex.
func urEnclaveExitSelector(exit string) string {
	if encoded, ok := strings.CutPrefix(exit, "sidecar:"); ok {
		if decoded, err := hex.DecodeString(encoded); err == nil {
			if sidecarId, err := sidecar.IdFromBytes(decoded); err == nil {
				return "sidecar:" + sidecarId.String()
			}
		}
	}
	return exit
}

// The dialer an enclave's fetches open their exits by: urFetchExitDialer's over the enclave's own exit links.
type urEnclaveExitDialer struct {
	*urFetchExitDialer
}

// See sidecar.SidecarEgressExitDialer.
func (self *urEnclaveExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	return self.urFetchExitDialer.OpenExit(ctx, urEnclaveExitSelector(selector), receive)
}

// Installs on running the dialer of an enclave's fetches over wire's bridge; the answer removes it.
func installUrEnclaveExitLinks(running *sidecar.Sidecar, wire *urBridgeWire, exit func() string) (func(), error) {
	if exit == nil {
		return nil, errors.New("an enclave's exit links with no route to follow")
	}
	links := newUrFetchExitLinks(wire)
	links.source = &urEnclaveExitLinkSource{urEnclaveExitSource: wire.bridge, exit: exit}
	return running.InstallSidecarEgressExitDialer(&urEnclaveExitDialer{urFetchExitDialer: &urFetchExitDialer{running: running, links: links}})
}
