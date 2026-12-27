//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Sharing a LAN device (§17.7.1's Sharing a device, D-BRIDGE-24; owner decision 778): a device is published only by its
// person's act on its host, since its name and model belong to whoever uses it.
//
//	share     the Confirm daemon method bridge.share (from control with the person's confirmation, never MCP; §5.8):
//	          <device> is a LAN host the host's own view lists, by its mDNS host label, after the disclosure
//	route     a served prefix of this host that covers the device's IPv4 address serves it as it is; otherwise the
//	          host files a BridgeRoute of that /32 remapped to an exposed /32 of the upper /17, first fit, an expose
//	          under §16.6's approval (I-8), and publishes once the route is in force; a filing that waits answers its
//	          approval, and the person's next share once it lands files nothing twice, the gate answering from its record
//	keep      the share sits in the host's own sealed settings, by host label, in no statement and at no server
//	moves     within a served prefix, the records follow the device's new address; out of a /32 share's route the host
//	          stops publishing the device and withdraws the route (BridgeWithdraw, drain), since another device may take
//	          the address, and `ur bridge devices` asks its person to share again; a device unseen for
//	          ShareRouteAbsentTimeout loses its /32 route and keeps its share, which its person shares again
//	unshare   no longer published, and a /32 route its share filed is withdrawn, unless the device is shared under
//	          another of its names at the same address, whose share holds the same route
//	owed      a route's withdrawal is written into the sealed settings in the commit that takes the route from its
//	          share, and struck once it is filed, or found filed: so a kill between the two, or a filing that fails
//	          while the host is offline, leaves it owed, and the host loop files it at the next start and each
//	          ShareUpkeepInterval until it is. Sharing the device again first pays what is owed for it or its address.
//	          A route filed for a share that the settings then do not take is withdrawn before the share answers its
//	          error, or owed in memory where it cannot be yet, which the next save of the settings writes
//
// Each disclosure's words are §17.7.1's. Logs and errors name opaque ids alone, never a device's name or address (I-13).

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

var (
	// The device is not on this host's view now: `ur bridge devices` lists what is.
	ErrBridgeDiscoveryNoDevice = errors.New("no such device on this host's network now: ur bridge devices lists them")
	// The call is not the person's confirmed act, the sealed settings do not read, or a limit is reached.
	ErrBridgeDiscoveryRefused = errors.New("discovery refused the call")
)

// The filings a share makes: the network's bridge backend's (DaemonBridgeBackend), BridgeFiler's own.
type BridgeDiscoveryFiler interface {
	Expose(ctx context.Context, origin *BridgeFileOrigin, request *BridgeRouteRequest) (*BridgeFiling, error)
	Close(ctx context.Context, origin *BridgeFileOrigin, id []byte, reset bool) (*BridgeFiling, error)
}

// What a share or an unshare answers.
type BridgeDiscoveryShareResult struct {
	HostLabel string
	// the device's address on this host's network
	Address netip.Addr
	// the share's state: active, waiting, moved, absent, or empty once unshared
	State string
	// the /32 route its share filed, nil where a served prefix covers it
	RuleId []byte
	// the decision the route's filing waits on, nil for none
	ApprovalPendingId *Id
}

// What the own-services notice says, at ur daemon's first start after discovery ships, in ur status until seen, and
// once in the desktop app (§17.7.1's Disclosure and opt-out; Q-BRIDGE-9).
const BridgeDiscoveryOwnNotice = "This computer's services that it announces on its own network (file sharing, screen sharing, SSH, " +
	"printers it shares) show by name, with this computer's name, on the devices of your URnetwork network whose policy " +
	"lets them reach those services. `ur bridge discovery off` stops it; `ur bridge discovery hide` hides one, from the " +
	"Listeners section too."

// What sharing a LAN device shows before its approval (§17.7.1's Disclosure and opt-out): name and model as the device
// announces them, model empty for none, and address where the network's devices connect to it, empty while its route
// is yet to be drawn.
func BridgeDiscoveryShareDisclosure(name string, model string, address string) string {
	device := "`" + name + "`"
	if model != "" {
		device += " (`" + model + "`)"
	}
	at := "at `" + address + "`"
	if address == "" {
		at = "at an address of your network's block, drawn when its route is filed"
	}
	return "Sharing " + device + " lets the devices of your network that its policy lets reach it see its name, its model " +
		"and the services it offers, with their ports, and connect to it through this computer " + at + ". Devices on this " +
		"computer's network that you do not share stay unseen."
}

// A share's origin, held to the person's confirmed act.
func bridgeDiscoveryCheckOrigin(origin *BridgeFileOrigin) error {
	if origin == nil || origin.Act != SidecarActConfirmed {
		return fmt.Errorf("%w: sharing is the person's confirmed act alone", ErrBridgeDiscoveryRefused)
	}
	return nil
}

// The device of hostLabel as the gatherer holds it now: its first LAN address, its first instance's name, and its
// model from _device-info._tcp's TXT, where it announces one.
func (self *BridgeDiscoveryComponent) gatheredDevice(hostLabel string) (address netip.Addr, name string, model string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, gathered := range self.gathered {
		if gathered.Own || gathered.PointToPoint || gathered.LocalOnly || BridgeDiscoveryHostLabel(gathered.HostName) != hostLabel {
			continue
		}
		if !address.IsValid() {
			address = bridgeDiscoveryDeviceAddress(gathered)
		}
		if name == "" && strings.ToLower(gathered.Service) != "_device-info._tcp" {
			name = gathered.Name
		}
		if strings.ToLower(gathered.Service) == "_device-info._tcp" {
			model = bridgeDiscoveryTxtValue(gathered.Txt, "model")
		}
	}
	return address, name, model
}

// The value of key=... in a TXT rdata, empty for none (RFC 6763 §6.3, keys compared without case).
func bridgeDiscoveryTxtValue(txt []byte, key string) string {
	for at := 0; at < len(txt); {
		count := int(txt[at])
		if len(txt) < at+1+count {
			return ""
		}
		entry := string(txt[at+1 : at+1+count])
		at += 1 + count
		if found, value, ok := strings.Cut(entry, "="); ok && strings.EqualFold(found, key) {
			return value
		}
	}
	return ""
}

// The disclosure for sharing hostLabel's device as it stands now, which the caller shows before it confirms.
func (self *BridgeDiscoveryComponent) ShareDisclosure(hostLabel string) (string, error) {
	self.demand(true)
	hostLabel = BridgeDiscoveryHostLabel(hostLabel)
	address, name, model := self.gatheredDevice(hostLabel)
	if !address.IsValid() {
		return "", ErrBridgeDiscoveryNoDevice
	}
	if name == "" {
		name = hostLabel
	}
	at := ""
	if self.args.Routes != nil {
		if routes := self.args.Routes(); routes != nil {
			for _, served := range routes.Served {
				if served.Prefix.Contains(address) {
					published, _ := routes.sharedAddress(address, "_tcp", 1)
					at = published.String()
				}
			}
		}
	}
	return BridgeDiscoveryShareDisclosure(name, model, at), nil
}

// Shares hostLabel's device (the file's share and route rows), from origin, the person's confirmed act.
func (self *BridgeDiscoveryComponent) Share(ctx context.Context, origin *BridgeFileOrigin, hostLabel string) (*BridgeDiscoveryShareResult, error) {
	if err := bridgeDiscoveryCheckOrigin(origin); err != nil {
		return nil, err
	}
	self.demand(true)
	hostLabel = BridgeDiscoveryHostLabel(hostLabel)
	address, _, _ := self.gatheredDevice(hostLabel)
	if hostLabel == "" || !address.IsValid() {
		return nil, ErrBridgeDiscoveryNoDevice
	}
	state, err := self.editableState()
	if err != nil {
		return nil, err
	}
	share := state.share(hostLabel)
	if share == nil && self.settings.ShareCount <= len(state.Shares) {
		return nil, fmt.Errorf("%w: this host shares its limit of devices; unshare one first", ErrBridgeDiscoveryRefused)
	}
	if share != nil && share.State == bridgeDiscoveryShareActive && share.Address == address.String() {
		return bridgeDiscoveryShareResultOf(share, address), nil
	}
	// the turn is held until the share is kept, so no withdrawal owed for the route it takes is filed behind it
	if err := self.takeWithdrawTurn(ctx); err != nil {
		return nil, err
	}
	defer self.endWithdrawTurn()
	// a former share's route goes first, so the filing below asks for a new one. Where this host's view does not hold
	// that route yet nothing was withdrawn, and the filing may answer it again, which the commit strikes
	err = self.payWithdrawalsWithTurn(ctx, origin, func(withdrawal *bridgeDiscoveryWithdrawal) bool {
		return withdrawal.HostLabel == hostLabel || withdrawal.Address == address.String()
	})
	if err != nil && !errors.Is(err, errBridgeFileNotHeld) {
		return nil, fmt.Errorf("the route of the device's former share is not withdrawn yet; share it again once it is: %w", err)
	}
	var routes *BridgeDiscoveryRoutes
	if self.args.Routes != nil {
		routes = self.args.Routes()
	}
	next := &bridgeDiscoveryShare{HostLabel: hostLabel, Address: address.String(), SeenMs: self.clock.Now().UnixMilli()}
	served := routes != nil && func() bool {
		for _, servedPrefix := range routes.Served {
			if servedPrefix.Prefix.Contains(address) && servedPrefix.Prefix.Bits() < 32 {
				return true
			}
		}
		return false
	}()
	if served {
		next.State = bridgeDiscoveryShareActive
	} else {
		if self.args.Filer == nil {
			return nil, fmt.Errorf("%w: no bridge files routes for this network", ErrBridgeDiscoveryRefused)
		}
		filing, err := self.args.Filer.Expose(ctx, origin, &BridgeRouteRequest{
			Prefixes: []netip.Prefix{netip.PrefixFrom(address, 32)},
			Remap:    true,
		})
		var pending *ApprovalPendingError
		switch {
		case errors.As(err, &pending):
			next.State = bridgeDiscoveryShareWaiting
			next.ApprovalId = pending.ApprovalId.String()
		case err != nil:
			return nil, err
		default:
			next.State = bridgeDiscoveryShareActive
			next.RuleId = hex.EncodeToString(filing.RuleId)
		}
	}
	err = self.commitState(func(state *bridgeDiscoveryState) error {
		if next.RuleId != "" {
			// the route the filing answered is this share's, whatever a former share owed it
			state.strikeWithdrawal(next.RuleId)
		}
		for i, held := range state.Shares {
			if held.HostLabel == hostLabel {
				if held.RuleId != next.RuleId {
					// shared before at an address the device has left: the route there goes with that share
					state.oweWithdrawal(held, next.SeenMs)
				}
				state.Shares[i] = next
				return nil
			}
		}
		state.Shares = append(state.Shares, next)
		return nil
	})
	if err != nil {
		return nil, self.withdrawUnkept(ctx, origin, next, err)
	}
	return bridgeDiscoveryShareResultOf(next, address), nil
}

// Withdraws the route of a share whose settings did not save, as err says, and answers what the person hears: no list of
// this host's names the route, so nothing else would end it. One that cannot be withdrawn now, most often because this
// host's view does not show a route just filed, is owed by this process, the next save of the settings writing it down,
// and the answer names it. A route that a kept share holds, as another name of the same device does, stands. Called
// with the withdraw turn held.
func (self *BridgeDiscoveryComponent) withdrawUnkept(ctx context.Context, origin *BridgeFileOrigin, share *bridgeDiscoveryShare, err error) error {
	unkept := *share
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.stateWithLock().holdsRoute(unkept.RuleId)
	}()
	if unkept.RuleId == "" || kept {
		return err
	}
	// a caller that left leaves no route behind
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.WatchCallTimeout)
	defer cancel()
	withdrawErr := self.withdrawRoute(ctx, origin, &bridgeDiscoveryWithdrawal{
		RuleId: unkept.RuleId, HostLabel: unkept.HostLabel, Address: unkept.Address, SinceMs: unkept.SeenMs,
	})
	if withdrawErr == nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// in memory alone, since the store has just refused the settings
		next := self.stateWithLock().clone()
		next.oweWithdrawal(&unkept, share.SeenMs)
		self.state = next
		self.pokeWithLock()
	}()
	return fmt.Errorf("the device is not shared, but its route still stands: this host keeps trying to end it while it runs, and ur bridge close %s ends it too: %w", share.RuleId, errors.Join(err, withdrawErr))
}

// A share as its result.
func bridgeDiscoveryShareResultOf(share *bridgeDiscoveryShare, address netip.Addr) *BridgeDiscoveryShareResult {
	result := &BridgeDiscoveryShareResult{HostLabel: share.HostLabel, Address: address, State: share.State}
	if ruleId, err := hex.DecodeString(share.RuleId); err == nil && 0 < len(ruleId) {
		result.RuleId = ruleId
	}
	if share.State == bridgeDiscoveryShareWaiting {
		if approvalId, err := ParseId(share.ApprovalId); err == nil {
			result.ApprovalPendingId = &approvalId
		}
	}
	return result
}

// Ends hostLabel's share (the file's unshare row), withdrawing a /32 route it filed, from origin, the person's
// confirmed act. An error after the share's end leaves the withdrawal owed, which this host files on its own and which
// the same call made again tries at once (the file's owed row).
func (self *BridgeDiscoveryComponent) Unshare(ctx context.Context, origin *BridgeFileOrigin, hostLabel string) (*BridgeDiscoveryShareResult, error) {
	if err := bridgeDiscoveryCheckOrigin(origin); err != nil {
		return nil, err
	}
	hostLabel = BridgeDiscoveryHostLabel(hostLabel)
	state, err := self.editableState()
	if err != nil {
		return nil, err
	}
	owed := func(withdrawal *bridgeDiscoveryWithdrawal) bool { return withdrawal.HostLabel == hostLabel }
	if state.share(hostLabel) == nil && !slices.ContainsFunc(state.Withdrawals, owed) {
		return nil, ErrBridgeDiscoveryNoDevice
	}
	// unpublished first, so no answer names the device while its route drains
	err = self.commitState(func(state *bridgeDiscoveryState) error {
		for i, held := range state.Shares {
			if held.HostLabel == hostLabel {
				state.oweWithdrawal(held, self.clock.Now().UnixMilli())
				state.Shares = append(state.Shares[:i], state.Shares[i+1:]...)
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = func() error {
		if err := self.takeWithdrawTurn(ctx); err != nil {
			return err
		}
		defer self.endWithdrawTurn()
		return self.payWithdrawalsWithTurn(ctx, origin, owed)
	}()
	if err != nil {
		return nil, fmt.Errorf("the device is no longer published, but its route is not withdrawn yet; this host keeps trying until it is: %w", err)
	}
	return &BridgeDiscoveryShareResult{HostLabel: hostLabel}, nil
}

// Takes the turn a share's filing and the owed withdrawals have one at a time, or ctx's end; endWithdrawTurn gives it
// back.
func (self *BridgeDiscoveryComponent) takeWithdrawTurn(ctx context.Context) error {
	select {
	case self.withdrawTurn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Gives the withdraw turn back.
func (self *BridgeDiscoveryComponent) endWithdrawTurn() {
	<-self.withdrawTurn
}

// Files each withdrawal owed that matches, and strikes it from the sealed settings once it is filed. What fails stays
// owed; the answer is one failure, one that says this host's view does not hold the route only where no other failed.
// Called with the withdraw turn held.
func (self *BridgeDiscoveryComponent) payWithdrawalsWithTurn(ctx context.Context, origin *BridgeFileOrigin, matches func(withdrawal *bridgeDiscoveryWithdrawal) bool) error {
	state, err := self.editableState()
	if err != nil {
		return err
	}
	var failed error
	for _, withdrawal := range state.Withdrawals {
		if !matches(withdrawal) {
			continue
		}
		err := self.withdrawRoute(ctx, origin, withdrawal)
		if err == nil {
			err = self.commitState(func(state *bridgeDiscoveryState) error {
				if self.closed {
					// nothing is written past the component's end: the next start finds the route withdrawn and strikes it
					return context.Canceled
				}
				state.strikeWithdrawal(withdrawal.RuleId)
				return nil
			})
		}
		if err != nil && (failed == nil || errors.Is(failed, errBridgeFileNotHeld)) {
			failed = err
		}
	}
	return failed
}

// Withdraws one owed route, draining. Nil once there is nothing left to withdraw: filed now, withdrawn before, or never
// in the log by ShareWithdrawKeepTimeout, past which it cannot land.
func (self *BridgeDiscoveryComponent) withdrawRoute(ctx context.Context, origin *BridgeFileOrigin, withdrawal *bridgeDiscoveryWithdrawal) error {
	ruleId, err := hex.DecodeString(withdrawal.RuleId)
	if err != nil || len(ruleId) == 0 {
		return nil
	}
	if self.args.Filer == nil {
		return fmt.Errorf("%w: no bridge files routes for this network", ErrBridgeDiscoveryRefused)
	}
	_, err = self.args.Filer.Close(ctx, origin, ruleId, false)
	switch {
	case errors.Is(err, errBridgeFileWithdrawn) || errors.Is(err, errBridgeFileNotOwn):
		return nil
	case errors.Is(err, errBridgeFileNotHeld) &&
		self.settings.ShareWithdrawKeepTimeout <= self.clock.Now().Sub(time.UnixMilli(withdrawal.SinceMs)):
		return nil
	}
	return err
}

// The host loop's pass over the owed withdrawals (the file's owed row), off the loop and one at a time: at once where
// the last left none, and ShareUpkeepInterval after one that failed.
func (self *BridgeDiscoveryComponent) upkeepWithdrawals(now time.Time) {
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.stateWithLock().Withdrawals) == 0 || self.withdrawing || now.Before(self.withdrawRetryAt) {
			return false
		}
		self.withdrawing = true
		return true
	}()
	if !due {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(self.ctx, self.settings.WatchCallTimeout)
		defer cancel()
		err := self.takeWithdrawTurn(ctx)
		if err == nil {
			err = func() error {
				defer self.endWithdrawTurn()
				// the host withdraws its own route, an own-resource filing any mode signs (§5.8, §16.6)
				return self.payWithdrawalsWithTurn(ctx, &BridgeFileOrigin{Act: SidecarActUnconfirmed}, func(withdrawal *bridgeDiscoveryWithdrawal) bool { return true })
			}()
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.withdrawing = false
		self.withdrawRetryAt = time.Time{}
		if err != nil {
			self.withdrawRetryAt = self.clock.Now().Add(self.settings.ShareUpkeepInterval)
			if !self.withdrawFailed && !self.closed {
				self.log.Warningf("[discovery]an unshared, moved or absent device's route is not withdrawn yet, tried again each %v: %v", self.settings.ShareUpkeepInterval, err)
			}
		}
		self.withdrawFailed = err != nil
		// the loop waits for the retry, or takes what was owed while this pass ran
		self.pokeWithLock()
	}()
}

// The shares' moves and absences (the file's moves row), judged on the host loop: a /32 share whose device left its
// address, or that went unseen for ShareRouteAbsentTimeout, is unpublished at once and its route's withdrawal owed,
// which the same pass files (upkeepWithdrawals).
func (self *BridgeDiscoveryComponent) upkeepShares(input *bridgeDiscoveryHostInput, now time.Time) {
	if input.state == nil || len(input.state.Shares) == 0 {
		return
	}
	seen := map[string]netip.Addr{}
	for _, gathered := range input.gathered {
		if gathered.Own || gathered.PointToPoint || gathered.LocalOnly {
			continue
		}
		label := BridgeDiscoveryHostLabel(gathered.HostName)
		if _, held := seen[label]; !held {
			if address := bridgeDiscoveryDeviceAddress(gathered); address.IsValid() {
				seen[label] = address
			}
		}
	}
	// absence counts only while the gatherer looks: with none running, nothing says a device left
	gathering := self.gathering()
	changed := false
	edit := func(state *bridgeDiscoveryState) error {
		for _, share := range state.Shares {
			address, isSeen := seen[share.HostLabel]
			// the sealed file takes a sighting at most once an upkeep interval, not at every report
			if (isSeen || !gathering) && self.settings.ShareUpkeepInterval <= now.Sub(time.UnixMilli(share.SeenMs)) {
				share.SeenMs = now.UnixMilli()
				changed = true
			}
			if !gathering {
				continue
			}
			if share.State != bridgeDiscoveryShareActive || share.RuleId == "" {
				continue
			}
			switch {
			case isSeen && address.String() != share.Address:
				share.State = bridgeDiscoveryShareMoved
			case !isSeen && self.settings.ShareRouteAbsentTimeout <= now.Sub(time.UnixMilli(share.SeenMs)):
				share.State = bridgeDiscoveryShareAbsent
			default:
				continue
			}
			state.oweWithdrawal(share, now.UnixMilli())
			changed = true
		}
		return nil
	}
	if err := self.commitStateIf(edit, &changed); err != nil {
		self.log.Warningf("[discovery]a share's upkeep did not save: %v", err)
	}
}

// Whether the gatherer runs now, so its snapshot says what the LAN holds.
func (self *BridgeDiscoveryComponent) gathering() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.gatherRunning
}

// The sealed settings as they stand, for an edit: refused while the file does not read or before the first generation.
func (self *BridgeDiscoveryComponent) editableState() (*bridgeDiscoveryState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stateErr != nil {
		return nil, fmt.Errorf("%w: the sealed settings do not read", ErrBridgeDiscoveryRefused)
	}
	if self.state == nil {
		return nil, fmt.Errorf("%w: the network is not connected yet", ErrBridgeDiscoveryRefused)
	}
	return self.state.clone(), nil
}

// Applies edit to the sealed settings, writes them whole and wakes the host loop. An edit that answers an error
// refuses the change: nothing is written, and that error is the answer (commitStateIf).
func (self *BridgeDiscoveryComponent) commitState(edit func(state *bridgeDiscoveryState) error) error {
	changed := true
	return self.commitStateIf(edit, &changed)
}

// Applies edit, which sets *changed where it changed anything, and writes the settings where it did. The edit works on
// a copy, so one that answers an error, a hide past HideCount's, leaves the sealed file and the settings in force as
// they were, whatever it set before it refused, and the error is the answer.
func (self *BridgeDiscoveryComponent) commitStateIf(edit func(state *bridgeDiscoveryState) error, changed *bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stateErr != nil || self.state == nil {
		return fmt.Errorf("%w: the sealed settings are not in hand", ErrBridgeDiscoveryRefused)
	}
	next := self.state.clone()
	if err := edit(next); err != nil {
		return err
	}
	if !*changed {
		return nil
	}
	if err := writeBridgeDiscoveryState(self.store, next); err != nil {
		return err
	}
	self.state = next
	self.pokeWithLock()
	return nil
}
