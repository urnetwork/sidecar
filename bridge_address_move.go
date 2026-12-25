//go:build !ios_extension

// A device's address moves with its first role (§17.4's Role ranges; owner decisions 909, 911): the filing half of the
// move every reader takes (bridge_statement_rules.go's move row).
//
//	due       a host of a Team with roles of its own holds an address where its first role has none: outside that role's
//	          range, or with no role, inside a role's (teamBridgeAddressPolicy). Read from the verified head, rows and
//	          ledger alone, so nobody asks for a move and none can be asked that the team's signed roles do not call for
//	where     the address of the host's own that it left there less than 30 days before, which is free to it alone, else
//	          a free one drawn at random as a claim is. A full range moves nobody: the host keeps its address, live as
//	          before, until an admin grows the range, nor one with no role while the ranges hold every free address; nor
//	          does a host move past the addresses the ledger holds for one that moves (AddressMoveHoldMaxCount)
//	who       the host itself, with nobody asked, since an admin signed the role (MoveAddress), or an admin's device on a
//	          person's confirmed command for one that is off (AssignAddress): the two signers every reader takes a claim
//	          from. Two at once name one address to replace, so the first in log order moves it and the other is void
//	when      once the network turned address_moves on, which a Team's admin does with a change of its roles once every
//	          device of the team can read a move (Sidecar.SaveTeamRole); until then the host keeps its address
//	how often a host moves on its own again only AddressMoveInterval after its last move, by the log's time, and files
//	          again only AddressMoveRetryInterval after a move of its own that is void, so no void one fills the log
//
// What a move takes along: the host's private name and every name of its ports, read from the ledger at each compile;
// its exposed ports (BridgeLedger.MapMatch) and shared targets (bridgeCompiler.shareTarget); aliases, which name the
// host by its sidecar_id; and a daemon's forward to it, which dials it where it stands (daemonBridgeForward.follow).
// Connections to the old address end as the devices compile the move, as they do at a release.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// A host left as many addresses by moving as the ledger holds for one (BridgeLedgerSettings.AddressMoveHoldMaxCount), so
// it stays where it is until one of them is free.
var ErrBridgeAddressMovesHeld = errors.New("the device moved to as many addresses in the last 30 days as one may")

// Whether a move of the network's addresses may be due at all, without reading its head: moves are on, and its newest
// head, where this reader opened one, holds roles of the team's own.
func (self *ConfigState) addressMovesRun() bool {
	settings, known := self.HeadSettings()
	return self.AuthFeatureOn(AuthFeatureAddressMoves) && (!known || 0 < len(settings.GetTeamRoles()))
}

// Whether sidecarId holds an address where its first role has none (the file's due row).
func (self *bridgeFileView) moveDue(sidecarId Id) bool {
	policy, ok := self.policy.(*teamBridgeAddressPolicy)
	held := self.ledger.Address(sidecarId)
	return ok && held != nil && !policy.holds(policy.firstRole(sidecarId), held.HostBits)
}

// The address a BridgeAddress of sidecarId filed now replaces: 0 for one that holds none, whose claim is its first; the
// one it holds where a move is due and the network's moves are on; and refused for any other, which holds an address and
// keeps it.
func (self *bridgeFileView) replaced(sidecarId Id) (uint32, error) {
	held := self.ledger.Address(sidecarId)
	switch {
	case held == nil:
		return 0, nil
	case !self.moveDue(sidecarId):
		return 0, fmt.Errorf("%w: the host holds an address already", ErrBridgeFileRefused)
	case !self.state.AuthFeatureOn(AuthFeatureAddressMoves):
		return 0, fmt.Errorf("%w: the host holds an address already, and the network's addresses do not move yet: %w", ErrBridgeFileRefused, ErrAuthFeatureOff)
	}
	return self.block.GetIpv4Prefix().GetAddress() | held.HostBits, nil
}

// An address sidecarId moved from less than 30 days ago that lies where its first role has one now: the lowest, false
// for none. Free to it alone, in its ledger. One of the upper /17 counts only while the lower /17 is full, as a claim of
// it does: a move there is void otherwise (BridgeLedger.applyAddress).
func (self *bridgeFileView) ownTombstone(sidecarId Id) (uint32, bool) {
	policy, ok := self.policy.(*teamBridgeAddressPolicy)
	if !ok {
		return 0, false
	}
	role := policy.firstRole(sidecarId)
	end := bridgeUpperHostBits
	if self.ledger.LowerTakenCount() == bridgeLowerHostCount {
		end *= 2
	}
	for _, tombstone := range self.ledger.Tombstones() {
		if tombstone.SidecarId == sidecarId && tombstone.HostBits < end && policy.holds(role, tombstone.HostBits) {
			return self.block.GetIpv4Prefix().GetAddress() | tombstone.HostBits, true
		}
	}
	return 0, false
}

// Where a move of sidecarId goes that names no address: back to its own where it left one its first role has now, else
// where a claim would draw. ErrTeamRoleRangeFull where neither lies where the role has one, and so for a device with no
// role while the roles' ranges hold every address that is free: moved there it would be due to move again.
func (self *bridgeFileView) drawMove(plan *BridgeAddressPlan, sidecarId Id, random io.Reader) (uint32, error) {
	if own, ok := self.ownTombstone(sidecarId); ok {
		return own, nil
	}
	ipv4, err := self.policy.claim(plan, sidecarId, random)
	if err != nil {
		return 0, err
	}
	if policy, ok := self.policy.(*teamBridgeAddressPolicy); !ok || !policy.holds(policy.firstRole(sidecarId), ipv4&0xffff) {
		return 0, fmt.Errorf("%w: every address outside the roles' ranges is taken", ErrTeamRoleRangeFull)
	}
	return ipv4, nil
}

// Whether sidecarId may leave its address for ipv4: it left fewer than one host may, or goes back to one it left.
func (self *bridgeFileView) mayLeave(sidecarId Id, ipv4 uint32) bool {
	own, ok := self.ownTombstone(sidecarId)
	return ok && own == ipv4 || !self.ledger.MovesHeld(sidecarId)
}

// When sidecarId last moved, by the log's time: a host that holds an address left its newest tombstone by moving. False
// for one that has none, which never moved or did 30 days ago.
func (self *bridgeFileView) lastMoveMs(sidecarId Id) (int64, bool) {
	movedMs, moved := int64(0), false
	for _, tombstone := range self.ledger.Tombstones() {
		if tombstone.SidecarId == sidecarId && tombstone.ReleasedMsKnown {
			movedMs, moved = max(movedMs, tombstone.ReleasedMs), true
		}
	}
	return movedMs, moved
}

// Moves this host's address to where its first role has one (the file's comment): the filing, or nil where no move is
// due. With nobody asked: never from MCP or a hook, whose acts are an agent's.
func (self *BridgeFiler) MoveAddress(ctx context.Context) (*BridgeFiling, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	if !view.moveDue(view.self) {
		return nil, nil
	}
	return self.fileAddress(ctx, &BridgeFileOrigin{Act: SidecarActUnconfirmed}, view.self, netip.Addr{})
}

// Notes that a move this host filed is void, or may be: another claim came first, or its answer was lost.
func (self *BridgeFiler) noteMissedMove() {
	self.moveLock.Lock()
	defer self.moveLock.Unlock()
	self.moveMissedAt = self.clock.Now()
}

// How long until this host may file a move again after one that missed, not positive for now. A clock that went back
// waits no longer than the interval.
func (self *BridgeFiler) missedMoveWait() time.Duration {
	self.moveLock.Lock()
	defer self.moveLock.Unlock()
	if self.moveMissedAt.IsZero() {
		return 0
	}
	return min(self.moveMissedAt.Add(self.settings.AddressMoveRetryInterval).Sub(self.clock.Now()), self.settings.AddressMoveRetryInterval)
}

// What FollowAddress follows: the log's position moving. ConfigClient is one.
type bridgeAddressFollowConfig interface {
	WaitPast(ctx context.Context, n uint64) (*ConfigState, error)
}

var _ bridgeAddressFollowConfig = (*ConfigClient)(nil)

// Keeps this host's address where its first role has one, at each change of the log, until ctx ends or the log stops: a
// device that was off while its role changed moves once it has read the log on. A daemon runs it beside the bridge.
func (self *BridgeFiler) FollowAddress(ctx context.Context) {
	config, ok := self.args.Config.(bridgeAddressFollowConfig)
	if !ok {
		return
	}
	for ctx.Err() == nil {
		position := uint64(0)
		if state := self.args.Config.State(); state != nil {
			position = state.n
		}
		retry := self.keepAddress(ctx)
		waitCtx, cancel := context.WithCancel(ctx)
		stop := func() bool { return true }
		if 0 < retry {
			stop = self.clock.AfterFunc(retry, cancel)
		}
		_, err := config.WaitPast(waitCtx, position)
		stopped := err != nil && waitCtx.Err() == nil
		stop()
		cancel()
		if stopped {
			return
		}
	}
}

// One look at whether this host's address is due to move, and the move. Answers how long until the next look where the
// log does not move before, 0 for no look but the log's.
func (self *BridgeFiler) keepAddress(ctx context.Context) time.Duration {
	state := self.args.Config.State()
	if state == nil || !state.addressMovesRun() {
		return 0
	}
	view, err := self.view(ctx)
	if err == nil && view.moveDue(view.self) {
		if movedMs, moved := view.lastMoveMs(view.self); moved {
			wait := time.UnixMilli(movedMs).Add(self.settings.AddressMoveInterval).Sub(self.clock.Now())
			if 0 < wait {
				return min(wait, self.settings.AddressMoveInterval)
			}
		}
		if wait := self.missedMoveWait(); 0 < wait {
			return wait
		}
		var filing *BridgeFiling
		if filing, err = self.MoveAddress(ctx); err == nil && filing != nil {
			self.log.Infof("[bridge]this device's address moved with its role")
		}
		if errors.Is(err, ErrBridgeAddressTaken) || errors.Is(err, ErrBridgeFileUncertain) {
			self.noteMissedMove()
		}
	}
	switch {
	case err == nil || ctx.Err() != nil:
		return 0
	case errors.Is(err, ErrTeamRoleRangeFull), errors.Is(err, ErrBridgeAddressMovesHeld):
		// the range grows with a change of the role, and an address comes free by the log's time: the log says when
		self.log.Infof("[bridge]this device keeps its address: %v", err)
		return 0
	}
	self.log.Infof("[bridge]this device's address did not move with its role yet: %v", err)
	return self.settings.AddressMoveRetryInterval
}
