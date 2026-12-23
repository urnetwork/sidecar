//go:build !ios_extension && !sidecar_http

// The windows the sidecar's egress keeps (DESIGN-THIRD-PASS §53.6, D-MANY-3; Q-MANY-2): sessions with one Keep, a
// connection, a calendar link or a run, share one window, which stays open while any of them uses it and for
// EgressWindowIdleTimeout after. A run's fetches so open one window, not one each, and a connection, which keeps one
// exit already (§25.8), keeps its window too.
//
//	one       a Keep has one window, opened once for every session that waits for it (WorkJoin). A session that asks
//	          for another exit, mode or country than it has opens the next, which takes its place, and the earlier one
//	          closes after its last session
//	apart     a window is shared within one Keep alone, so what leaves for two runs never leaves by one window. A
//	          session with Avoid or Fresh, a search's, has a window of its own
//	checks    each session is held to the network's addresses and names, and to the exit's own addresses, as they read
//	          when it opens, not when the window did
//	failed    a window whose lookup or dial failed, or whose exit changed, carries no later session, so what is tried
//	          again may leave by another exit
//	room      an unused window closes at once where a call waits for one, the longest unused first

package sidecar

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// One window kept for a Keep. Its fields past args are under the egress's stateLock.
type keptEgressWindow struct {
	mode AclComputeEgress
	// what the session that opens it asked for
	args *SidecarEgressSessionArgs

	// nil until it opens
	window *sidecarEgressWindow
	place  *DevicePlace
	// when the place its opening waited for came, zero before
	placedAt time.Time
	// the sessions that use it, or wait for it to open
	useCount int
	// it carries no later session, and closes after its last
	retired bool
	// the times it was left unused, which tells one stretch's timer from the next's
	idleCount int
	stopIdle  func() bool
}

// Whether a session of mode and args may use the window: under the egress's stateLock.
func (self *keptEgressWindow) servesWithLock(mode AclComputeEgress, args *SidecarEgressSessionArgs) bool {
	if self.mode != mode || self.args.Exit != args.Exit || !strings.EqualFold(self.args.Country, args.Country) {
		return false
	}
	if self.window == nil {
		// which exit it opens on is not known yet
		sameClientId := self.args.ClientId == args.ClientId ||
			self.args.ClientId != nil && args.ClientId != nil && *self.args.ClientId == *args.ClientId
		return sameClientId && slices.Equal(self.args.Exclude, args.Exclude)
	}
	if self.window.ctx.Err() != nil || self.window.exitChanged() {
		return false
	}
	if args.ClientId != nil {
		return *args.ClientId == self.window.clientId
	}
	return !slices.Contains(args.Exclude, self.window.clientId)
}

// Ends the window and gives its place back, once nothing uses it.
func (self *keptEgressWindow) close() {
	self.window.close()
	self.place.GiveBack()
}

// A session over the window kept for args' Keep, opened here, or by a session that asked for it first, where there is
// none.
func (self *SidecarEgress) keptSession(ctx context.Context, call *DeviceCall, mode AclComputeEgress, args *SidecarEgressSessionArgs) (*SidecarEgressSession, error) {
	check, suffixes, err := self.networkChecks(ctx)
	if err != nil {
		return nil, err
	}
	kept := self.useKept(mode, args)
	session, err := func() (*SidecarEgressSession, error) {
		window := self.keptWindow(kept)
		if window == nil {
			window, err = self.openKept(ctx, call, kept)
			if err != nil {
				return nil, err
			}
			check.ExitAddresses = window.exitAddrs
		} else {
			call.noteWindow(nil, 0)
			check.ExitAddresses, err = self.keptExitAddresses(ctx, kept, window)
			if err != nil {
				return nil, err
			}
		}
		session := self.newSession(mode, check, suffixes, window)
		session.kept = kept
		if !self.hold(session) {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the egress has closed")
		}
		return session, nil
	}()
	if err != nil {
		self.leaveKept(kept)
		return nil, err
	}
	return session, nil
}

// The window kept for args' Keep where it serves a session of mode and args, else a new one, not open yet, in its
// place; in use by the caller until leaveKept.
func (self *SidecarEgress) useKept(mode AclComputeEgress, args *SidecarEgressSessionArgs) *keptEgressWindow {
	kept, unused := func() (kept *keptEgressWindow, unused *keptEgressWindow) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept = self.keepWindows[*args.Keep]
		if kept != nil && kept.servesWithLock(mode, args) {
			self.endIdleWithLock(kept)
			kept.useCount += 1
			return kept, nil
		}
		if kept != nil && self.retireWithLock(kept) {
			unused = kept
		}
		kept = &keptEgressWindow{mode: mode, args: args, useCount: 1}
		self.keepWindows[*args.Keep] = kept
		return kept, unused
	}()
	if unused != nil {
		unused.close()
	}
	return kept
}

// kept's window, nil until it opens.
func (self *SidecarEgress) keptWindow(kept *keptEgressWindow) *sidecarEgressWindow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return kept.window
}

// Opens kept, or waits for the session that is opening it. A session that has time left to wait for a free window
// where the opener had none asks again itself.
func (self *SidecarEgress) openKept(ctx context.Context, call *DeviceCall, kept *keptEgressWindow) (*sidecarEgressWindow, error) {
	for {
		start := self.clock.Now()
		_, first, err := self.keptOpenings.Do(ctx, kept, func(ctx context.Context) (struct{}, error) {
			return struct{}{}, self.openKeptWindow(ctx, call, kept)
		})
		if !first {
			if limitErr, limited := deviceLimitErrorOf(err); limited {
				if self.clock.Now().Before(call.Until) {
					continue
				}
				err = sidecarEgressRefusal(SidecarEgressCodeBusy, limitErr.again(), "every window is in use")
			}
			call.noteWindow(err, self.keptPlaceWait(kept, start))
		}
		if err == nil {
			return self.keptWindow(kept), nil
		}
		if ctx.Err() != nil && SidecarEgressCodeOf(err) == "" {
			err = sidecarEgressRefusal(SidecarEgressCodeTimeout, err, "the caller ended before a window opened")
		}
		return nil, err
	}
}

// How long a session that asked at start waited for kept's place, and not for its exit.
func (self *SidecarEgress) keptPlaceWait(kept *keptEgressWindow, start time.Time) time.Duration {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !kept.placedAt.IsZero() {
		now = kept.placedAt
	}
	return max(0, now.Sub(start))
}

// The one opening of kept, its place among the windows taken for call.
func (self *SidecarEgress) openKeptWindow(ctx context.Context, call *DeviceCall, kept *keptEgressWindow) error {
	if self.keptWindow(kept) != nil {
		// it opened as this session asked
		return nil
	}
	place, err := self.takePlace(ctx, call, self.windows)
	if err != nil {
		return err
	}
	placedAt := self.clock.Now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept.placedAt = placedAt
	}()
	window, err := self.open(ctx, kept.mode, kept.args)
	if err != nil {
		place.GiveBack()
		return err
	}
	testHookBarrier("fetch_egress_kept.opened.before", "")
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil || kept.window != nil || kept.useCount == 0 {
			return false
		}
		kept.window, kept.place = window, place
		return true
	}()
	if !taken {
		// the egress has closed, or nobody is left to use it
		window.close()
		place.GiveBack()
		if self.keptWindow(kept) == nil {
			return sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the egress has closed")
		}
	}
	return nil
}

// Under exits, the exit's own addresses for one more session over kept's window, asked again since they may have
// changed since it opened; one that does not answer them carries no later session either.
func (self *SidecarEgress) keptExitAddresses(ctx context.Context, kept *keptEgressWindow, window *sidecarEgressWindow) ([]netip.Addr, error) {
	if kept.mode != AclComputeEgressExits {
		return nil, nil
	}
	dialer := self.exitDialer()
	if dialer == nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "exits has no host dialer on this device")
	}
	exitAddrs, err := self.exitAddresses(ctx, dialer, window)
	if err != nil {
		self.retireKept(kept)
		return nil, err
	}
	return exitAddrs, nil
}

// Ends one session's use of kept: after the last it stays open for EgressWindowIdleTimeout, unless a call waits for a
// window or it was to carry no later session.
func (self *SidecarEgress) leaveKept(kept *keptEgressWindow) {
	unused, idle := func() (unused bool, idle bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept.useCount -= 1
		if 0 < kept.useCount {
			return false, false
		}
		if kept.window == nil || kept.retired || self.ctx.Err() != nil || self.settings.EgressWindowIdleTimeout <= 0 {
			self.retireWithLock(kept)
			return kept.window != nil, false
		}
		kept.idleCount += 1
		idleCount := kept.idleCount
		kept.stopIdle = self.clock.AfterFunc(self.settings.EgressWindowIdleTimeout, func() {
			self.idled(kept, idleCount)
		})
		self.idleWindows = append(self.idleWindows, kept)
		return false, true
	}()
	switch {
	case unused:
		kept.close()
	case idle && 0 < self.windows.WaiterCount():
		// one that starts to wait from here on sees it among the unused
		self.closeIdleWindow()
	}
}

// Closes kept where the stretch it has been unused for is still the idleCount-th.
func (self *SidecarEgress) idled(kept *keptEgressWindow, idleCount int) {
	unused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return kept.useCount == 0 && kept.idleCount == idleCount && self.retireWithLock(kept)
	}()
	if unused {
		kept.close()
	}
}

// Closes the window longest unused, false where every one is in use.
func (self *SidecarEgress) closeIdleWindow() bool {
	kept := func() *keptEgressWindow {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.idleWindows) == 0 {
			return nil
		}
		kept := self.idleWindows[0]
		self.retireWithLock(kept)
		return kept
	}()
	if kept == nil {
		return false
	}
	kept.close()
	return true
}

// Lets kept carry no later session: it closes now where it is unused, else after its last.
func (self *SidecarEgress) retireKept(kept *keptEgressWindow) {
	unused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.retireWithLock(kept)
	}()
	if unused {
		kept.close()
	}
}

// Takes kept out of what a session may use. Whether it was open and unused, which the caller then closes: true once.
func (self *SidecarEgress) retireWithLock(kept *keptEgressWindow) bool {
	kept.retired = true
	if self.keepWindows[*kept.args.Keep] == kept {
		delete(self.keepWindows, *kept.args.Keep)
	}
	return self.endIdleWithLock(kept)
}

// Takes kept off the unused windows, false where it was in use.
func (self *SidecarEgress) endIdleWithLock(kept *keptEgressWindow) bool {
	index := slices.Index(self.idleWindows, kept)
	if index < 0 {
		return false
	}
	self.idleWindows = slices.Delete(self.idleWindows, index, index+1)
	kept.stopIdle()
	return true
}

// A session's connection over a kept window, which the session's Close ends.
type keptEgressConnection struct {
	net.Conn
	session *SidecarEgressSession
}

// Ends the connection.
func (self *keptEgressConnection) Close() error {
	func() {
		self.session.stateLock.Lock()
		defer self.session.stateLock.Unlock()
		delete(self.session.connections, self)
	}()
	return self.Conn.Close()
}

// connection as the session's own, ended with it; refused where the session ended as it was dialed.
func (self *SidecarEgressSession) keepConnection(connection net.Conn) (net.Conn, error) {
	kept := &keptEgressConnection{Conn: connection, session: self}
	open := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		if self.connections == nil {
			self.connections = map[*keptEgressConnection]bool{}
		}
		self.connections[kept] = true
		return true
	}()
	if !open {
		connection.Close()
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session has ended")
	}
	return kept, nil
}
