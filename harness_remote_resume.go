//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An attached view holds a session of its own beside the shared management
// link, for the agent's files. Both end where the host goes away, and both
// are dialed again once it is back (DESIGN-COMPUTE §7.10, K-103).
package sidecar

import (
	"cmp"
	"context"
	"errors"
)

// The view's own session now, or nil where the view only manages.
func (self *harnessRemoteControlView) heldSession() *HarnessRemoteSession {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.session
}

// Whether a session of the view's ended with its link alone, so it may be
// dialed again. A right that ended and a host that broke the protocol are
// terminal, and so is every end of a join and of a program's talk.
func (self *harnessRemoteControlView) cut(ctx context.Context, session *HarnessRemoteSession) bool {
	if session == nil || self.joined || self.pack != nil || self.link == nil || ctx.Err() != nil || !session.down() {
		return false
	}
	ended := session.codec.endedErr()
	for _, final := range []error{ErrHarnessRpcRefused, ErrHarnessRpcMalformed, ErrHarnessRpcLineTooLong} {
		if errors.Is(ended, final) {
			return false
		}
	}
	return session.authorize(ctx, session.codec.link, session.peer) == nil
}

// Whether the view's own session may be used, dialed again first where its
// link was lost. The management link is up by then.
func (self *harnessRemoteControlView) sessionCurrent(ctx context.Context) bool {
	held := self.heldSession()
	if held == nil || held.allowed(ctx) {
		return true
	}
	if !self.cut(ctx, held) {
		return false
	}
	self.resuming.Lock()
	defer self.resuming.Unlock()
	if now := self.heldSession(); now != held {
		return now.allowed(ctx)
	}
	if err := self.resume(ctx, held); err != nil {
		self.control.notAttached(self.name, "its session was not resumed", err)
		return false
	}
	return true
}

// Attaches to the same run again. The host, its key and its incarnation, this
// device and the agent must all be the ones the view was opened on.
func (self *harnessRemoteControlView) resume(ctx context.Context, held *HarnessRemoteSession) error {
	settings := self.control.core.settings
	if settings == nil || settings.Ssh == nil || settings.Ssh.EvidenceTimeout <= 0 {
		return ErrHarnessRpcRefused
	}
	life, cancel := context.WithCancel(self.link.life)
	keep := false
	defer func() {
		if !keep {
			cancel()
		}
	}()
	interrupted := context.AfterFunc(ctx, cancel)
	timeout := clockOrReal(self.control.core.clock).AfterFunc(settings.Ssh.EvidenceTimeout, cancel)
	next, err := self.control.core.AttachRemoteHarness(life, cmp.Or(self.enclave, self.name), held.sessionId)
	if err != nil {
		interrupted()
		timeout()
		return err
	}
	row, err := next.SessionAgent(life)
	before, opened := held.codec.link.(*sshDeviceLink)
	after, reopened := next.codec.link.(*sshDeviceLink)
	same := err == nil && row.Id == self.attached && row.Run == held.sessionId &&
		opened && reopened && sameHarnessManagementGrant(life, before.grant, after.grant)
	standing, inTime := interrupted(), timeout()
	if !same || !standing || !inTime || !self.hold(next) {
		next.Close()
		return errors.Join(ErrHarnessRpcRefused, err)
	}
	keep = true
	go func() {
		<-next.closed
		cancel()
	}()
	return nil
}

// Gives an open view its new session.
func (self *harnessRemoteControlView) hold(session *HarnessRemoteSession) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.overflow {
		return false
	}
	self.session = session
	return true
}
