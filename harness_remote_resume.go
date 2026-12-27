//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An attached view holds a session of its own beside the shared management
// link, for the agent's files. Both end where the host goes away, and both
// are dialed again once it is back (DESIGN-COMPUTE §7.10, K-103).
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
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
	away, err := self.resume(ctx, held)
	self.lock.Lock()
	self.undialed = nil
	if away {
		self.undialed = held
	}
	self.lock.Unlock()
	if err != nil {
		self.control.notAttached(held.sessionId, "its session was not resumed", err)
		return false
	}
	return true
}

// Whether the last dial for the view's lost session did not reach its host.
func (self *harnessRemoteControlView) away() bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.undialed != nil && self.undialed == self.session
}

// What the ssh package says where the host takes none of this device's keys. It
// has no error value for that.
const sshUnauthenticatedText = "ssh: unable to authenticate"

// Whether err is a host's or this device's no to a session, which another dial
// would meet again. Any other error of a dial is of the way to the host.
func harnessSessionRefused(err error) bool {
	if errors.Is(err, errRemoteHarnessUnread) {
		return false
	}
	if refusal := (*HarnessLinkRefusal)(nil); errors.As(err, &refusal) {
		return true
	}
	for _, refusal := range []error{ErrHarnessRpcRefused, ErrHarnessRpcMalformed, ErrHarnessRpcLineTooLong,
		ErrHarnessAttachOriginRefused, ErrRemoteHarnessUnavailable, ErrSshDeviceKeyRefused, ErrSshCommandRefused,
		ErrDeviceUnconsented, ErrEnclaveEvidenceInvalid, ErrEnclaveEvidenceRefused} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	var channel *ssh.OpenChannelError
	return errors.As(err, &channel) || err != nil && strings.Contains(err.Error(), sshUnauthenticatedText)
}

// Attaches to the same run again. The host, its key and its incarnation, this
// device and the agent must all be the ones the view was opened on. Where it
// fails, away says whether the host was not reached, rather than refused.
func (self *harnessRemoteControlView) resume(ctx context.Context, held *HarnessRemoteSession) (away bool, err error) {
	settings := self.control.core.settings
	if settings == nil || settings.Ssh == nil || settings.Ssh.EvidenceTimeout <= 0 {
		return false, ErrHarnessRpcRefused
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
	next, err := self.control.core.openRemoteHarnessAs(life, self.permit, cmp.Or(self.enclave, self.name), held.sessionId)
	if err != nil {
		standing, inTime := interrupted(), timeout()
		return standing && (!inTime || !harnessSessionRefused(err)), err
	}
	row, err := next.SessionAgent(life)
	before, opened := held.codec.link.(*sshDeviceLink)
	after, reopened := next.codec.link.(*sshDeviceLink)
	same := err == nil && row.Id == self.attached && row.Run == held.sessionId &&
		opened && reopened && sameHarnessManagementGrant(life, before.grant, after.grant)
	standing, inTime := interrupted(), timeout()
	if !same || !standing || !inTime || !self.hold(next) {
		// a link that ended before it named its agent reached no answer
		away = standing && err != nil && (!inTime || self.cut(ctx, next))
		next.Close()
		return away, errors.Join(ErrHarnessRpcRefused, err)
	}
	keep = true
	go func() {
		<-next.closed
		cancel()
	}()
	return false, nil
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
