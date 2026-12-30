//go:build !ios_extension && !sidecar_http && !js

// The channels of one connection to this endpoint, as its host serves them. A Harness session has its connection to
// itself, and its end is the connection's. The commands of a device in an enclave share one (ssh_command_connection.go is
// the device's end), which counts as one of §12.4's sessions:
//
//	a channel     signs its own origin and its own command, and each is checked as on a connection of its own
//	              (serveCommand). Its end or its refusal ends no other
//	the purpose   is the first signed one's. Where a command stands no session opens, and where a session is no command
//	the count     ConnectionCommandMaxCount at once
//	the end       the device's, or ConnectionKeepTimeout after the last command, or the first interval at which the device
//	              may no longer reach this host

package sidecar

import (
	"context"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"
)

// What one connection's channels are for. Safe for concurrent use.
type sshDeviceChannels struct {
	use *sshConnectionUse
	max int

	stateLock sync.Mutex
	open      int
	commands  bool
	session   bool
}

// Whether another channel may open, and why not.
func (self *sshDeviceChannels) take() (ssh.RejectionReason, string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.session || self.max <= 1 && 0 < self.open {
		return ssh.Prohibited, "one session per attach", false
	}
	if !self.use.take(self.max) {
		return ssh.ResourceShortage, "no more commands on this connection", false
	}
	self.open += 1
	return 0, "", true
}

// Gives back the place that take gave a channel.
func (self *sshDeviceChannels) leave() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open -= 1
	self.use.leave()
}

// Whether a channel may be a command's. Then no session opens on the connection.
func (self *sshDeviceChannels) takesCommand() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commands = self.commands || !self.session
	return !self.session
}

// Whether a channel may be a Harness session's, alone on its connection. Then nothing else opens there.
func (self *sshDeviceChannels) takesSession() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.commands || 1 < self.open {
		return false
	}
	self.session = true
	return true
}

// Whether the connection goes on once its first channel ended: for commands, also those that haven't signed yet.
func (self *sshDeviceChannels) goesOn() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.commands || !self.session && 0 < self.open
}

// Serves an authenticated connection's channels, first the one that is already offered where there is one, until the
// connection is over and everything on it has ended. The answer is the first channel's.
func (self *SshDeviceEndpoint) serveChannels(ctx context.Context, conn net.Conn, stop func() bool, grant *sshDeviceGrant, exchange []byte, first ssh.NewChannel, channels <-chan ssh.NewChannel) error {
	settings := self.local.settings
	if first == nil {
		offered, ok := <-channels
		if !ok {
			return ErrHarnessRpcRefused
		}
		first = offered
	}
	served := &sshDeviceChannels{max: 1, use: &sshConnectionUse{clock: self.clock, keep: settings.ConnectionKeepTimeout, end: func() { conn.Close() }}}
	if self.enclave != nil && self.commands != nil {
		served.max = max(1, settings.ConnectionCommandMaxCount)
	}
	defer served.use.over()
	var work sync.WaitGroup
	defer work.Wait()
	checks := &sshRecheck{}
	checks.start(self.clock, settings.CommandRecheckInterval, func() bool { return self.checkFlow(ctx, conn, grant) == nil }, func() { conn.Close() })
	defer checks.end()
	defer conn.Close()
	serve := func(next ssh.NewChannel, grant *sshDeviceGrant, ended func(err error)) error {
		if next.ChannelType() != "session" || len(next.ExtraData()) != 0 {
			next.Reject(ssh.Prohibited, "only a Harness session is available")
			return ErrHarnessRpcRefused
		}
		if reason, why, ok := served.take(); !ok {
			next.Reject(reason, why)
			return ErrHarnessRpcRefused
		}
		channel, requests, err := next.Accept()
		if err != nil {
			served.leave()
			return err
		}
		link := &sshDeviceLink{exchange: append([]byte(nil), exchange...), channel: channel, conn: conn, stop: stop, idle: settings.SessionIdleTimeout, grant: grant}
		link.beside.Store(true)
		work.Go(func() {
			err := self.serveRequests(ctx, link, grant, exchange, requests, served)
			link.Close()
			go ssh.DiscardRequests(requests)
			served.leave()
			ended(err)
		})
		return nil
	}
	done := make(chan error, 1)
	if err := serve(first, grant, func(err error) { done <- err }); err != nil {
		return err
	}
	var result error
	waiting := done
	for {
		select {
		case result = <-waiting:
			if !served.goesOn() {
				return result
			}
			waiting = nil
		case next, ok := <-channels:
			if !ok {
				if waiting != nil {
					result = <-waiting
				}
				return result
			}
			own := *grant
			_ = serve(next, &own, func(err error) {
				if err != nil && ctx.Err() == nil && self.target.log != nil {
					self.target.log.Infof("[ssh]a command from another device ended: %v", err)
				}
			})
		}
	}
}
