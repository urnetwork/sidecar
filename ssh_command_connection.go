//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// One connection for the commands of one device to one enclave as one user (DESIGN-COMPUTE.md §53.6), at the device's end.
// ssh_device_channels.go is the enclave's.
//
//	a command     has a channel of its own, with its own signed origin and its own effect proof, and every check that it had
//	              on a connection of its own, at each interval while it is silent too. Its end, its cancel, its refusal and
//	              the end of its own right end that channel alone
//	a connection  is dialed by the first command that needs it, for as long as the device's own right to the enclave stands,
//	              and asked for its evidence once. It closes ConnectionKeepTimeout after its last command
//	who joins     a command to the same incarnation, by the same two keys, as the same user, under the same version of the
//	              signed policy, and at most ConnectionJoinTimeout after the evidence. Any other dials again
//	a dead one    a command whose channel doesn't open takes a connection of its own. Nothing of it has left by then
//	apart         a person's shell has a connection to itself, as every Harness session has
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

// Counts what uses a connection, and ends it once nothing did for keep. Safe for concurrent use.
type sshConnectionUse struct {
	clock Clock
	keep  time.Duration
	// ends the connection. Called once, without the lock
	end func()

	stateLock sync.Mutex
	count     int
	ended     bool
	stop      func() bool
}

// Whether one more use has a place among max.
func (self *sshConnectionUse) take(max int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended || max <= self.count {
		return false
	}
	self.count += 1
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
	return true
}

// Gives a use's place back.
func (self *sshConnectionUse) leave() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.count -= 1
	if self.count == 0 && !self.ended {
		self.stop = self.clock.AfterFunc(self.keep, self.close)
	}
}

// Ends the connection now if nothing uses it.
func (self *sshConnectionUse) close() {
	last := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ended || 0 < self.count {
			return false
		}
		self.ended = true
		return true
	}()
	if last {
		self.end()
	}
}

// The connection is over for a reason of its own. Nothing else takes a place on it, and nothing waits any more to end it.
func (self *sshConnectionUse) over() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended = true
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
}

// Which commands may share a connection.
type sshCommandConnectionKey struct {
	network     Id
	member      Id
	enclave     Id
	device      Id
	incarnation uint64
	user        string
	// the version of the signed policy that the evidence is held to, 0 where no evidence binds a session
	policy uint64
	// of both keys and of what the incarnation's provisioning proved
	host [sha256.Size]byte
}

// The key of a command's route, whose grant is verified.
func newSshCommandConnectionKey(target *RemoteHarnessTarget, grant *sshDeviceGrant, verifier *EnclaveVerifier) (sshCommandConnectionKey, error) {
	key := sshCommandConnectionKey{network: target.NetworkId, member: target.MemberId, enclave: target.EnclaveId, device: target.writer,
		incarnation: target.Incarnation, user: grant.login}
	bound, err := verifier.sshSessionBound(grant.enclave)
	if err != nil {
		return key, err
	}
	if bound {
		policy, err := verifier.policy()
		if err != nil || policy == nil {
			return key, ErrEnclaveProviderRefused
		}
		key.policy = policy.Version
	}
	deterministic := proto.MarshalOptions{Deterministic: true}
	keys, err := deterministic.Marshal(grant.enclave.keys)
	if err != nil {
		return key, ErrEnclaveEvidenceInvalid
	}
	result, err := deterministic.Marshal(grant.enclave.result)
	if err != nil {
		return key, ErrEnclaveEvidenceInvalid
	}
	key.host = sha256.Sum256(ssh.Marshal(struct {
		Source, Target, Bootstrap, Keys, Result []byte
		Bound                                   bool
	}{Source: grant.sourceKey.Marshal(), Target: grant.targetKey.Marshal(), Bootstrap: grant.enclave.bootstrap, Keys: keys, Result: result, Bound: bound}))
	return key, nil
}

// How a connection of a key is made, and whether the device may still have it.
type sshCommandConnectionArgs struct {
	key      sshCommandConnectionKey
	settings *SshSettings
	clock    Clock
	// The dial, the login and the evidence, for as long as ctx lives.
	open func(ctx context.Context) (net.Conn, ssh.Conn, error)
	// Whether the device's own right to the enclave stands, whatever command asks
	standing func() bool
	// the device's run
	life context.Context
}

// One connection, open or being opened.
type sshCommandConnection struct {
	args   *sshCommandConnectionArgs
	use    *sshConnectionUse
	cancel context.CancelFunc
	checks sshRecheck
	// closed once it opened or failed. The fields below are read after that alone
	ready  chan struct{}
	err    error
	conn   net.Conn
	client ssh.Conn
	joinBy time.Time
}

// The connections of one device's commands, by whom they serve. The zero value has none.
type sshCommandConnections struct {
	stateLock      sync.Mutex
	closed         bool
	keyConnections map[sshCommandConnectionKey]*sshCommandConnection
	// every one that isn't over, also those that no command joins any more
	open map[*sshCommandConnection]bool
}

// Ends every connection, with the commands on it. No other opens. Safe on nil.
func (self *sshCommandConnections) close() {
	if self == nil {
		return
	}
	connections := func() map[*sshCommandConnection]bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		return maps.Clone(self.open)
	}()
	for connection := range connections {
		connection.cancel()
	}
}

// The connection that args' command has a place on, and whether another command made it. The caller leaves it. Nil once
// closed.
func (self *sshCommandConnections) take(args *sshCommandConnectionArgs) (*sshCommandConnection, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, false
	}
	if connection := self.keyConnections[args.key]; connection != nil && connection.joinable() && connection.use.take(args.settings.ConnectionCommandMaxCount) {
		return connection, true
	}
	ctx, cancel := context.WithCancel(args.life)
	connection := &sshCommandConnection{args: args, cancel: cancel, ready: make(chan struct{})}
	connection.use = &sshConnectionUse{clock: args.clock, keep: args.settings.ConnectionKeepTimeout, count: 1, end: cancel}
	if self.keyConnections == nil {
		self.keyConnections, self.open = map[sshCommandConnectionKey]*sshCommandConnection{}, map[*sshCommandConnection]bool{}
	}
	self.keyConnections[args.key], self.open[connection] = connection, true
	go func() {
		defer func() {
			self.forget(connection)
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.open, connection)
		}()
		connection.run(ctx)
	}()
	return connection, false
}

// Lets no other command join connection. Those that have a place on it keep it.
func (self *sshCommandConnections) forget(connection *sshCommandConnection) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keyConnections[connection.args.key] == connection {
		delete(self.keyConnections, connection.args.key)
	}
}

// Whether a new command may still join: while it opens, and for a time after its evidence.
func (self *sshCommandConnection) joinable() bool {
	select {
	case <-self.ready:
		return self.err == nil && self.args.clock.Now().Before(self.joinBy)
	default:
		return true
	}
}

// Opens the connection and holds it until ctx ends, the other end is gone or the device's right to it is.
func (self *sshCommandConnection) run(ctx context.Context) {
	defer self.cancel()
	defer self.use.over()
	self.conn, self.client, self.err = self.args.open(ctx)
	self.joinBy = self.args.clock.Now().Add(self.args.settings.ConnectionJoinTimeout)
	close(self.ready)
	if self.err != nil {
		return
	}
	defer self.conn.Close()
	stop := context.AfterFunc(ctx, func() { self.conn.Close() })
	defer stop()
	self.checks.start(self.args.clock, self.args.settings.CommandRecheckInterval, self.args.standing, func() { self.conn.Close() })
	defer self.checks.end()
	self.client.Wait()
}

// Gives the command's place back. A connection that nobody waits for any more isn't opened to its end.
func (self *sshCommandConnection) leave() {
	self.use.leave()
	select {
	case <-self.ready:
	default:
		self.use.close()
	}
}

// Opens the command's own channel. A connection that doesn't answer within the time that settings give is of no use to it.
func (self *sshCommandConnection) channel(ctx context.Context) (ssh.Channel, <-chan *ssh.Request, error) {
	type opened struct {
		channel  ssh.Channel
		requests <-chan *ssh.Request
		err      error
	}
	answer, over := make(chan *opened), make(chan struct{})
	defer close(over)
	go func() {
		channel, requests, err := self.client.OpenChannel("session", nil)
		select {
		case answer <- &opened{channel: channel, requests: requests, err: err}:
		case <-over:
			if err == nil {
				go ssh.DiscardRequests(requests)
				channel.Close()
			}
		}
	}()
	select {
	case got := <-answer:
		return got.channel, got.requests, got.err
	case <-self.args.clock.After(self.args.settings.ConnectionChannelTimeout):
		return nil, nil, ErrHarnessRpcRefused
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// Has serve run one command on a channel of its own. Once ctx ended its channel is closed. An enclave that doesn't answer
// that in time isn't waited for, and whatever still comes from it meets a command that is no longer current.
func (self *sshCommandConnections) call(ctx context.Context, args *sshCommandConnectionArgs,
	serve func(connection *sshCommandConnection, channel ssh.Channel, requests <-chan *ssh.Request) error) error {
	for {
		connection, joined := self.take(args)
		if connection == nil {
			return ErrRemoteHarnessUnavailable
		}
		select {
		case <-connection.ready:
		case <-ctx.Done():
			connection.leave()
			return ctx.Err()
		}
		if connection.err != nil {
			connection.leave()
			return connection.err
		}
		channel, requests, err := connection.channel(ctx)
		if err != nil {
			self.forget(connection)
			connection.leave()
			if joined && ctx.Err() == nil {
				continue
			}
			return err
		}
		done := make(chan error, 1)
		go func() {
			err := serve(connection, channel, requests)
			channel.Close()
			go ssh.DiscardRequests(requests)
			connection.leave()
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			channel.Close()
			select {
			case <-done:
			case <-args.clock.After(args.settings.ConnectionChannelTimeout):
				self.forget(connection)
			}
			return ctx.Err()
		}
	}
}

// Runs command on the connection that its kind has to target, whose grant the caller verified. What a command alone rests
// on is asked for its own channel. The connection rests on the device's right to the enclave, and outlives the command.
func (self *Sidecar) callSshCommand(ctx context.Context, command *sshCommandDial, target RemoteHarnessTarget, grant *sshDeviceGrant, verifier *EnclaveVerifier,
	origin *HarnessOrigin, dial SshDeviceDial) error {
	asked := ctx
	ctx, cancel := context.WithCancel(asked)
	defer cancel()
	allowed := func() bool { return command.allowed(ctx, target.writer, Id{}, origin, false) }
	if !allowed() {
		return ErrHarnessRpcRefused
	}
	key, err := newSshCommandConnectionKey(&target, grant, verifier)
	if err != nil {
		return err
	}
	local, life, right := grant.local, target.scope.host.ctx, *grant
	standing := func() bool { return target.standing() && right.verifyFollowed(life) == nil }
	args := &sshCommandConnectionArgs{key: key, settings: local.settings, clock: clockOrReal(self.clock), life: life, standing: standing}
	args.open = func(ctx context.Context) (net.Conn, ssh.Conn, error) {
		// see openSshEnclaveHarness
		private := context.WithValue(ctx, sshEnclaveWindowKey{}, &sshEnclaveWindow{core: self, network: target.NetworkId, device: target.writer, allowed: standing})
		conn, err := dial(private, target.NetworkId, target.writer)
		if err != nil {
			return nil, nil, err
		}
		if conn == nil {
			return nil, nil, ErrHarnessRpcRefused
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		client, err := (ssh.Conn)(nil), ErrHarnessRpcRefused
		if standing() && conn.SetDeadline(sshTransportDeadline(local.settings.SessionIdleTimeout)) == nil {
			signedIn := &sshDeviceGrant{local: local, source: grant.source, target: grant.target, sourceKey: grant.sourceKey, enclave: grant.enclave, login: grant.login}
			client, err = local.login(ctx, conn, grant.login, signedIn, verifier)
		}
		if err != nil {
			conn.Close()
			return nil, nil, err
		}
		return conn, client, nil
	}
	// The connection asks for the device's right alone, so a command that says nothing is asked for its own here.
	checks := &sshRecheck{}
	checks.start(args.clock, local.settings.CommandRecheckInterval, func() bool { return allowed() && grant.verifyFollowed(ctx) == nil }, cancel)
	defer checks.end()
	err = command.connections.call(ctx, args, func(connection *sshCommandConnection, channel ssh.Channel, requests <-chan *ssh.Request) error {
		binding, err := local.bindOrigin(channel, connection.client.SessionID(), grant, origin, self.SignHarnessAttachOrigin)
		if err != nil {
			return err
		}
		if !allowed() || grant.verifyFollowed(ctx) != nil {
			return ErrHarnessRpcRefused
		}
		link := local.commandLink(connection.client.SessionID(), channel, connection.conn, nil, grant, origin)
		link.beside.Store(true)
		return command.serve(link, requests, binding, self.SignHarnessAttachOrigin)
	})
	if asked.Err() == nil && errors.Is(err, context.Canceled) {
		// its right ended, and nobody cancelled it
		return ErrHarnessRpcRefused
	}
	return err
}
