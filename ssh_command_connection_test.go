//go:build !ios_extension && !sidecar_http && !js

// One connection for the commands of a device to an enclave (ssh_command_connection.go, ssh_device_channels.go), between
// the real two ends: what is shared, what isn't, and that a command's end or refusal is its own.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
)

// A guest whose commands last until the test lets them end.
type testSshSharedGuest struct {
	started chan string
	stopped chan string

	stateLock   sync.Mutex
	keyReleases map[string]chan struct{}
}

func (self *testSshSharedGuest) ready(user, operation string) bool { return true }

func (self *testSshSharedGuest) release(command string) chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keyReleases[command] == nil {
		self.keyReleases[command] = make(chan struct{})
	}
	return self.keyReleases[command]
}

func (self *testSshSharedGuest) run(ctx context.Context, op *sshOperation, streams *sshCommandStreams) (uint32, error) {
	command := op.exec.Command
	self.started <- command
	select {
	case <-self.release(command):
	case <-ctx.Done():
		self.stopped <- command
		return 0, ctx.Err()
	}
	_, err := streams.output.Write([]byte("ran " + command))
	return 0, err
}

// A device's connection to the enclave, whose enclave can fall silent.
type testSshSharedConn struct {
	net.Conn
	silent atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (self *testSshSharedConn) Read(b []byte) (int, error) {
	n, err := self.Conn.Read(b)
	if self.silent.Load() && err == nil {
		<-self.closed
		return 0, net.ErrClosed
	}
	return n, err
}

func (self *testSshSharedConn) Close() error {
	self.once.Do(func() { close(self.closed) })
	return self.Conn.Close()
}

// The sponsor's device and its enclave, whose guest runs what agents ask of it.
type testSshShared struct {
	*testSshCommand
	t           *testing.T
	core        *Sidecar
	target      RemoteHarnessTarget
	clock       *harnessTestClock
	guest       *testSshSharedGuest
	connections *sshCommandConnections
	quotes      atomic.Int32

	stateLock sync.Mutex
	conns     []*testSshSharedConn
	ends      []<-chan error
}

func newTestSshShared(t *testing.T) *testSshShared {
	t.Helper()
	command := newTestSshCommand(t)
	self := &testSshShared{testSshCommand: command, t: t, connections: &sshCommandConnections{},
		guest: &testSshSharedGuest{started: make(chan string, 16), stopped: make(chan string, 16), keyReleases: map[string]chan struct{}{}}}
	command.caller.server.commands = self.guest
	quote := command.caller.server.quote
	command.caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
		self.quotes.Add(1)
		return quote(ctx, nonce, exchange)
	}
	self.core, self.target = newTestSshEnclaveCore(t, command.caller, command.world, command.host, func(context.Context) error { return errors.New("no route to the service") })
	self.clock = &harnessTestClock{now: self.core.clock.Now(), armed: make(chan struct{})}
	self.core.clock = self.clock
	// what an agent's command in the enclave reaches
	command.reach(t, command.client("exec"))
	t.Cleanup(self.connections.close)
	return self
}

func (self *testSshShared) dial(context.Context, Id, Id) (net.Conn, error) {
	_, conn, done := self.caller.connect(self.t)
	shared := &testSshSharedConn{Conn: conn, closed: make(chan struct{})}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.conns, self.ends = append(self.conns, shared), append(self.ends, done)
	return shared, nil
}

func (self *testSshShared) dials() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.conns)
}

func (self *testSshShared) conn(index int) *testSshSharedConn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.conns[index]
}

// Told once the enclave has seen the end of the connection.
func (self *testSshShared) end(index int) <-chan error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ends[index]
}

// Waits until the enclave has seen the end of the connection.
func (self *testSshShared) ended(index int) {
	self.t.Helper()
	select {
	case <-self.end(index):
	case <-self.t.Context().Done():
		self.t.Fatalf("connection %d stands", index)
	}
}

// One agent's command on its way.
type testSshSharedCall struct {
	t      *testing.T
	done   chan error
	output *sshExecOutput
	cancel context.CancelFunc
}

// Sends the command that text is, by an agent's run of its own.
func (self *testSshShared) call(text string, change ...func(client *sshCommandClient)) *testSshSharedCall {
	self.t.Helper()
	client, key := self.client("exec"), sha256.Sum256([]byte(text))
	client.op.key, client.op.exec = key[:], sshExecFields{Command: text}
	client.op.egress, client.op.timeout, client.origin = EnclaveEgressNone, 120, HarnessRunOrigin(NewId(), NewId(), true)
	call := &testSshSharedCall{t: self.t, done: make(chan error, 1), output: &sshExecOutput{limit: 64}}
	client.onOutput, client.shared = call.output.append, self.connections
	for _, each := range change {
		each(client)
	}
	ctx, cancel := context.WithCancel(self.t.Context())
	call.cancel = cancel
	self.t.Cleanup(cancel)
	go func() {
		args, err := self.core.openSshEnclaveHarness(client.dial(ctx, self.host.device), self.target, Id{}, client.origin, false, self.dial)
		if args != nil {
			err = errors.New("a command was given a session")
		}
		call.done <- err
	}()
	return call
}

// Sends the command and waits until the enclave runs it.
func (self *testSshShared) running(text string, change ...func(client *sshCommandClient)) *testSshSharedCall {
	self.t.Helper()
	call := self.call(text, change...)
	select {
	case started := <-self.guest.started:
		if started != text {
			self.t.Fatalf("%q started, not %q", started, text)
		}
	case err := <-call.done:
		self.t.Fatalf("%q didn't start: %v", text, err)
	}
	return call
}

// Lets the command end, and reads its answer.
func (self *testSshShared) finish(call *testSshSharedCall, text string) {
	self.t.Helper()
	close(self.guest.release(text))
	if err := <-call.done; err != nil || call.output.stdout.String() != "ran "+text {
		self.t.Errorf("%q answered %q, %v", text, call.output.stdout.String(), err)
	}
}

// Many agents of one device count as one session of the enclave's, with one evidence, and each has its own answer. A refused
// command and a cancelled one leave the others alone. The connection stays for a while and then ends.
func TestSshCommandsShareAConnection(t *testing.T) {
	world := newTestSshShared(t)
	world.caller.server.local.settings.ClientSessionMaxCount = 1
	first, second, third := world.running("first"), world.running("second"), world.running("third")
	world.finish(second, "second")
	again := world.call("first")
	if err := <-again.done; err == nil || again.output.stdout.Len() != 0 {
		t.Errorf("a command ran twice: %q, %v", again.output.stdout.String(), err)
	}
	third.cancel()
	if err := <-third.done; !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled command: %v", err)
	}
	if stopped := <-world.guest.stopped; stopped != "third" {
		t.Errorf("%q stopped, not the third", stopped)
	}
	lookup := world.call("second", func(client *sshCommandClient) {
		client.op.operation, client.op.exec, client.op.egress, client.op.timeout = "lookup", sshExecFields{}, "", 0
	})
	if err := <-lookup.done; err == nil {
		t.Error("another run looked up the second's command")
	}
	world.finish(first, "first")
	world.finish(world.running("fourth"), "fourth")
	if world.dials() != 1 || world.quotes.Load() != 1 {
		t.Fatalf("%d connections with %d evidences", world.dials(), world.quotes.Load())
	}
	// nothing uses it any more
	world.clock.Advance(world.core.settings.Ssh.ConnectionKeepTimeout + time.Second)
	world.ended(0)
	world.caller.receiptLock.Lock()
	receipts := len(world.caller.receipts)
	world.caller.receiptLock.Unlock()
	if receipts != 8 {
		t.Errorf("%d receipts for the opening and the end of four commands", receipts)
	}
	world.finish(world.running("fifth"), "fifth")
	if world.dials() != 2 || world.quotes.Load() != 2 {
		t.Errorf("a later command: %d connections with %d evidences", world.dials(), world.quotes.Load())
	}
}

// A connection that is over holds no timer until its keep time, whether its last command left it before or after, and one
// that never opened holds none either: a goroutine that is left here fails the bubble.
func TestSshConnectionThatIsOverKeepsNoTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, leftFirst := range []bool{true, false} {
			use := &sshConnectionUse{clock: newTestConfigClock(), keep: time.Minute, end: func() { t.Error("a connection that is over was ended again") }}
			if !use.take(1) {
				t.Fatal("no place on a new connection")
			}
			if leftFirst {
				use.leave()
				use.over()
			} else {
				use.over()
				use.leave()
			}
			if use.take(1) {
				t.Error("a place on a connection that is over")
			}
		}
		connections, unreached := &sshCommandConnections{}, errors.New("unreached")
		args := &sshCommandConnectionArgs{
			settings: DefaultSshSettings(), clock: newTestConfigClock(), life: t.Context(), standing: func() bool { return true },
			open: func(context.Context) (net.Conn, ssh.Conn, error) { return nil, nil, unreached },
		}
		if err := connections.call(t.Context(), args, nil); !errors.Is(err, unreached) {
			t.Errorf("a connection that never opened: %v", err)
		}
	})
}

// What another connection has to be made for.
func TestSshCommandTakesAnotherConnection(t *testing.T) {
	for name, change := range map[string]func(world *testSshShared, client *sshCommandClient){
		"a new policy": func(world *testSshShared, _ *sshCommandClient) { world.world.policy.Version += 1 },
		"old evidence": func(world *testSshShared, _ *sshCommandClient) {
			world.clock.Advance(world.core.settings.Ssh.ConnectionJoinTimeout)
		},
		"another user": func(_ *testSshShared, client *sshCommandClient) {
			client.op.user, client.op.egress, client.op.timeout, client.origin = "root", "", 0, HarnessPersonOrigin()
		},
		"no more places": func(world *testSshShared, _ *sshCommandClient) {
			world.core.settings.Ssh.ConnectionCommandMaxCount = 1
		},
		"no more places in the enclave": func(world *testSshShared, _ *sshCommandClient) {
			world.caller.server.local.settings.ConnectionCommandMaxCount = 1
		},
		"a connection of its own": func(_ *testSshShared, client *sshCommandClient) { client.shared = nil },
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestSshShared(t)
			if name == "no more places in the enclave" {
				change(world, nil)
			}
			first := world.running("first")
			second := world.running("second", func(client *sshCommandClient) { change(world, client) })
			if world.dials() != 2 || world.quotes.Load() != 2 {
				t.Errorf("%d connections with %d evidences", world.dials(), world.quotes.Load())
			}
			world.finish(second, "second")
			world.finish(first, "first")
		})
	}
}

// Where the enclave no longer answers, a new command isn't held by it: it takes another connection and runs once. One that
// was there waits no longer than its cancel and a time for the answer.
func TestSshCommandLeavesASilentConnection(t *testing.T) {
	world := newTestSshShared(t)
	timeout := world.core.settings.Ssh.ConnectionChannelTimeout
	first := world.running("first")
	world.conn(0).silent.Store(true)
	passed := func(call *testSshSharedCall, what string, waits func() bool) error {
		t.Helper()
		for {
			select {
			case err := <-call.done:
				return err
			case started := <-world.guest.started:
				if started != "second" {
					t.Fatalf("%s: %q started", what, started)
				}
				close(world.guest.release("second"))
			case <-time.After(20 * time.Millisecond):
				if waits() {
					world.clock.Advance(timeout)
				}
			case <-t.Context().Done():
				t.Fatalf("%s: %v", what, t.Context().Err())
			}
		}
	}
	second := world.call("second")
	if err := passed(second, "a command after the silence", func() bool { return world.dials() < 2 }); err != nil || second.output.stdout.String() != "ran second" {
		t.Errorf("a command after the silence: %q, %v", second.output.stdout.String(), err)
	}
	if world.dials() != 2 {
		t.Errorf("%d connections", world.dials())
	}
	first.cancel()
	if err := passed(first, "a cancelled command in the silence", func() bool { return true }); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled command in the silence: %v", err)
	}
}

// The end of the device's host ends its commands, and no later one runs. A connection that a command still opens has no more
// use once that is cancelled.
func TestSshCommandConnectionsClose(t *testing.T) {
	world := newTestSshShared(t)
	first := world.running("first")
	world.connections.close()
	if err := <-first.done; err == nil {
		t.Error("a command outlived its device's host")
	}
	if stopped := <-world.guest.stopped; stopped != "first" {
		t.Errorf("%q stopped", stopped)
	}
	world.ended(0)
	if err := <-world.call("second").done; !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Errorf("a command after the end: %v", err)
	}

	connections, opening, over := &sshCommandConnections{}, make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	args := &sshCommandConnectionArgs{settings: DefaultSshSettings(), clock: world.clock, life: t.Context(), standing: func() bool { return true },
		open: func(ctx context.Context) (net.Conn, ssh.Conn, error) {
			close(opening)
			<-ctx.Done()
			close(over)
			return nil, nil, ctx.Err()
		}}
	done := make(chan error, 1)
	go func() {
		done <- connections.call(ctx, args, func(*sshCommandConnection, ssh.Channel, <-chan *ssh.Request) error { return nil })
	}()
	<-opening
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled opening: %v", err)
	}
	<-over
}

// The connection ends once the device's right to the enclave is over, whatever its commands do.
func TestSshCommandConnectionEndsWithItsRight(t *testing.T) {
	world := newTestSshShared(t)
	first := world.running("first")
	t.Cleanup(world.core.InstallAuthority(nil))
	// The command can end first, at the enclave's next padding, which comes in real time. The connection asks for its own right at an
	// interval of the clock, which goes on, but never as far as an unused connection is kept.
	interval, left := world.core.settings.Ssh.CommandRecheckInterval, world.core.settings.Ssh.ConnectionKeepTimeout/2
	answered, over := first.done, world.end(0)
	for answered != nil || over != nil {
		select {
		case err := <-answered:
			if err == nil {
				t.Error("a command of a device without its network answered")
			}
			answered = nil
		case <-over:
			over = nil
		case <-time.After(20 * time.Millisecond):
			if interval <= left {
				left -= interval
				world.clock.Advance(interval)
			}
		case <-t.Context().Done():
			t.Fatal("the connection stands")
		}
	}
}

// A command that says nothing ends once its own right is over, though its device's stands, and leaves the others alone.
func TestSshCommandEndsWithItsOwnRight(t *testing.T) {
	world := newTestSshShared(t)
	over := atomic.Bool{}
	first := world.running("first", func(client *sshCommandClient) {
		current := client.current
		client.current = func() bool { return !over.Load() && current() }
	})
	second := world.running("second")
	over.Store(true)
	for ended := false; !ended; {
		select {
		case err := <-first.done:
			if !errors.Is(err, ErrHarnessRpcRefused) {
				t.Errorf("a command without its right: %v", err)
			}
			ended = true
		case <-time.After(20 * time.Millisecond):
			world.clock.Advance(world.core.settings.Ssh.CommandRecheckInterval)
		case <-t.Context().Done():
			t.Fatal("it goes on")
		}
	}
	if stopped := <-world.guest.stopped; stopped != "first" {
		t.Errorf("%q stopped, not the first", stopped)
	}
	world.finish(second, "second")
	if world.dials() != 1 {
		t.Errorf("%d connections", world.dials())
	}
}

// On one connection a command and a Harness session refuse each other, whichever came first.
func TestSshCommandAndSessionNeverShare(t *testing.T) {
	world := newTestSshShared(t)
	local, host := world.caller.local, world.host
	open := func() (ssh.Conn, net.Conn, *sshDeviceGrant) {
		t.Helper()
		ctx, conn, _ := world.caller.connect(t)
		grant := &sshDeviceGrant{local: local, source: AclSidecarSubject(local.device), target: host.device, sourceKey: local.signer.PublicKey(), enclave: host}
		client, err := local.login(ctx, conn, "agent", grant, world.world.verifier)
		if err != nil {
			t.Fatal(err)
		}
		return client, conn, grant
	}
	session := func(client ssh.Conn, grant *sshDeviceGrant) error {
		channel, requests, err := client.OpenChannel("session", nil)
		if err != nil {
			return err
		}
		go ssh.DiscardRequests(requests)
		if _, err := local.bindOrigin(channel, client.SessionID(), grant, HarnessPersonOrigin(), world.core.SignHarnessAttachOrigin); err != nil {
			return err
		}
		if accepted, err := channel.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"ur harness rpc --manage"})); err != nil || !accepted {
			return errors.Join(ErrHarnessRpcRefused, err)
		}
		return nil
	}
	command := func(client ssh.Conn, conn net.Conn, grant *sshDeviceGrant, text string) error {
		channel, requests, err := client.OpenChannel("session", nil)
		if err != nil {
			return err
		}
		sent, key := world.client("exec"), sha256.Sum256([]byte(text))
		sent.op.key, sent.op.exec = key[:], sshExecFields{Command: text}
		binding, err := local.bindOrigin(channel, client.SessionID(), grant, sent.origin, world.core.SignHarnessAttachOrigin)
		if err != nil {
			return err
		}
		login := *grant
		login.login = "agent"
		return sent.serve(t.Context(), local.commandLink(client.SessionID(), channel, conn, func() bool { return true }, &login, sent.origin), requests, binding, world.core.SignHarnessAttachOrigin)
	}

	client, conn, grant := open()
	done := make(chan error, 1)
	go func() { done <- command(client, conn, grant, "first") }()
	if started := <-world.guest.started; started != "first" {
		t.Fatalf("%q started", started)
	}
	if err := session(client, grant); err == nil {
		t.Error("a session opened beside a command")
	}
	close(world.guest.release("first"))
	if err := <-done; err != nil {
		t.Errorf("the command beside a refused session: %v", err)
	}
	client.Close()

	client, _, grant = open()
	if err := session(client, grant); err != nil {
		t.Fatal(err)
	}
	var refused *ssh.OpenChannelError
	if _, _, err := client.OpenChannel("session", nil); !errors.As(err, &refused) || refused.Reason != ssh.Prohibited {
		t.Errorf("a channel beside a session: %v", err)
	}
	client.Close()
}
