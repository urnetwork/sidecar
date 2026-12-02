//go:build !js

// The setup SSH server in a FakeEnclaveGuest's VM (CTEST-M14-02; DESIGN-COMPUTE §11.3's EPC-1 fourth form, §11.7's Setup
// over SSH, §5.5's ur-enclave-ssh-setup-v1): the provider's measured server, on loopback, which the provider's dialer
// maps the VM's setup address to. It takes a login by an installed key alone, under a host key of its own that nothing
// vouches for, since the server-bound report is what a device checks; and on request runs a session's exec:
//
//	report  the settings' SetupReportCommand: the VM's quote or report on ur-enclave-ssh-setup-v1's report data, the
//	        installed keys, the enclave id and this session's exchange hash, its bytes on standard output
//	run     the settings' SetupRunCommand: B, the payload and the secret s from standard input, each four bytes of
//	        big-endian length and then its bytes (FakeSetupFrames), run as §11.7 says
//
// Both are the fake's until ENC-M14-18 and the providers name theirs: a test gives the provider a FakeSetupExec and reads
// any command, on the same session. A shell, a subsystem, a forward and every other request are refused.

package computetest

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
)

var (
	// A command the setup server does not run, or one whose input does not read.
	ErrFakeSetupCommand = errors.New("computetest: the setup server runs no such command")
)

// One session a device opened to a VM's setup server, as a command sees it.
type FakeSetupSession struct {
	Guest *FakeEnclaveGuest
	// The session's SSH exchange hash, which the server-bound report binds.
	ExchangeHash []byte
	// The key it logged in with, in SSH's wire form.
	WireKey []byte
}

// What a setup session's exec of command does, reading stdin and writing stdout: nil for exit status 0. An error
// wrapping ErrFakeEnclaveBootRefused powers the VM off once the status is sent.
type FakeSetupExec func(ctx context.Context, session *FakeSetupSession, command string, stdin io.Reader, stdout io.Writer) error

// The VM's quote or report binding the keys installed now, the enclave id and this session
// (ur-enclave-ssh-setup-v1).
func (self *FakeSetupSession) Report() (*FakeGuestQuote, error) {
	installedSha256, err := sidecar.AttestSshInstalledKeysSha256(self.Guest.InstalledSshKeys())
	if err != nil {
		return nil, err
	}
	reportData, err := sidecar.AttestReportDataEnclaveSshSetup(installedSha256[:], self.Guest.vm.spec.EnclaveId[:], self.ExchangeHash)
	if err != nil {
		return nil, err
	}
	return self.Guest.Quote(reportData)
}

// Runs the payload the session copied, with B and the secret s: the guest's stand-in, or the software a test gave.
func (self *FakeSetupSession) Run(bootstrap []byte, payload []byte, secret []byte) error {
	return self.Guest.runSetup(self.WireKey, bootstrap, payload, secret)
}

// A key in SSH's wire form, given in it or as an authorized_keys line.
func fakeSshWireKey(publicKey []byte) ([]byte, error) {
	if len(publicKey) == 0 {
		return nil, errors.New("no SSH key")
	}
	if parsed, err := ssh.ParsePublicKey(publicKey); err == nil {
		return parsed.Marshal(), nil
	}
	parsed, _, _, rest, err := ssh.ParseAuthorizedKey(publicKey)
	if err != nil || 0 < len(rest) {
		return nil, errors.New("not one SSH key")
	}
	return parsed.Marshal(), nil
}

// What the run command reads: B, the payload and s, each four bytes of big-endian length and then its bytes.
func FakeSetupFrames(bootstrap []byte, payload []byte, secret []byte) []byte {
	out := []byte{}
	for _, part := range [][]byte{bootstrap, payload, secret} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

// The run command's input, each part within the settings' bound.
func (self *FakeEnclaveProvider) readSetupFrames(stdin io.Reader) ([][]byte, error) {
	parts := [][]byte{}
	for range 3 {
		var length [4]byte
		if _, err := io.ReadFull(stdin, length[:]); err != nil {
			return nil, fmt.Errorf("%w: the input ends early", ErrFakeSetupCommand)
		}
		count := binary.BigEndian.Uint32(length[:])
		if uint32(self.settings.SetupFrameMaxByteCount) < count {
			return nil, fmt.Errorf("%w: a part of %d bytes", ErrFakeSetupCommand, count)
		}
		part := make([]byte, count)
		if _, err := io.ReadFull(stdin, part); err != nil {
			return nil, fmt.Errorf("%w: the input ends early", ErrFakeSetupCommand)
		}
		parts = append(parts, part)
	}
	return parts, nil
}

// The two commands the settings name, where a test gives no FakeSetupExec.
func (self *FakeEnclaveProvider) defaultSetupExec(ctx context.Context, session *FakeSetupSession, command string, stdin io.Reader, stdout io.Writer) error {
	switch command {
	case self.settings.SetupReportCommand:
		quote, err := session.Report()
		if err != nil {
			return err
		}
		_, err = stdout.Write(quote.Evidence)
		return err
	case self.settings.SetupRunCommand:
		parts, err := self.readSetupFrames(stdin)
		if err != nil {
			return err
		}
		return session.Run(parts[0], parts[1], parts[2])
	}
	return fmt.Errorf("%w: %q", ErrFakeSetupCommand, command)
}

// One VM's setup server.
type fakeSetupServer struct {
	guest    *FakeEnclaveGuest
	listener net.Listener
	config   *ssh.ServerConfig

	stateLock sync.Mutex
	closed    bool
	accepting bool
	conns     map[net.Conn]bool
}

// Serving at once, on loopback.
func newFakeSetupServer(guest *FakeEnclaveGuest) (*fakeSetupServer, error) {
	hostKey, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(
		fakeBytes(guest.provider.seed, fmt.Sprintf("enclave setup host key %s boot %d", guest.vm.id, guest.index), ed25519.SeedSize)))
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	self := &fakeSetupServer{guest: guest, listener: listener, accepting: true, conns: map[net.Conn]bool{}}
	self.config = &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			wireKey := key.Marshal()
			if !slices.ContainsFunc(guest.InstalledSshKeys(), func(installed []byte) bool { return slices.Equal(installed, wireKey) }) {
				return nil, errors.New("a key that is not installed")
			}
			return &ssh.Permissions{Extensions: map[string]string{fakeSetupKeyExtension: string(wireKey)}}, nil
		},
	}
	self.config.AddHostKey(hostKey)
	if !guest.provider.goRun(self.serve) {
		listener.Close()
		return nil, ErrFakeEnclaveClosed
	}
	return self, nil
}

// Where a session's permissions carry the key it logged in with.
const fakeSetupKeyExtension = "computetest-wire-key"

// A connection to the server; ErrFakeEnclaveVmDown once it takes none.
func (self *fakeSetupServer) dial(ctx context.Context) (net.Conn, error) {
	accepting := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.accepting
	}()
	if !accepting {
		return nil, fmt.Errorf("%w: its setup server stopped", ErrFakeEnclaveVmDown)
	}
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "tcp", self.listener.Addr().String())
}

// Takes no new connection; the ones it holds go on.
func (self *fakeSetupServer) stopAccepting() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.accepting = false
	self.listener.Close()
}

// Ends the listener and every connection.
func (self *fakeSetupServer) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	self.accepting = false
	self.listener.Close()
	for conn := range self.conns {
		conn.Close()
	}
}

// Keeps conn for close, false once closed.
func (self *fakeSetupServer) track(conn net.Conn) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.conns[conn] = true
	return true
}

// Forgets conn.
func (self *fakeSetupServer) untrack(conn net.Conn) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.conns, conn)
}

// Accepts until the listener ends.
func (self *fakeSetupServer) serve() {
	for {
		conn, err := self.listener.Accept()
		if err != nil {
			return
		}
		if !self.track(conn) {
			conn.Close()
			return
		}
		served := self.guest.provider.goRun(func() {
			defer self.untrack(conn)
			defer conn.Close()
			self.serveConn(conn)
		})
		if !served {
			conn.Close()
			return
		}
	}
}

// One connection: its handshake, and the sessions it opens.
func (self *fakeSetupServer) serveConn(conn net.Conn) {
	// a peer that never speaks is dropped
	provider := self.guest.provider
	stop := func() bool { return false }
	if 0 < provider.settings.SetupHandshakeTimeout {
		stop = provider.clock.AfterFunc(provider.settings.SetupHandshakeTimeout, func() { conn.Close() })
	}
	serverConn, channels, requests, err := ssh.NewServerConn(conn, self.config)
	stop()
	if err != nil {
		return
	}
	defer serverConn.Close()
	session := &FakeSetupSession{
		Guest:        self.guest,
		ExchangeHash: slices.Clone(serverConn.SessionID()),
		WireKey:      []byte(serverConn.Permissions.Extensions[fakeSetupKeyExtension]),
	}
	var wait sync.WaitGroup
	defer wait.Wait()
	wait.Add(1)
	go func() {
		defer wait.Done()
		ssh.DiscardRequests(requests)
	}()
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "a session alone")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			return
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			self.serveSession(session, channel, channelRequests)
		}()
	}
}

// A session's one exec, its exit status, and the end of a VM whose init refused; every other request is refused.
func (self *fakeSetupServer) serveSession(session *FakeSetupSession, channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for request := range requests {
		if request.Type != "exec" {
			request.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(request.Payload, &payload); err != nil {
			request.Reply(false, nil)
			return
		}
		request.Reply(true, nil)
		err := self.guest.provider.setupExec(self.guest.ctx, session, payload.Command, channel, channel)
		status := uint32(0)
		if err != nil {
			status = 1
			fmt.Fprintln(channel.Stderr(), err)
		}
		channel.SendRequest("exit-status", false, ssh.Marshal(&struct{ Status uint32 }{Status: status}))
		channel.Close()
		if errors.Is(err, ErrFakeEnclaveBootRefused) {
			// the peer answers the channel's close, so it has read the status before the VM goes
			for range requests {
			}
			self.guest.provider.fail(self.guest, err)
		}
		return
	}
}
