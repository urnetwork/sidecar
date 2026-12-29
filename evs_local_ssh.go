//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// git's ssh front (§11.11's Binding; I-17, X19; owner decisions 84, 130): git-upload-pack and git-receive-pack behind
// x/crypto/ssh, on the listener DaemonLocalListen binds for git's ssh, which carries its own encryption everywhere.
//
//	host key  one ed25519 key per network, made at the first front's start and kept sealed in the evs component's
//	          store (ssh/host_key), whose public line `ur mount` prints for the client's known_hosts
//	who       public keys only: no password, no keyboard-interactive; an authorized key maps to the sidecar or an
//	          isolated agent (§5.5), through the host's lookup, which for a daemon is the network's registered device
//	          keys (evs_local_ssh_daemon.go); no lookup refuses every key. The lookup is asked again as each command
//	          starts, and by Recheck of what runs: a key that lost its right on an open connection runs nothing more,
//	          and a command it began, a push held open above all, ends
//	wire      post-quantum key exchange alone, ML-KEM-768 with X25519 (OpenSSH 9.9 and later); a handshake that does
//	          not end within its bound closes, and so does a connection past the most the front holds at once
//	what      session channels, each one exec of `git-upload-pack '<repo>'` or `git-receive-pack '<repo>'`, the repo
//	          /<repo_id hex>.git or <repo_id hex>.git, run on the mount's bare repository with the channel as its stdio,
//	          brought up to the store first (replayForFront), receive-pack behind the mount's hooks with a receive session; its exit status sent back; a session past
//	          the most a connection holds at once is refused
//
// Nothing else is served: no shell, no pty, no forwarding, no subsystem, and no environment a client sends.
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Where the network's ssh host key rests in the evs component's sealed store.
const evsGitSshHostKeyName = "ssh/host_key"

// The network's ssh host key: read from the sealed store, or made and kept there at first use.
func (self *EvsMounts) SshHostKey() (ssh.Signer, error) {
	store := self.client.args.Store
	reader, err := store.Open(evsGitSshHostKeyName)
	if err == nil {
		seed, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%w: the ssh host key", ErrSidecarStoreFailed)
		}
		testHookSecret("evs_git_ssh_host_key", seed)
		return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	cryptorand.Read(seed)
	testHookSecret("evs_git_ssh_host_key", seed)
	writer, err := store.Create(evsGitSshHostKeyName)
	if err != nil {
		return nil, err
	}
	defer writer.Close()
	if _, err := writer.Write(seed); err != nil {
		return nil, err
	}
	if err := writer.Commit(); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// The host key's known_hosts line, its type and base64: what `ur mount` prints.
func EvsGitSshHostKeyLine(signer ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// What the ssh front serves on.
type EvsGitSshFrontArgs struct {
	Mounts   *EvsMounts
	Listener net.Listener
	HostKey  ssh.Signer
	// The caller an authorized key is: the agent's label, empty for the sidecar itself, and false for a key no one
	// registered. Nil refuses every key.
	AuthorizedKey func(key ssh.PublicKey) (string, bool)
	// Whether the key may run service, git-upload-pack or git-receive-pack, on the repo now, asked as each command
	// starts; its error refuses it. Nil lets an authorized key run both on every mount.
	Allowed func(ctx context.Context, key ssh.PublicKey, service string, repoId Id) error
}

// git's ssh front.
type EvsGitSshFront struct {
	args *EvsGitSshFrontArgs
	// the mount of a repo and the registry that holds it, false for none
	find   func(repoId Id) (*EvsMounts, *EvsLocalRepo, bool)
	config *ssh.ServerConfig
	bounds evsGitSshBounds

	stateLock sync.Mutex
	closed    bool
	conns     map[net.Conn]*evsGitSshConn
}

// What a front holds of its clients.
type evsGitSshBounds struct {
	// how long a handshake may take
	handshakeTimeout time.Duration
	// the most connections at once, and the most sessions each holds at once; zero for no bound
	connMaxCount    int
	sessionMaxCount int
}

// One connection, under the front's stateLock: the key it proved, nil until its handshake ends, and what it runs.
type evsGitSshConn struct {
	key      ssh.PublicKey
	sessions map[*evsGitSshSession]bool
}

// One session's command as Recheck finds it: nothing until its exec arrives.
type evsGitSshSession struct {
	service string
	repoId  Id
	// ends the command
	cancel context.CancelFunc
}

// The front over args; Serve runs it.
func NewEvsGitSshFront(args *EvsGitSshFrontArgs) (*EvsGitSshFront, error) {
	if args == nil || args.Mounts == nil || args.Listener == nil || args.HostKey == nil {
		return nil, fmt.Errorf("%w: git's ssh front needs its mounts, a listener and a host key", errInvalidSettings)
	}
	find := func(repoId Id) (*EvsMounts, *EvsLocalRepo, bool) {
		mount, ok := args.Mounts.Get(repoId)
		return args.Mounts, mount, ok
	}
	return newEvsGitSshFront(args, find, evsGitSshBounds{handshakeTimeout: args.Mounts.client.settings.RequestTimeout}), nil
}

// The permission that carries an authenticated connection's key, in its wire form.
const evsGitSshKeyExtension = "ur-key"

// The front over the mounts find answers.
func newEvsGitSshFront(args *EvsGitSshFrontArgs, find func(repoId Id) (*EvsMounts, *EvsLocalRepo, bool), bounds evsGitSshBounds) *EvsGitSshFront {
	self := &EvsGitSshFront{args: args, find: find, bounds: bounds, conns: map[net.Conn]*evsGitSshConn{}}
	self.config = &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if args.AuthorizedKey == nil {
				return nil, errors.New("no key is authorized")
			}
			agent, ok := args.AuthorizedKey(key)
			if !ok {
				return nil, errors.New("an unknown key")
			}
			return &ssh.Permissions{Extensions: map[string]string{"ur-agent": agent, evsGitSshKeyExtension: string(key.Marshal())}}, nil
		},
	}
	self.config.AddHostKey(args.HostKey)
	return self
}

// Accepts connections until the listener closes.
func (self *EvsGitSshFront) Serve(ctx context.Context) error {
	for {
		conn, err := self.args.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		tracked, closed := self.track(conn)
		if closed {
			conn.Close()
			return nil
		}
		if !tracked {
			conn.Close()
			continue
		}
		go func() {
			defer self.untrack(conn)
			self.serveConn(ctx, conn)
		}()
	}
}

// Ends every connection and the listener.
func (self *EvsGitSshFront) Close() error {
	self.stateLock.Lock()
	self.closed = true
	conns := self.conns
	self.conns = map[net.Conn]*evsGitSshConn{}
	self.stateLock.Unlock()
	for conn := range conns {
		conn.Close()
	}
	return self.args.Listener.Close()
}

// Keeps conn for Close: whether the front holds it, false past the most it holds, and whether the front has closed.
func (self *EvsGitSshFront) track(conn net.Conn) (tracked bool, closed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false, true
	}
	if 0 < self.bounds.connMaxCount && self.bounds.connMaxCount <= len(self.conns) {
		return false, false
	}
	self.conns[conn] = &evsGitSshConn{sessions: map[*evsGitSshSession]bool{}}
	return true, false
}

// Asks again whether each connection's key is authorized and may run what it runs, as after a change of the rights: a
// key that no longer is loses its connection, and a command it may not run any more ends, with nothing it had not
// finished sending taken.
func (self *EvsGitSshFront) Recheck(ctx context.Context) {
	type running struct {
		conn     net.Conn
		key      ssh.PublicKey
		sessions []evsGitSshSession
	}
	held := func() []running {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := []running{}
		for conn, state := range self.conns {
			if state.key == nil {
				// still in its handshake, which asks for itself
				continue
			}
			entry := running{conn: conn, key: state.key}
			for session := range state.sessions {
				entry.sessions = append(entry.sessions, *session)
			}
			held = append(held, entry)
		}
		return held
	}()
	for _, entry := range held {
		authorized := false
		if self.args.AuthorizedKey != nil {
			_, authorized = self.args.AuthorizedKey(entry.key)
		}
		for _, session := range entry.sessions {
			if session.cancel != nil && (!authorized || self.refused(ctx, entry.key, session.service, session.repoId)) {
				session.cancel()
			}
		}
		if !authorized {
			entry.conn.Close()
		}
	}
}

// Whether key may not run service on the repo now.
func (self *EvsGitSshFront) refused(ctx context.Context, key ssh.PublicKey, service string, repoId Id) bool {
	return self.args.Allowed != nil && self.args.Allowed(ctx, key, service, repoId) != nil
}

// Keeps the key conn proved, for Recheck.
func (self *EvsGitSshFront) authenticated(conn net.Conn, key ssh.PublicKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.conns[conn]; held != nil {
		held.key = key
	}
}

// Takes a session of conn, nil past the most a connection holds or once the front forgot it. endSession gives it back.
func (self *EvsGitSshFront) openSession(conn net.Conn) *evsGitSshSession {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.conns[conn]
	if held == nil || 0 < self.bounds.sessionMaxCount && self.bounds.sessionMaxCount <= len(held.sessions) {
		return nil
	}
	session := &evsGitSshSession{}
	held.sessions[session] = true
	return session
}

// Gives session back.
func (self *EvsGitSshFront) endSession(conn net.Conn, session *evsGitSshSession) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.conns[conn]; held != nil {
		delete(held.sessions, session)
	}
}

// Names the command session runs, for Recheck, before its right is asked, so a right that ends meanwhile is seen by one
// of the two.
func (self *EvsGitSshFront) startCommand(session *evsGitSshSession, service string, repoId Id, cancel context.CancelFunc) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	session.service, session.repoId, session.cancel = service, repoId, cancel
}

// Forgets and closes conn.
func (self *EvsGitSshFront) untrack(conn net.Conn) {
	self.stateLock.Lock()
	delete(self.conns, conn)
	self.stateLock.Unlock()
	conn.Close()
}

// One connection: its handshake, then each session channel; every other channel type is refused.
func (self *EvsGitSshFront) serveConn(ctx context.Context, conn net.Conn) {
	// a deadline of the transport's own clock, as the http front's header timeout is
	if err := conn.SetDeadline(RealClock{}.Now().Add(self.bounds.handshakeTimeout)); err != nil {
		return
	}
	serverConn, channels, requests, err := ssh.NewServerConn(conn, self.config)
	if err != nil {
		return
	}
	defer serverConn.Close()
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	agent := serverConn.Permissions.Extensions["ur-agent"]
	key, err := ssh.ParsePublicKey([]byte(serverConn.Permissions.Extensions[evsGitSshKeyExtension]))
	if err != nil {
		return
	}
	self.authenticated(conn, key)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "only git's session")
			continue
		}
		session := self.openSession(conn)
		if session == nil {
			newChannel.Reject(ssh.ResourceShortage, "too many sessions on this connection")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			self.endSession(conn, session)
			continue
		}
		go func() {
			defer self.endSession(conn, session)
			self.serveSession(ctx, session, channel, channelRequests, key, agent)
		}()
	}
}

// The exit-status request's payload.
type evsSshExitStatus struct {
	Status uint32
}

// One session: its one exec of git-upload-pack or git-receive-pack; anything else refused.
func (self *EvsGitSshFront) serveSession(ctx context.Context, session *evsGitSshSession, channel ssh.Channel, requests <-chan *ssh.Request, key ssh.PublicKey, agent string) {
	defer channel.Close()
	for request := range requests {
		if request.Type != "exec" {
			// no shell, pty, environment or subsystem
			request.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(request.Payload, &payload); err != nil {
			request.Reply(false, nil)
			return
		}
		service, mounts, mount, ok := self.commandOf(payload.Command)
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		if ok {
			self.startCommand(session, service, mount.RepoId, cancel)
			// one answer for a repo that is not mounted and one this key may not run service on
			ok = !self.refused(ctx, key, service, mount.RepoId)
		}
		// a refusal is taken and exits 1, since ssh shows no reason for a command the server does not take
		request.Reply(true, nil)
		if !ok {
			fmt.Fprintln(channel.Stderr(), "ur: only git-upload-pack and git-receive-pack of a mounted repo this key may use")
			channel.SendRequest("exit-status", false, ssh.Marshal(&evsSshExitStatus{Status: 1}))
			return
		}
		code := self.runService(ctx, channel, service, mounts, mount, agent)
		channel.SendRequest("exit-status", false, ssh.Marshal(&evsSshExitStatus{Status: uint32(code)}))
		return
	}
}

// The service and the mount an exec's command names: `git-upload-pack '<repo>'` or `git-receive-pack '<repo>'`, the
// repo /<repo_id hex>.git or <repo_id hex>.git, quoted or not.
func (self *EvsGitSshFront) commandOf(command string) (string, *EvsMounts, *EvsLocalRepo, bool) {
	service, rest, found := strings.Cut(strings.TrimSpace(command), " ")
	if !found || (service != daemonGitUploadPack && service != daemonGitReceivePack) {
		return "", nil, nil, false
	}
	path := strings.Trim(strings.TrimSpace(rest), "'\"")
	path = strings.TrimPrefix(path, "/")
	idText, found := strings.CutSuffix(path, evsLocalBareRepoExtension)
	if !found {
		return "", nil, nil, false
	}
	decoded, err := hex.DecodeString(idText)
	if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != idText {
		return "", nil, nil, false
	}
	mounts, mount, ok := self.find(Id(decoded))
	return service, mounts, mount, ok
}

// Runs service on the mount's bare repository with channel as its stdio, a receive-pack behind a receive session,
// answering its exit code.
func (self *EvsGitSshFront) runService(ctx context.Context, channel ssh.Channel, service string, mounts *EvsMounts, mount *EvsLocalRepo, agent string) int {
	if err := mount.sync.ready(ctx); err != nil {
		fmt.Fprintln(channel.Stderr(), "ur: the repo cannot be read from evs now")
		return 1
	}
	words, refused := mount.sync.replayForFront(ctx)
	if words != "" {
		// git shows its user what the far end's stderr says
		fmt.Fprintln(channel.Stderr(), "ur: "+words)
	}
	if refused {
		return 1
	}
	git := mount.git
	verb := strings.TrimPrefix(service, "git-")
	env := []string{}
	if service == daemonGitReceivePack {
		session, closeSession := mounts.OpenReceiveSession(mount, agent)
		defer closeSession()
		// a push ended here starts no hook more, though receive-pack's child may outlive it
		stop := context.AfterFunc(ctx, closeSession)
		defer stop()
		env = append(env, mounts.ReceiveEnvironment(session)...)
	}
	// The ssh owner still has to send exit-status before it closes the channel.
	return evsRunGitService(ctx, git, verb, mount.BareDir, env, channel, channel, channel.Stderr(), nil)
}

// Runs git <verb> <dir> with env added to the clean environment. A daemon stream ends with the command. Its close
// unblocks a read of the client that closing the child's stdin alone cannot interrupt.
func evsRunGitService(ctx context.Context, git *EvsGitRunner, verb string, dir string, env []string, in io.Reader, out io.Writer, errOut io.Writer, endStream func()) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := CommandWithoutWindow(exec.CommandContext(ctx, git.Path(), verb, dir))
	command.Env = git.Environment(env...)
	command.Dir = git.home
	// The daemon leaves stderr nil so the child writes directly to the null device.
	command.Stderr = errOut
	stdin, err := command.StdinPipe()
	if err != nil {
		return 1
	}
	var reply io.ReadCloser
	if endStream == nil {
		command.Stdout = out
	} else if reply, err = command.StdoutPipe(); err != nil {
		stdin.Close()
		return 1
	}
	if err := command.Start(); err != nil {
		stdin.Close()
		return 1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(stdin, in)
		stdin.Close()
	}()
	var replyErr error
	if reply != nil {
		// Wait closes the reader, so drain first on success. No implicit output copy can hold Wait after cancellation.
		replyErr = evsDrainGitReply(ctx, out, reply)
		if replyErr != nil {
			cancel()
			endStream()
		}
	}
	err = command.Wait()
	if endStream != nil {
		endStream()
		<-done
	}
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			return exitError.ExitCode()
		}
		return 1
	}
	if replyErr != nil || ctx.Err() != nil {
		return 1
	}
	return 0
}

// A descendant may retain the child's write descriptor after the direct Git command is killed. Interrupt
// our reader on daemon cancellation even if that descriptor is still open. The session owner interrupts out.
func evsDrainGitReply(ctx context.Context, out io.Writer, reply io.ReadCloser) error {
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		reply.Close()
	})
	_, err := io.Copy(out, reply)
	if !stop() {
		<-stopped
	}
	return err
}
