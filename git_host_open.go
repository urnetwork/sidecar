//go:build !ios_extension && !sidecar_http

// The one way to a repository on an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decisions 1146,
// 1147): gitHostOpen is the only code that uses a person's SSH key for one. A key on a git host usually opens
// everything its owner reaches there, so what an agent may reach is decided here, before the host hears anything:
//
//	address   read by git_host_address.go's grammar
//	allowed   the team lets its members use outside hosts, and the person's list holds this repository, letter for
//	          letter, on a cloud computer for cloud computers too. A list or a switch that doesn't read refuses. For a
//	          repository not on it the caller gets GitHostAskError, to ask the person: nothing was dialed
//	session   a run that has read anything untrusted asks the person before it opens a repository it hasn't opened yet,
//	          one on the list too (AskAgainInTaintedRun). Whatever an outside host sent is untrusted, so text in one
//	          allowed repository never leads to a second one unasked. A scheduled program's run asks for each one the
//	          person didn't choose for it, whatever it has read
//	push      git-receive-pack runs for a push the person approved, of this very repository, alone; what it may update
//	          is held to the approval as it is sent (approval_git_host_push.go)
//	host      its key is pinned and checked before the person's key is opened (git_host_key.go)
//	record    the repository is noted in the run's file and the run tainted, fsynced, before the program starts
//	program   one session channel and one exec, git-upload-pack or git-receive-pack with the path as the list holds
//	          it, quoted: no shell, no terminal, no forwarding, and of the environment git's protocol version alone.
//	          Whatever the host asks for is refused
//
// The caller gets a git transfer, never the connection or a signature. A key reaches neither an error nor a log, and a
// host's own words are bounded and marked as its own.
//
// Safe for concurrent use; a session is its caller's.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// A program git runs on a host.
type gitHostProgram string

const (
	gitHostUploadPack  gitHostProgram = "git-upload-pack"
	gitHostReceivePack gitHostProgram = "git-receive-pack"
)

var (
	// The person's team keeps its members' agents from outside git hosts.
	ErrGitHostOff = errors.New("git: your team has turned off outside git hosts")
	// A repository the person has to allow first: GitHostAskError says which and why.
	ErrGitHostAsk = errors.New("git: the person has to allow this repository first")
	// A push nobody approved, or approved for another repository.
	ErrGitHostPushNotApproved = errors.New("git: this push isn't approved")
	// The host didn't take the person's key.
	ErrGitHostKeyNotTaken = errors.New("git: the host didn't accept the SSH key")
	// The host could not be reached, or stopped answering.
	ErrGitHostUnreachable = errors.New("git: the host can't be reached")
	// The way out doesn't carry the host's port, as SSH's own port 22.
	ErrGitHostPort = errors.New("git: the host's port can't be reached from here")
	// The host didn't start the program, or ended it with an error.
	ErrGitHostRefused = errors.New("git: the host refused")
)

// A repository the person is to be asked about. Nothing was dialed.
type GitHostAskError struct {
	Address *GitHostAddress
	Reason  GitHostAskReason
}

// Says that the person has to be asked.
func (self *GitHostAskError) Error() string {
	return ErrGitHostAsk.Error()
}

// Matches ErrGitHostAsk.
func (self *GitHostAskError) Unwrap() error {
	return ErrGitHostAsk
}

// What the person and their team set, read anew at each open.
type gitHostAuthority interface {
	// Nil where outside hosts may be used, ErrGitHostOff where the team turned them off. Any other error refuses too.
	Allowed(ctx context.Context) error
	// The person's list, at least its rows for the address and its host.
	Access(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error)
	// Opens a key of the list to sign one handshake; release ends its use.
	Signer(ctx context.Context, keyId Id) (signer ssh.Signer, release func(), err error)
}

// A gitHostAuthority whose keys are on another device (git_host_cloud.go), used in place of its Signer.
type gitHostRemoteAuthority interface {
	// A signer of one login for the repository's program, by what the host proved of the connection.
	RemoteSigner(ctx context.Context, repository *GitHostRepository, program gitHostProgram, proof *gitHostProof) (gitHostRemoteSigner, error)
}

// Such a signer, which says why it didn't sign: the handshake alone would call it a key that the host refused.
type gitHostRemoteSigner interface {
	ssh.Signer
	failure() error
}

// The run a repository is opened for.
type gitHostRun interface {
	// Whether it has read anything untrusted; true where that can't be told.
	Tainted() bool
	// Whether it is a scheduled program's, which nobody watches.
	Scheduled() bool
	// Whether the repository is one it has opened, or one the person chose for it.
	GitHostOpened(name string) (bool, error)
	// Notes the repository as opened and taints the run, fsynced before it returns.
	OpenGitHost(ctx context.Context, name string) error
}

// What gitHostOpen works with.
type gitHostOpenArgs struct {
	Hosts     []*GitHost
	Settings  *GitHostSettings
	Authority gitHostAuthority
	Run       gitHostRun
	// Dials a host by the way out the person chose. Never falls back to another.
	Dial func(ctx context.Context, host string, port int) (net.Conn, error)
	// Dials a host the person gave the device's own connection, and no other (git_host_own.go). Nil where there is none.
	DialOwn func(ctx context.Context, host string, port int) (net.Conn, error)
	// Whether this is one of the person's cloud computers. DialOwn is never used there.
	CloudComputer bool

	// The address as the agent wrote it.
	Address string
	Program gitHostProgram
	// The approved push, for git-receive-pack.
	Push *GitHostPush
}

// The person's own row for the address, and their list, where the run may read that repository now; a *GitHostAskError
// where the person is to be asked. It dials nothing and notes nothing.
func gitHostPermitted(ctx context.Context, args *gitHostOpenArgs) (*GitHostRepository, *GitHostAccess, error) {
	address, err := ParseGitHostAddress(args.Address, args.Hosts, args.Settings)
	if err != nil {
		return nil, nil, err
	}
	if err := args.Authority.Allowed(ctx); err != nil {
		return nil, nil, err
	}
	access, err := args.Authority.Access(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	name := address.Name()
	repository := access.Repository(name)
	if repository == nil {
		return nil, nil, &GitHostAskError{Address: address, Reason: GitHostAskFirst}
	}
	if args.CloudComputer && !repository.CloudComputers {
		return nil, nil, &GitHostAskError{Address: address, Reason: GitHostAskCloud}
	}
	scheduled := args.Run.Scheduled()
	if scheduled || args.Settings.AskAgainInTaintedRun && args.Run.Tainted() {
		opened, err := args.Run.GitHostOpened(name)
		if err != nil {
			return nil, nil, err
		}
		if !opened && scheduled {
			return nil, nil, &GitHostAskError{Address: address, Reason: GitHostAskScheduled}
		}
		if !opened {
			return nil, nil, &GitHostAskError{Address: address, Reason: GitHostAskAgain}
		}
	}
	return repository, access, nil
}

// Opens a git transfer with a repository, or refuses: see the file header.
func gitHostOpen(ctx context.Context, args *gitHostOpenArgs) (*gitHostSession, error) {
	repository, access, err := gitHostPermitted(ctx, args)
	if err != nil {
		return nil, err
	}
	name := repository.Address.Name()
	switch args.Program {
	case gitHostUploadPack:
	case gitHostReceivePack:
		if args.Push == nil || args.Push.Repository != name {
			return nil, ErrGitHostPushNotApproved
		}
	default:
		return nil, ErrGitHostRefused
	}

	// from here on the person's own row alone says where the session goes and what it runs
	allowed := repository.Address
	pins := access.pins(allowed.HostName())
	dial, dialHost, dialPort := args.Dial, allowed.Host, allowed.Port
	if known := gitHostNamed(args.Hosts, allowed.Host); known != nil {
		pins, dialHost, dialPort = known.HostKeys, known.DialHost, known.DialPort
	} else {
		if dialPort == 0 {
			dialPort = gitHostDefaultPort
		}
		// a cloud computer has the one way its mode gives it, which carries the port or not
		if !args.CloudComputer && access.ownConnection(allowed.HostName()) {
			if dial = args.DialOwn; dial == nil {
				return nil, ErrGitHostPort
			}
		}
	}
	connectCtx, cancel := context.WithTimeout(ctx, args.Settings.ConnectTimeout)
	defer cancel()
	conn, err := dial(connectCtx, dialHost, dialPort)
	if err != nil {
		return nil, gitHostDialError(ctx, err)
	}
	session := &gitHostSession{
		repository: name, program: args.Program, push: args.Push, conn: newGitHostConn(conn, args.Settings),
		messages: &gitHostMessages{byteCount: args.Settings.MessageByteCount}, ended: make(chan struct{}),
	}
	started := false
	defer func() {
		if !started {
			session.Close()
		}
	}()
	// a canceled run, or a host that takes too long, ends the connection under whatever waits on it
	stopConnecting := context.AfterFunc(connectCtx, func() { conn.Close() })
	defer stopConnecting()
	if err := session.connect(connectCtx, args, repository, pins); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := args.Run.OpenGitHost(ctx, name); err != nil {
		return nil, err
	}
	if err := session.start(string(args.Program) + " '" + allowed.Path + "'"); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stopConnecting() {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrGitHostUnreachable
	}
	session.stop = context.AfterFunc(ctx, func() { conn.Close() })
	started = true
	return session, nil
}

// One git transfer with a host: what the program prints is read, what is written goes to it.
type gitHostSession struct {
	repository string
	program    gitHostProgram
	push       *GitHostPush
	conn       *gitHostConn
	client     ssh.Conn
	channel    ssh.Channel
	messages   *gitHostMessages
	stop       func() bool

	// closed once the program's end is known, or the connection's
	ended chan struct{}
	// the program's exit status, -1 where the host gave none; read once ended is closed
	exitStatus int
}

// The handshake: the host proves itself with a pinned key, then the person's key is opened and signs once.
func (self *gitHostSession) connect(ctx context.Context, args *gitHostOpenArgs, repository *GitHostRepository, pins []GitHostKeyPin) error {
	var hostErr, signerErr error
	trusted, asked := false, false
	checkHostKey := gitHostKeyCallback(repository.Address.HostName(), pins)
	release := func() {}
	defer func() { release() }()
	remote, signsElsewhere := args.Authority.(gitHostRemoteAuthority)
	var remoteSigner gitHostRemoteSigner
	conn, proof := net.Conn(self.conn), &gitHostProof{}
	config := &ssh.ClientConfig{
		User:              repository.Address.User,
		HostKeyAlgorithms: gitHostKeyAlgorithms(pins),
		HostKeyCallback: func(hostName string, remote net.Addr, key ssh.PublicKey) error {
			hostErr = checkHostKey(hostName, remote, key)
			trusted = hostErr == nil
			return hostErr
		},
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			if !trusted || asked {
				return nil, ErrGitHostKeyChanged
			}
			asked = true
			if signsElsewhere {
				if remoteSigner, signerErr = remote.RemoteSigner(ctx, repository, args.Program, proof); signerErr != nil {
					return nil, signerErr
				}
				return []ssh.Signer{remoteSigner}, nil
			}
			signer, held, err := args.Authority.Signer(ctx, repository.KeyId)
			if err != nil {
				signerErr = err
				return nil, err
			}
			release = held
			if signer, signerErr = gitHostClientSigner(signer); signerErr != nil {
				return nil, signerErr
			}
			return []ssh.Signer{signer}, nil
		})},
	}
	if signsElsewhere {
		conn, config.KeyExchanges = &gitHostProofConn{gitHostConn: self.conn, proof: proof}, gitHostProofKeyExchanges
	}
	client, channels, requests, err := ssh.NewClientConn(conn, repository.Address.HostName(), config)
	if remoteSigner != nil && signerErr == nil {
		signerErr = remoteSigner.failure()
	}
	switch {
	case err == nil:
	case hostErr != nil:
		return hostErr
	case signerErr != nil:
		return signerErr
	case asked && ctx.Err() == nil && !gitHostConnectionEnded(err):
		return ErrGitHostKeyNotTaken
	default:
		return ErrGitHostUnreachable
	}
	self.client = client
	// nothing the host opens or asks for is served
	go func() {
		for channel := range channels {
			channel.Reject(ssh.Prohibited, "")
		}
	}()
	go ssh.DiscardRequests(requests)
	return nil
}

// Whether a handshake ended because the connection did, rather than by an answer.
func gitHostConnectionEnded(err error) bool {
	var netErr net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &netErr)
}

// What ended a transfer that broke off with err: a canceled run's own error, the host's refusal, a broken protocol, or
// a host that can't be reached. A program that ends by itself says why in its messages.
func (self *gitHostSession) failure(ctx context.Context, err error) error {
	if errors.Is(err, ErrGitHostRefused) || errors.Is(err, ErrGitHostProtocol) {
		return err
	}
	if self.channel != nil {
		select {
		case <-self.ended:
			if 0 < self.exitStatus && ctx.Err() == nil {
				return &GitHostRefusedError{Words: self.messages.Text()}
			}
		case <-ctx.Done():
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrGitHostUnreachable
}

// Starts the one program.
func (self *gitHostSession) start(command string) error {
	channel, requests, err := self.client.OpenChannel("session", nil)
	if refused := (*ssh.OpenChannelError)(nil); errors.As(err, &refused) {
		return ErrGitHostRefused
	}
	if err != nil {
		return ErrGitHostUnreachable
	}
	self.channel = channel
	said := make(chan struct{})
	go func() {
		defer close(said)
		io.Copy(self.messages, channel.Stderr())
	}()
	go self.watch(requests, said)
	if self.program == gitHostUploadPack {
		// git's own way to ask for version 2; a host that doesn't take it answers by version 0
		if _, err := channel.SendRequest("env", false, ssh.Marshal(&struct{ Name, Value string }{Name: "GIT_PROTOCOL", Value: "version=2"})); err != nil {
			return ErrGitHostUnreachable
		}
	}
	started, err := channel.SendRequest("exec", true, ssh.Marshal(&struct{ Command string }{Command: command}))
	if err != nil {
		return ErrGitHostUnreachable
	}
	if !started {
		return ErrGitHostRefused
	}
	return nil
}

// Takes the program's exit status and refuses the channel's other requests. The program has ended once its last words
// are kept too.
func (self *gitHostSession) watch(requests <-chan *ssh.Request, said <-chan struct{}) {
	defer close(self.ended)
	self.exitStatus = -1
	for request := range requests {
		if request.Type == "exit-status" {
			status := &struct{ Status uint32 }{}
			if err := ssh.Unmarshal(request.Payload, status); err == nil {
				self.exitStatus = int(status.Status)
			}
		}
		if request.WantReply {
			request.Reply(false, nil)
		}
	}
	<-said
}

// Reads what the program on the host prints.
func (self *gitHostSession) Read(p []byte) (int, error) {
	return self.channel.Read(p)
}

// Sends to the program on the host.
func (self *gitHostSession) Write(p []byte) (int, error) {
	return self.channel.Write(p)
}

// Says that nothing more is sent, and gives the program's end: nil where it ended without an error.
func (self *gitHostSession) finish(ctx context.Context) error {
	self.channel.CloseWrite()
	select {
	case <-self.ended:
	case <-ctx.Done():
		return ctx.Err()
	}
	if self.exitStatus != 0 {
		return ErrGitHostRefused
	}
	return nil
}

// Ends the session and its connection.
func (self *gitHostSession) Close() {
	if self.stop != nil {
		self.stop()
	}
	if self.client != nil {
		self.client.Close()
	}
	self.conn.Close()
}

// A host's connection: one on which nothing moves for idleTimeout ends. A read that waits while a slow push goes out is
// no idle host, so either way's progress counts for both. It ends at last whatever moves, so a host that sends a few
// bytes now and then holds no call, and no store's lock, for longer.
type gitHostConn struct {
	net.Conn
	idleTimeout time.Duration
	last        time.Time
}

// A host's connection whose end is set, from now, by the session timeout.
func newGitHostConn(conn net.Conn, settings *GitHostSettings) *gitHostConn {
	return &gitHostConn{Conn: conn, idleTimeout: settings.IdleTimeout, last: (RealClock{}).Now().Add(settings.SessionTimeout)}
}

// Sets when what is read or written now has to be done.
func (self *gitHostConn) extend() error {
	deadline := (RealClock{}).Now().Add(self.idleTimeout)
	if self.last.Before(deadline) {
		deadline = self.last
	}
	return self.Conn.SetDeadline(deadline)
}

// Puts the deadline on again, then reads.
func (self *gitHostConn) Read(p []byte) (int, error) {
	if err := self.extend(); err != nil {
		return 0, err
	}
	return self.Conn.Read(p)
}

// Puts the deadline on again, then writes.
func (self *gitHostConn) Write(p []byte) (int, error) {
	if err := self.extend(); err != nil {
		return 0, err
	}
	return self.Conn.Write(p)
}

// The host's own words, its first byteCount bytes: read to the end, so a host that says much never stalls a transfer.
type gitHostMessages struct {
	byteCount int

	stateLock sync.Mutex
	kept      []byte
}

// Keeps what still fits and always reports the whole write as done.
func (self *gitHostMessages) Write(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kept = append(self.kept, p[:min(len(p), self.byteCount-len(self.kept))]...)
	return len(p), nil
}

// The words as text to quote (gitHostWords). Untrusted.
func (self *gitHostMessages) Text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return gitHostWords(self.kept, self.byteCount)
}
