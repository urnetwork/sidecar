//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// git-remote-ur and the daemon's git service (§11.11's helper and names rows, §4.10; EVS1-M2-38): git runs
// `git-remote-ur <remote> ur://<net>/<repo>`, which answers capabilities with connect (gitremote-helpers(7)) and, for
// `connect <service>`, dials the daemon's git mode with §5.8's hello {"mode":"git","repo":"<net>/<repo>","service"}
// and pipes git's stdio to the session (EvsGitRemoteHelper). The daemon resolves <net> (CORE's DaemonModeHandler,
// daemon_git.go) and hands the session to EvsClient.ServeGit, which runs the system git-upload-pack or
// git-receive-pack on the repo's bare repository behind the same hooks as the http and ssh fronts.
//
//	<repo>     id:<repo_id>, the id dashed or as 32 hex digits; a display name from the config repo, which waits on the
//	           config repo's repo names and is refused meanwhile, naming the id form
//	mount      the first use creates an implicit mount under <state>, with no working directory and no listener, and
//	           replays the repo's followed refs before the service starts, so a clone needs no prior mount
//	trust      the hello selects a protocol, never a privilege; only a same-uid process reaches the daemon (§5.8's
//	           peer check); the session signs nothing a person must confirm
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/urnetwork/sidecar/protocol"
)

// A git session's <repo> that names no repo this client can serve.
var ErrEvsGitRepoName = errors.New("evs: a git repo name that names no repo")

// The id form of <repo>.
const evsGitRepoIdPrefix = "id:"

// The repo a git session's <repo> names: id:<repo_id>, dashed or as 32 hex digits. A display name is refused until
// the config repo carries repos' names, the message naming the id form.
func EvsGitRepoOf(repo string) (Id, error) {
	idText, found := strings.CutPrefix(repo, evsGitRepoIdPrefix)
	if !found {
		return Id{}, fmt.Errorf("%w: repos are named id:<repo_id> until the config repo carries their names", ErrEvsGitRepoName)
	}
	if repoId, err := ParseId(idText); err == nil {
		return repoId, nil
	}
	decoded, err := hex.DecodeString(idText)
	if err != nil || len(decoded) != 16 {
		return Id{}, fmt.Errorf("%w: id:<repo_id> takes a repo id", ErrEvsGitRepoName)
	}
	return Id(decoded), nil
}

// The client's mount registry, nil in head mode or before a host builds one.
func (self *EvsClient) mounts() *EvsMounts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	mounts, _ := self.localTier.(*EvsMounts)
	return mounts
}

// The client's mount registry, or ErrEvsNotBuilt when the host built none: what ur mount and git-remote-ur reach.
func (self *EvsClient) Mounts() (*EvsMounts, error) {
	mounts := self.mounts()
	if mounts == nil {
		return nil, fmt.Errorf("%w: this client has no mount registry", ErrEvsNotBuilt)
	}
	return mounts, nil
}

// Serves one git session (DaemonGitService): see the file header. A session that cannot be served gets git's ERR
// line, naming the reason and nothing the caller sent.
func (self *EvsClient) ServeGit(ctx context.Context, session *DaemonGitSession) error {
	var endStream func()
	if stream, ok := session.Stream.(io.Closer); ok {
		// A cancelled command can still be waiting for its stdout to drain into the client.
		endStream = sync.OnceFunc(func() { stream.Close() })
		defer endStream()
		stop := context.AfterFunc(ctx, endStream)
		defer stop()
	}
	mounts := self.mounts()
	if mounts == nil {
		return refuseDaemonGit(session.Stream, "ur: this daemon runs no local git tier for the network")
	}
	repoId, err := EvsGitRepoOf(session.Repo)
	if err != nil {
		return refuseDaemonGit(session.Stream, "ur: "+err.Error())
	}
	// asked of a mount that stands too: one of a mailbox made before the refusal holds no file, and must take none
	if err := self.Repo(repoId).checkMailboxGit(); errors.Is(err, ErrEvsMailboxGit) {
		return refuseDaemonGit(session.Stream, "ur: "+err.Error())
	}
	// a harness run's session is judged as its evs tools are, before anything is mounted for it; what a replay opens
	// fills the disk, for every session, and is judged for none
	sessionCtx := ctx
	use := evsContentWhole
	if session.Service == daemonGitReceivePack {
		use = evsContentWrite
	}
	if err := self.Repo(repoId).admitContent(sessionCtx, use, ""); err != nil {
		return refuseDaemonGit(session.Stream, "ur: "+err.Error())
	}
	ctx = withoutEvsContentGuard(ctx)
	mount, ok := mounts.Get(repoId)
	if !ok {
		// the first use: an implicit mount with no directory and no listener, replayed before it serves
		if mount, err = mounts.Add(ctx, repoId, &EvsMountArgs{}); err != nil {
			return refuseDaemonGit(session.Stream, "ur: the repo cannot be mounted")
		}
	}
	if err := mount.sync.ReplayFollowed(ctx); err != nil {
		return refuseDaemonGit(session.Stream, "ur: the repo cannot be read from evs now")
	}
	agent := ""
	if session.Hello != nil {
		agent = session.Hello.Agent
	}
	env := []string{}
	verb := ""
	switch session.Service {
	case daemonGitUploadPack:
		verb = "upload-pack"
		if err := mount.taintCaller(sessionCtx); err != nil {
			return refuseDaemonGit(session.Stream, "ur: this repo holds what an untrusted push brought, and the caller's run could not be marked before it is read")
		}
		// a replay beside the session may have brought an untrusted push between that and git's reading of the refs. The
		// client has often ended by then, and what it was given stays with its run: the guard taints by the ancestors it
		// read at the session's start
		defer func() {
			if err := mount.taintCaller(sessionCtx); err != nil {
				self.log.Warningf("[evs]the run behind a git session of repo %s was not tainted at the session's end: %v", repoId, err)
			}
		}()
		// upload-pack starts git pack-objects. Search the configured git directory first,
		// without inheriting the daemon's PATH or using the host's system attributes.
		path := mount.git.Path()
		if filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Base(path) == "git" &&
			!strings.ContainsRune(path, filepath.ListSeparator) {
			env = append(env, "GIT_EXEC_PATH="+filepath.Dir(path), "GIT_ATTR_NOSYSTEM=1")
		}
	case daemonGitReceivePack:
		verb = "receive-pack"
		receiveSession, closeSession := mounts.openReceiveSession(mount, agent, func() (bool, bool) { return evsRunsProvenance(sessionCtx) })
		defer closeSession()
		env = mounts.ReceiveEnvironment(receiveSession)
	default:
		return refuseDaemonGit(session.Stream, "ur: not a git service")
	}
	if code := evsRunGitService(ctx, mount.git, verb, mount.BareDir, env, session.Stream, session.Stream, nil, endStream); code != 0 {
		return fmt.Errorf("evs: git %s exited %d", verb, code)
	}
	return nil
}

// Asks the guard of ctx's call for the whole of a mounted repo, before a session, a mount or a credential gives a caller
// its files, and taints the call's runs where a ref the mount follows holds what an untrusted push brought. Nil for a
// call with no guard.
func (self *EvsLocalRepo) AdmitCaller(ctx context.Context) error {
	if evsContentGuardOf(ctx) == nil {
		return nil
	}
	if err := self.sync.client.Repo(self.RepoId).admitContent(ctx, evsContentWhole, ""); err != nil {
		return err
	}
	return self.taintCaller(ctx)
}

// AdmitCaller's taint alone: what a session asks again at its end, a replay having run beside it.
func (self *EvsLocalRepo) taintCaller(ctx context.Context) error {
	guard := evsContentGuardOf(ctx)
	if guard == nil || guard.contentTainted() {
		return nil
	}
	refs, err := self.sync.GitRefs()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if ref.Mode == protocol.EvsRefMode_EVS_REF_GIT && ref.Version != 0 && !ref.Trusted {
			return guard.taintContent(ctx)
		}
	}
	return nil
}

// Replays main and every git-mode ref the mount follows: what a session's first use and ur mount add do before git
// reads the bare repository.
func (self *EvsGitSyncEngine) ReplayFollowed(ctx context.Context) error {
	// what it opens fills the disk; whoever gives a caller that asks the guard (EvsLocalRepo.AdmitCaller)
	ctx = withoutEvsContentGuard(ctx)
	refIds, err := self.followed(ctx)
	if err != nil {
		return err
	}
	for _, refId := range refIds {
		if err := self.Replay(ctx, refId); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unfilled = false
	return nil
}

// What git-remote-ur runs on.
type EvsGitRemoteHelperArgs struct {
	// The remote's url, ur://<net>/<repo>.
	Url string
	// Dials the daemon's git mode with the hello {repo: <net>/<repo>, service}, answering the session's stream after
	// the hello's answer. Close must interrupt both directions.
	Dial func(ctx context.Context, repo string, service string) (io.ReadWriteCloser, error)
	// The helper owns stdin during a session and closes both pipes on cancellation while using them.
	// A blocking endpoint must implement io.Closer and release pending calls when closed.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// The <net>/<repo> of a ur:// url, refusing any other form.
func EvsGitRemoteRepo(url string) (string, error) {
	rest, found := strings.CutPrefix(url, "ur://")
	network, repo, cut := strings.Cut(rest, "/")
	repo = strings.TrimSuffix(repo, "/")
	if !found || !cut || network == "" || repo == "" || strings.Contains(repo, "/") {
		return "", fmt.Errorf("%w: a remote is ur://<net>/<repo>", ErrEvsGitRepoName)
	}
	return network + "/" + repo, nil
}

// git-remote-ur's protocol (gitremote-helpers(7)): capabilities answered with connect alone, and connect <service>
// with an empty line once the daemon's session is open, after which git's stdio is the session's until it ends. It
// answers the process's exit code.
func EvsGitRemoteHelper(ctx context.Context, args *EvsGitRemoteHelperArgs) int {
	fail := func(format string, values ...any) int {
		fmt.Fprintf(args.Stderr, "git-remote-ur: "+format+"\n", values...)
		return 1
	}
	repo, err := EvsGitRemoteRepo(args.Url)
	if err != nil {
		return fail("%v", err)
	}
	stdin, stdout, release, err := evsGitHelperStdio(args.Stdin, args.Stdout)
	if err != nil {
		return fail("git's pipes could not be opened")
	}
	defer release()
	// Interrupt Git while reading its commands or writing the capabilities response. Once it asks to connect,
	// the dialer owns cancellation until the daemon answers the hello and the relay takes the stream.
	commandsStopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(commandsStopped)
		if closer, ok := stdin.(io.Closer); ok {
			closer.Close()
		}
		if closer, ok := stdout.(io.Closer); ok {
			closer.Close()
		}
	})
	endCommands := sync.OnceFunc(func() {
		if !stop() {
			<-commandsStopped
		}
	})
	defer endCommands()
	reader := bufio.NewReader(stdin)
	for {
		line, err := reader.ReadString('\n')
		if ctx.Err() != nil {
			return fail("the helper was cancelled")
		}
		if err != nil {
			if errors.Is(err, io.EOF) && line == "" {
				return 0
			}
			return fail("git's command could not be read")
		}
		command := strings.TrimSuffix(line, "\n")
		switch {
		case command == "capabilities":
			if _, err := io.WriteString(stdout, "connect\n\n"); err != nil {
				return fail("git closed the helper")
			}
		case strings.HasPrefix(command, "connect "):
			service := strings.TrimPrefix(command, "connect ")
			if service != daemonGitUploadPack && service != daemonGitReceivePack {
				return fail("no service %q", service)
			}
			endCommands()
			if ctx.Err() != nil {
				return fail("the helper was cancelled")
			}
			stream, err := args.Dial(ctx, repo, service)
			if err != nil {
				return fail("the daemon did not take the session: %v", err)
			}
			if err := evsRelayGit(ctx, stream, reader, stdin, stdout); err != nil {
				return fail("the session ended early")
			}
			return 0
		case command == "":
			return 0
		default:
			return fail("no command %q", command)
		}
	}
}

// A peer may stop reading before its final status or pack bytes have reached Git.
func evsGitPeerClosed(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENOTCONN) || errors.Is(err, syscall.ECONNRESET)
}

// Distinguish a failed write to the daemon from the same error on Git's stdin.
type evsGitSender struct {
	stream     io.Writer
	peerClosed bool
}

// Writes to the stream and remembers whether the write failed because the peer has stopped reading.
func (self *evsGitSender) Write(p []byte) (int, error) {
	n, err := self.stream.Write(p)
	self.peerClosed = err != nil && evsGitPeerClosed(err)
	return n, err
}

// Git may wait for the helper to exit while keeping its input open. Drain the daemon's reply after a clean
// input end. When the daemon finishes first or the session is cancelled, unblock and join the sender.
func evsRelayGit(ctx context.Context, stream io.ReadWriteCloser, reader *bufio.Reader, stdin io.Reader, stdout io.Writer) (result error) {
	ctx, cancel := context.WithCancel(ctx)
	closeStream := sync.OnceFunc(func() { stream.Close() })
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		closeStream()
		if closer, ok := stdout.(io.Closer); ok {
			closer.Close()
		}
	})
	var sent chan struct{}
	var sendErr error
	defer func() {
		if !stop() {
			<-stopped
		}
		// Mark a receiver-initiated shutdown before releasing the sender's pending read or write.
		cancel()
		closeStream()
		if closer, ok := stdin.(io.Closer); ok {
			closer.Close()
		}
		if sent != nil {
			<-sent
			if result == nil {
				result = sendErr
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := io.WriteString(stdout, "\n"); err != nil {
		return err
	}
	sent = make(chan struct{})
	go func() {
		defer close(sent)
		sender := &evsGitSender{stream: stream}
		if _, err := io.Copy(sender, reader); err != nil {
			if ctx.Err() == nil {
				sendErr = err
				if !sender.peerClosed {
					cancel()
				}
			}
			return
		}
		if half, ok := stream.(interface{ CloseWrite() error }); ok {
			if err := half.CloseWrite(); err != nil && ctx.Err() == nil && !errors.Is(err, ErrDaemonNoHalfClose) && !evsGitPeerClosed(err) {
				sendErr = err
				cancel()
			}
		}
	}()
	if _, err := io.Copy(stdout, stream); err != nil {
		return err
	}
	return ctx.Err()
}
