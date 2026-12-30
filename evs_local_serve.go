//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// git-remote-ur and the daemon's git service (§11.11's helper and names rows, §4.10; EVS1-M2-38): git runs
// `git-remote-ur <remote> ur://<net>/<repo>`, which answers capabilities with connect (gitremote-helpers(7)) and, for
// `connect <service>`, dials the daemon's git mode with §5.8's hello {"mode":"git","repo":"<net>/<repo>","service"}
// and pipes git's stdio to the session (EvsGitRemoteHelper). The daemon resolves <net> (CORE's DaemonModeHandler,
// daemon_git.go) and hands the session to EvsClient.ServeGit, which runs the system git-upload-pack or
// git-receive-pack on the repo's bare repository behind the same hooks as the http and ssh fronts.
//
//	<repo>     id:<repo_id>, the id dashed or as 32 hex digits, or the display name the network's config gives a repo
//	           (config_repo_names.go), as it is or percent-encoded as in a URL. A name two repos have is refused, the
//	           message naming both ids: a name decides nothing, so git is never given one of them by a guess
//	fronts     a mount's own http and ssh fronts replay the same before git reads it (replayForFront), and serve nothing
//	           either on a device that knows it is out of the network and cannot read the store
//	mount      the first use creates an implicit mount under <state>, with no working directory and no listener, and
//	           replays the repo's followed refs, and the refs the store lists that it does not follow yet, before
//	           the service starts, so a clone needs no prior mount and a fetch shows another device's new branch
//	first key  a device that was given the repo a moment ago holds no key of it until another device delivers one: the
//	           replay waits for it, up to EvsSettings.FirstKeyTimeout, and past that the refusal says what is waited for
//	away       while the store's holder cannot be reached a push is taken and queued, and a clone or a fetch gets what
//	           this device last read; a repo it has read nothing of is refused, never shown as an empty one, and so is
//	           every repo on a device that knows it is out of the network (Sidecar.out)
//	file mode  a repo whose main keeps files and that has no branch is refused to a clone or a fetch, saying which tools
//	           do read it, and a push to such a main is refused by the receive path the same way
//	trust      the hello selects a protocol, never a privilege; only a same-uid process reaches the daemon (§5.8's
//	           peer check); the session signs nothing a person must confirm
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A git session's <repo> that names no repo this client can serve.
var ErrEvsGitRepoName = errors.New("evs: a git repo name that names no repo")

// A git session named its repo by a name before this device held its network's config.
var ErrEvsGitNamesUnknown = errors.New("evs: this device has not read its network's repo names yet; try again, or name the repo id:<repo_id>")

// The id form of <repo>.
const evsGitRepoIdPrefix = repoIdPrefix

// The repo a git session's <repo> names by its id: id:<repo_id>, dashed or as 32 hex digits. A display name is refused,
// the message naming the id form: EvsGitRepoNamed resolves one.
func EvsGitRepoOf(repo string) (Id, error) {
	idText, found := strings.CutPrefix(repo, evsGitRepoIdPrefix)
	if !found {
		return Id{}, fmt.Errorf("%w: repos are named id:<repo_id>, or by the name the network's config gives one (ur evs name)", ErrEvsGitRepoName)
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

// The repo a git session's <repo> names: EvsGitRepoOf's id form, or the one repo names gives that display name, names
// being the config's names of the repos that stand. A repo named "id:..." is reached by its id alone.
func EvsGitRepoNamed(repo string, names map[Id]string) (Id, error) {
	if strings.HasPrefix(repo, evsGitRepoIdPrefix) {
		return EvsGitRepoOf(repo)
	}
	spellings := []string{repo}
	if decoded, err := url.PathUnescape(repo); err == nil && decoded != repo {
		spellings = append(spellings, decoded)
	}
	for _, name := range spellings {
		repoIds := []Id{}
		for repoId, held := range names {
			if held == name {
				repoIds = append(repoIds, repoId)
			}
		}
		if len(repoIds) == 1 {
			return repoIds[0], nil
		}
		if 1 < len(repoIds) {
			forms := []string{}
			for _, repoId := range repoIds {
				forms = append(forms, evsGitRepoIdPrefix+repoId.String())
			}
			slices.Sort(forms)
			return Id{}, fmt.Errorf("%w: %d repos have this name, use one's id: %s", ErrEvsGitRepoName, len(forms), strings.Join(forms, ", "))
		}
	}
	return EvsGitRepoOf(repo)
}

// The repo a git session is for. An id needs nothing of the network. A name waits until this device holds its network's
// config, which a daemon that git itself has just started (§5.9) is still opening: a name nobody gave and one this
// device cannot look up yet are told apart, and a clone made by name fetches and pushes right after a restart.
func (self *EvsClient) gitRepoOf(ctx context.Context, session *DaemonGitSession) (Id, error) {
	if session.Sidecar == nil || strings.HasPrefix(session.Repo, evsGitRepoIdPrefix) {
		return EvsGitRepoOf(session.Repo)
	}
	for waited := time.Duration(0); ; waited += self.settings.GitNamesPollInterval {
		if names, known := session.Sidecar.StandingRepoNames(); known {
			return EvsGitRepoNamed(session.Repo, names)
		}
		if self.settings.GitNamesWaitTimeout <= waited {
			return Id{}, ErrEvsGitNamesUnknown
		}
		select {
		case <-ctx.Done():
			return Id{}, ctx.Err()
		case <-self.clock.After(self.settings.GitNamesPollInterval):
		}
	}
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

// The person's own checkout of the repo on this device, as its mount names it, empty for none.
func evsMountFolder(client *EvsClient, repoId Id) string {
	mounts := client.mounts()
	if mounts == nil {
		return ""
	}
	if mount, ok := mounts.Get(repoId); ok {
		return mount.Dir
	}
	return ""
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
	repoId, err := self.gitRepoOf(ctx, session)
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
	err = mount.sync.replayForGit(ctx)
	if err != nil && (self.checkNotOut() != nil || !mount.sync.servesAway(session.Service, err)) {
		self.log.Warningf("[evs]git is served nothing of repo %s: %v", repoId, err)
		words := evsGitReadRefusal(err)
		if self.checkNotOut() != nil {
			words = evsGitOutRefusal
		}
		return refuseDaemonGit(session.Stream, "ur: "+words)
	}
	if session.Service == daemonGitUploadPack && mount.sync.filesAlone(ctx) {
		// git would call it an empty repository, which it is not
		return refuseDaemonGit(session.Stream, "ur: "+evsLocalFilesText(repoId))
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

// What a git command hears of a repo, or its main, that keeps its files one by one (file mode): why git has nothing to
// do there, and what does.
func evsLocalFilesText(repoId Id) string {
	return "this repository keeps files, not Git commits: list, read and change them with evs_list, evs_read and evs_write, or list them with ur evs ls " + repoId.String()
}

// Whether main, as the last replay recorded it, keeps files and the mount has no branch or tag, so git has nothing to
// fetch. False where either cannot be read, which leaves git's own answer.
func (self *EvsGitSyncEngine) filesAlone(ctx context.Context) bool {
	mainId, err := self.repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return false
	}
	ref, err := self.GitRef(ctx, mainId)
	if err != nil || ref.Mode != protocol.EvsRefMode_EVS_REF_FILE {
		return false
	}
	out, err := self.mount.Git(ctx, "for-each-ref", "--count=1", "--format=%(refname)", evsGitBranchPrefix, evsGitTagPrefix)
	return err == nil && len(bytes.TrimSpace(out)) == 0
}

// Whether a git session goes on where the replay before it ended in err: the store's holder is away (§11.11's queue and
// offline rows). A push is taken then, its update queued for the holder, and a clone or a fetch gets what the mount's
// repository holds, as this device last read it. Where this device has read nothing of the repo there is nothing to
// fetch, and git would call it an empty repository. Nor is a repository served that was made again and lacks its history
// yet (ready): a fetch would prune what the client holds. A holder that is there and refuses this device takes no push of
// it later either (evsHolderRefuses).
func (self *EvsGitSyncEngine) servesAway(service string, err error) bool {
	if !errors.Is(err, ErrEvsHolderOffline) || self.awaitsHistory() {
		return false
	}
	if service == daemonGitReceivePack {
		return !evsHolderRefuses(err)
	}
	refs, err := self.GitRefs()
	return err == nil && slices.ContainsFunc(refs, func(ref *EvsGitRef) bool { return ref.Version != 0 })
}

// What git hears on a device that knows it is out of the network and cannot read the store: it shows nothing of what it
// holds (owner decision 816).
const evsGitOutRefusal = "this computer is no longer one of the network's devices"

// What git hears where the store's holder is there and refuses this device, which may not have read why.
const evsGitHolderRefusal = "the device that keeps this repo doesn't let this computer in"

// Whether err is the refusal of the store's holder, which is there and denies this device its streams, as it does one that
// its log has removed or suspended. The transport's error is the same as for a holder that is away (EvsHolderOfflineError),
// and the device may not know of its removal: api tells it only where api took it out too, which it does at no word of a
// device that an auth key let in.
func evsHolderRefuses(err error) bool {
	return errors.Is(err, ErrEvsHolderOffline) && errors.Is(err, ErrSocketDenied)
}

// Why git is served nothing where the repo's newest history could not be read: what no later try mends by itself, and
// anything else, evs out of reach above all, as what may pass.
func evsGitReadRefusal(err error) string {
	offline, away := EvsHolderOfflineOf(err)
	switch {
	case EvsForkFound(err):
		// the device has alarmed
		return "evs shows another history of the repo than the one this device read, so nothing of it is taken"
	case storeDiskFull(err):
		// the state directory's own write, or that of a git the daemon ran
		return "this computer's disk is full: no space left on device for the repo's newest history"
	case away && offline.Moving:
		return "this repo is still moving to the hosted store from the device that kept it; try again once it has moved"
	case evsHolderRefuses(err):
		return evsGitHolderRefusal
	case errors.Is(err, ErrEvsHolderOffline):
		return "the device that keeps this repo is offline, and this computer has read nothing of the repo yet"
	case errors.Is(err, ErrEvsFirstKeyWaits):
		return "this computer has no key of the repo yet, and waits for another of the network's devices to give it one; try again in a moment"
	}
	return "the repo cannot be read from evs now"
}

// Replays main, every git-mode ref the mount follows and every ref the repo gained elsewhere since: what a git
// session and ur mount add do before git reads the bare repository. A branch or tag another device pushed has no
// record here, and no hint need have come, so the store's listing names it.
func (self *EvsGitSyncEngine) ReplayFollowed(ctx context.Context) error {
	// what it opens fills the disk; whoever gives a caller that asks the guard (EvsLocalRepo.AdmitCaller)
	ctx = withoutEvsContentGuard(ctx)
	waits, err := self.client.awaitFirstKey(ctx, self.mount.RepoId, self.clock, self.settings.FirstKeyTimeout)
	if err != nil {
		return err
	}
	refIds, err := self.followed(ctx)
	if err != nil {
		if waits && gkmKeyOnItsWay(err) {
			return fmt.Errorf("%w: %w", ErrEvsFirstKeyWaits, err)
		}
		return err
	}
	for _, refId := range refIds {
		if err := self.Replay(ctx, refId); err != nil {
			return err
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.unfilled = false
	}()
	return self.replayListed(ctx, refIds)
}

// ReplayFollowed before git reads or writes the mount. Where the network's store went elsewhere, which a device learns
// from its first such answer, the client has turned to the store it went to (FollowStoreMoved), so git is served from
// there and not told of it. Nor is it told where the client turned to another store in the middle of a replay, however often:
// what one ref's replay began at a store it ends there or not at all.
func (self *EvsGitSyncEngine) replayForGit(ctx context.Context) error {
	for moved := false; ; {
		at, _ := self.client.http.withQueueEndpoint(ctx)
		err := self.ReplayFollowed(ctx)
		switch {
		case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED) && !moved:
			moved = true
		case errors.Is(err, errEvsQueueStoreChanged) && at != ctx && ctx.Err() == nil && self.client.http.queueEndpointLeft(at):
		default:
			return err
		}
	}
}

// Brings the mount up to the store before one of its own fronts, http or ssh, serves git, so a fetch there shows
// another device's new branch as one over ur:// does. The person bound this mount to its folder, which was read from evs
// then, so where evs is not read now git is served what the mount holds, and words says why that may be old, empty for
// what is new. A device that knows it is out of the network serves nothing then, as over ur://: refused, words saying why.
func (self *EvsGitSyncEngine) replayForFront(ctx context.Context) (words string, refused bool) {
	err := self.replayForGit(ctx)
	if err == nil || ctx.Err() != nil {
		return "", false
	}
	if self.client.checkNotOut() != nil {
		self.client.log.Warningf("[evs]a front of repo %s serves git nothing on a device that is out of the network: %v", self.mount.RepoId, err)
		return evsGitOutRefusal, true
	}
	self.client.log.Warningf("[evs]a front of repo %s serves git what this device last read: %v", self.mount.RepoId, err)
	return "served as this computer last read it: " + evsGitReadRefusal(err), false
}

// Replays the refs the store lists as moved since the engine's last listing, less those in replayed. A listing the
// store does not answer leaves the refs the mount follows, which are replayed already. One listed ref that does not
// replay hides no other: it is logged, and listed again at the next call.
func (self *EvsGitSyncEngine) replayListed(ctx context.Context, replayed []Id) error {
	movedAfter := func() *uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.listedSequence == 0 {
			return nil
		}
		sequence := self.listedSequence
		return &sequence
	}()
	listing, err := self.repo.ListRefs(ctx, &EvsListRefsArgs{MovedAfter: movedAfter})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		self.client.log.Warningf("[evs]the refs of repo %s are not listed, so only those followed are served: %v", self.mount.RepoId, err)
		return nil
	}
	failed := false
	for _, head := range listing.Refs {
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil || slices.Contains(replayed, refId) {
			continue
		}
		if err := self.Replay(ctx, refId); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed = true
			self.client.log.Warningf("[evs]replay of repo %s ref %s, listed by the store: %v", self.mount.RepoId, refId, err)
		}
	}
	if !failed {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listedSequence = listing.PushSequence
	}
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
