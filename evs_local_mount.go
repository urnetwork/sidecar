//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Mounts (§11.11, owner decision 24): `ur mount add <dir>` serves a repo to stock git from a plain bare repository the
// daemon owns, plaintext like the working tree (owner decision 47), while evs mirrors stay sealed. The registry keeps
// each mount in the evs component's sealed store, mounts/<repo_id>, so a daemon reopens them at start; an implicit
// mount (git-remote-ur's first use, §11.11's names row) has no working directory and no listener.
//
// Where things sit is the sealed mirror layout (evs_mirror_layout.go): a mount's bare repository and its hooks
// directory in the network's plaintext git tree, <state>/net/<network_id>/git/<repo>.git and <repo>.hooks, beside the
// sealed directory that holds its mirror, evs/mirror/<repo>/, and never inside it. Both paths follow from <state> and
// the ids alone, so a record names no path git could be sent to, and a moved <state> still finds its mounts. The tree
// keeps <state>'s modes, 0700 directories and 0600 files: each bare repository is created with
// core.sharedRepository 0600, so every file git writes there later is the user's alone too.
//
// On every mount's bare repository the daemon sets receive.procReceiveRefs to refs/heads and refs/tags, so every
// branch and tag update reaches its proc-receive hook (EVS1-M2-36), receive.advertiseAtomic to false, so `git push
// --atomic` fails before any write, and core.hooksPath to a directory the daemon owns. It also sets 8.2.11's upkeep
// (DESIGN-DETAILS 8.2.11): transfer.hideRefs refs/ur, so the daemon's own namespace is neither advertised nor taken
// from a client; git's own gc, receive's autogc and fsck off, the daemon running gc itself; receive's
// denyNonFastForwards and denyDeletes off and core.logAllRefUpdates off, force and delete being evs's to judge. The
// daemon's namespace refs/ur/ is made at the mount: evs's tips at refs/ur/evs/<ref_id> and an import's source at
// refs/ur/import/<id> (8.2.2). The bare repository is SHA-1 only (plan-EVS1-format-bytes#4). In a mount's working clone, ur mount add sets committer.name to the agent label and
// committer.email to <client_id>@ur.invalid (owner decision 81). A mount serves git-mode refs; evs refuses a push to a
// file-mode ref with REF_MODE, which the receive path reports as ng.
//
// core.fsync has git sync the objects and refs it writes there before it answers, as the journal and the queue sync what
// they say of a push. Left to itself git syncs neither a small push's objects nor any ref, so a power failure left a push
// that was accepted offline waiting for the holder with its commits nowhere on this device. A git below 2.36 leaves both
// to the system still. A start sets it in a mount an older build made.
//
// Desktop legs only: mobile, wasm and the sdk run head mode, whose Mount refuses (evs_local_none.go). Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The per-mount secret's length, a format value of plan-EVS1-git-http-credential.
const evsLocalHttpSecretByteCount = 32

// The namespace the daemon keeps in each bare repository, hidden from clients (DESIGN-DETAILS 8.2.2, 8.2.11).
const evsLocalDaemonRefPrefix = "refs/ur"

// The local tier's plaintext tree in a network's directory, and what each mount keeps there.
const (
	evsLocalHooksExtension = ".hooks"
	// core.sharedRepository's value: <state>'s file mode, which git also turns into 0700 directories
	evsLocalSharedRepository = "0600"
)

// Recognizes the bare repository and hooks subtrees by the exact on-disk
// mount layout. Crash leftovers use the same paths as registered mounts.
func isNativeGitMountFile(file string) bool {
	rest, ok := strings.CutPrefix(file, evsLocalGitDirectory+"/")
	if !ok {
		return false
	}
	directory, name, ok := strings.Cut(rest, "/")
	if !ok || name == "" {
		return false
	}
	repo, ok := strings.CutSuffix(directory, evsLocalBareRepoExtension)
	if !ok {
		repo, ok = strings.CutSuffix(directory, evsLocalHooksExtension)
	}
	return ok && isIdDigits(repo)
}

// One mount: its repo, the working directory it names, the bare repository the local git server runs on, and the
// repo's sealed mirror beside it.
type EvsLocalRepo struct {
	RepoId Id
	// Empty for an implicit mount.
	Dir     string
	BareDir string
	// the record's Person
	person bool
	// The daemon-owned hooks directory, core.hooksPath.
	HooksDir   string
	AgentLabel string
	// The evs objects this device holds of the repo, sealed (evs_mirror_layout.go).
	Mirror *EvsMirrorStore
	locks  *EvsRefLocks
	git    *EvsGitRunner
	// the mount's sync engine (evs_local_sync.go) and receive path (evs_local_receive.go), nil for a mount a test
	// builds by hand
	sync     *EvsGitSyncEngine
	receiver *EvsGitReceiver
	// makes the bare repository and its hooks where they are gone (EvsMounts.makeBare)
	remake func(ctx context.Context) error
	// the per-mount secret git's http front takes as Basic's password (plan-EVS1-git-http-credential), nil for none
	httpSecret []byte
	// how long, in nanoseconds, the next fetch into the mount may go without a word, once one ended at that
	fetchSilence atomic.Int64
	// whether a git command may have left a pack half written that nothing removed yet
	partialPacks atomic.Bool

	leftLock sync.Mutex
	// the branches of a store left that are being fetched into this mount, nil for none (evs_local_leave.go)
	left *evsLeftFetch
}

// The mount's locks: P_r, L_r and M (DESIGN-DETAILS 8.2.9).
func (self *EvsLocalRepo) Locks() *EvsRefLocks {
	return self.locks
}

// The mount's sync engine, nil for none.
func (self *EvsLocalRepo) Sync() *EvsGitSyncEngine {
	return self.sync
}

// The git runner the mount runs on.
func (self *EvsLocalRepo) GitRunner() *EvsGitRunner {
	return self.git
}

// Runs git on the bare repository.
func (self *EvsLocalRepo) Git(ctx context.Context, args ...string) ([]byte, error) {
	return self.git.Run(ctx, self.BareDir, args...)
}

// Fetches refspec of the repository at dir as one pack, whatever its size. The bound follows the work: only a fetch
// that says nothing new for GitCommandTimeout ends, and the next may be silent for twice as long, so a large repository
// comes over too. GitMovingMaxTimeout ends one that never would.
func (self *EvsLocalRepo) fetchPack(ctx context.Context, dir string, refspec string) error {
	silence := max(time.Duration(self.fetchSilence.Load()), self.git.settings.GitCommandTimeout)
	err := self.writePack(func() error {
		_, err := self.git.RunWith(ctx, &EvsGitRunArgs{Dir: self.BareDir, SilentTimeout: silence,
			Args: []string{"-c", "fetch.unpackLimit=1", "fetch", "--no-tags", "--progress", dir, refspec}})
		return err
	})
	if exit := (*EvsGitExitError)(nil); errors.As(err, &exit) && exit.TimedOut {
		self.fetchSilence.Store(int64(min(2*silence, max(self.git.settings.GitFetchSilentMaxTimeout, silence))))
	} else if err == nil {
		self.fetchSilence.Store(0)
	}
	return err
}

// Runs write, one git command that writes a pack in the bare repository. git leaves the pack of one that failed half
// written until a gc weeks later, so on a full disk each try would take what room was made for it: it goes at once, and
// that of one a stop cut off at the next start.
func (self *EvsLocalRepo) writePack(write func() error) error {
	err := func() error {
		self.locks.packLock.RLock()
		defer self.locks.packLock.RUnlock()
		return write()
	}()
	if err != nil {
		self.partialPacks.Store(true)
	}
	if self.partialPacks.Load() {
		self.removePartialPacks()
	}
	return err
}

// EvsGitRunner.packStore as writePack runs it: the packer of the mount's own upkeep.
func (self *EvsLocalRepo) packStore(ctx context.Context, directory string, prefix string, list io.Reader) (string, error) {
	hash := ""
	err := self.writePack(func() error {
		var err error
		hash, err = self.git.packStore(ctx, directory, prefix, list)
		return err
	})
	return hash, err
}

// Removes every pack a git command left half written in the bare repository. While another writes one nothing goes, and
// the last that writes takes what stays as it ends: the fetch of a store left may write for days.
func (self *EvsLocalRepo) removePartialPacks() {
	if !self.locks.packLock.TryLock() {
		return
	}
	defer self.locks.packLock.Unlock()
	self.partialPacks.Store(false)
	// tmp_ as each command names what it writes, .tmp- as git gc names a pack until it takes its place. Listed, not
	// matched: a pattern would take the brackets of a folder's name for its own
	dir := filepath.Join(self.BareDir, "objects", "pack")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "tmp_") || strings.HasPrefix(entry.Name(), ".tmp-") {
			os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

// A mount's stored record. The paths are the layout's, never stored. The store seals it, so the http front's secret
// rests sealed with the rest of the evs component's state (§5.9).
type evsMountRecord struct {
	Dir        string `json:"dir,omitempty"`
	AgentLabel string `json:"agent_label,omitempty"`
	// 32 random bytes drawn at the first ur mount add (plan-EVS1-git-http-credential)
	HttpSecret []byte `json:"http_secret,omitempty"`
	// Its person mounted it (EvsMountArgs.Person), so that git's two listeners serve it, after a new start too. One that
	// an agent made has no mark, and an agent's later mount of the same repo takes none away.
	Person bool `json:"person,omitempty"`
}

// One daemon's mounts.
type EvsMounts struct {
	client *EvsClient
	// <state>/net/<network_id>/git
	gitTree string
	git     *EvsGitRunner

	// Serializes registration and recovery before a mount can serve git. Workers live until the client closes.
	mountLock     sync.Mutex
	workerCtx     context.Context
	cancelWorkers context.CancelFunc
	workers       sync.WaitGroup
	managed       atomic.Bool

	stateLock    sync.Mutex
	repoIdMounts map[Id]*EvsLocalRepo
	// a test's stand-in sync engine imports run through in place of each mount's own (evs_local_import.go)
	sync EvsGitSync
	// the receive sessions open, by id (evs_local_hook.go)
	sessions map[string]*EvsGitReceiveSession
	// what each hook file execs, its name appended, and what git-receive-pack runs with beside a session's id
	hookCommand []string
	// ur's absolute path, written into a mount's clone as its git-lfs agent (evs_lfs_agent.go); empty writes none
	lfsAgentPath    string
	hookEnvironment []string
	// this sidecar's client ids, Sidecar.ClientIds, nil for this client alone
	ownClientIds func() ([]Id, error)
}

// Sets where this sidecar's client ids come from, Sidecar.ClientIds: whose commits the hook and a push take as new.
func (self *EvsMounts) SetOwnClients(clientIds func() ([]Id, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ownClientIds = clientIds
}

// See SetOwnClients.
func (self *EvsMounts) ownClients() func() ([]Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ownClientIds
}

// The registry of client's mounts, its bare repositories in the plaintext git tree of client's network under state,
// §5.9's <state>, which the instance's store is rooted at, and its git. It attaches to the client, so EvsRepo.Mount
// reaches it.
func NewEvsMounts(client *EvsClient, state string, git *EvsGitRunner) (*EvsMounts, error) {
	if !filepath.IsAbs(state) {
		return nil, fmt.Errorf("%w: the mount state by an absolute path", errInvalidSettings)
	}
	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	self := &EvsMounts{
		client:       client,
		gitTree:      EvsGitDirectory(state, client.NetworkId()),
		git:          git,
		repoIdMounts: map[Id]*EvsLocalRepo{},
		workerCtx:    workerCtx, cancelWorkers: cancelWorkers,
	}
	client.stateLock.Lock()
	client.localTier = self
	client.stateLock.Unlock()
	return self, nil
}

// The network's plaintext git tree.
func (self *EvsMounts) GitTree() string {
	return self.gitTree
}

// The system git as the packer of the network's stores (git_store_directory.go).
func (self *EvsMounts) gitStorePacker() GitStorePacker {
	return self.git.packStore
}

// Whether a mount serves the bare repository at directory, whose sync engine keeps it.
func (self *EvsMounts) mountedAt(directory string) bool {
	return slices.ContainsFunc(self.List(), func(mount *EvsLocalRepo) bool { return mount.BareDir == directory })
}

// Has git sync what it writes into the mount (the file header's core.fsync).
func (self *EvsLocalRepo) hardenGit(ctx context.Context) error {
	method := "fsync"
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		// one flush for all of a push's objects, which git holds to be as safe on the filesystems of these two alone
		method = "batch"
	}
	for _, setting := range [][]string{{"core.fsync", "objects,reference"}, {"core.fsyncMethod", method}} {
		// a write takes git's lock of the settings, which another call for the same mount may hold
		held, err := self.git.Run(ctx, self.BareDir, "config", "--get", setting[0])
		if err != nil && !evsGitRefused(err) {
			return err
		}
		if strings.TrimSpace(string(held)) == setting[1] {
			continue
		}
		if _, err := self.git.Run(ctx, self.BareDir, "config", setting[0], setting[1]); err != nil {
			return err
		}
	}
	return nil
}

// Reopens every mount the store records that is not open yet, with this daemon's hooks (SetHookCommand), making a bare
// repository that is gone again, which its replay then fills. One that does not open holds back no other, and one whose
// hooks cannot be written is open all the same, for what is fetched from it: the error joins those of each, and calling it
// again tries them again.
func (self *EvsMounts) Load(ctx context.Context) error {
	self.mountLock.Lock()
	defer self.mountLock.Unlock()
	if err := self.workerCtx.Err(); err != nil {
		return err
	}
	store := self.client.args.Store
	entries, err := store.List(evsMountDirectory)
	if err != nil {
		return err
	}
	failures := []error{}
	for _, entry := range entries {
		repoId, err := ParseId(strings.TrimPrefix(entry.Name, evsMountDirectory))
		if err != nil {
			continue
		}
		mount, open := self.Get(repoId)
		if !open {
			if mount, err = self.recordedRepo(store, repoId, entry.Name); err != nil {
				failures = append(failures, fmt.Errorf("mount %s: %w", repoId, err))
				continue
			}
			if err = mount.sync.stand(ctx); err == nil {
				err = mount.sync.noteUnfilled()
			}
			if err != nil {
				// the other mounts still open; this one is tried again at its next replay
				self.client.log.Warningf("[evs]the git repository of repo %s could not be made again: %v", repoId, err)
			}
		}
		if err := self.renewHooks(mount); err != nil {
			failures = append(failures, fmt.Errorf("mount %s takes no push yet: its hooks: %w", repoId, err))
		}
		if open {
			continue
		}
		if self.managed.Load() {
			self.startWorkerWithLock(mount)
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.repoIdMounts[repoId] = mount
		}()
	}
	return errors.Join(failures...)
}

// The mount the record name holds.
func (self *EvsMounts) recordedRepo(store SidecarStore, repoId Id, name string) (*EvsLocalRepo, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		return nil, err
	}
	record := &evsMountRecord{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, fmt.Errorf("%w: a mount record that does not parse", ErrSidecarStoreFailed)
	}
	return self.localRepo(repoId, record)
}

// Starts each restored mount's journal recovery and publication, then does the same for new mounts.
// Calling it again on a later connection keeps each mount's existing worker.
func (self *EvsMounts) StartWorkers() {
	if self.managed.Load() {
		return
	}
	self.mountLock.Lock()
	defer self.mountLock.Unlock()
	if self.managed.Load() || self.workerCtx.Err() != nil {
		return
	}
	for _, mount := range self.List() {
		self.startWorkerWithLock(mount)
	}
	self.managed.Store(true)
}

// Runs work beside the caller until it ends or the client closes. False where the client closed already.
func (self *EvsMounts) goWorker(work func(ctx context.Context)) bool {
	self.mountLock.Lock()
	defer self.mountLock.Unlock()
	if self.workerCtx.Err() != nil {
		return false
	}
	self.workers.Go(func() { work(self.workerCtx) })
	return true
}

// Recovers before serving the mount, so restart's stale-lock cleanup cannot race a live git process.
func (self *EvsMounts) startWorkerWithLock(mount *EvsLocalRepo) {
	mount.start(self.workerCtx)
	self.workers.Go(func() { mount.run(self.workerCtx) })
}

// Cancels and joins all publication and replay before another client can reopen the same journals.
func (self *EvsMounts) closeMounts() {
	if self.cancelWorkers == nil {
		return
	}
	self.cancelWorkers()
	// A registration already in progress can launch its worker until it releases mountLock.
	self.mountLock.Lock()
	self.mountLock.Unlock()
	self.workers.Wait()
}

// The mount of repoId, false when none.
func (self *EvsMounts) Get(repoId Id) (*EvsLocalRepo, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	mount, ok := self.repoIdMounts[repoId]
	return mount, ok
}

// A mount of a record, at the layout's paths.
func (self *EvsMounts) localRepo(repoId Id, record *evsMountRecord) (*EvsLocalRepo, error) {
	mirror, err := self.client.Mirror(repoId)
	if err != nil {
		return nil, err
	}
	mirror.protectContents()
	mount := &EvsLocalRepo{
		RepoId:     repoId,
		Dir:        record.Dir,
		BareDir:    filepath.Join(self.gitTree, evsUrlId(repoId)+evsLocalBareRepoExtension),
		HooksDir:   filepath.Join(self.gitTree, evsUrlId(repoId)+evsLocalHooksExtension),
		AgentLabel: record.AgentLabel,
		Mirror:     mirror,
		locks:      NewEvsRefLocks(self.client.settings, self.client.clock),
		git:        self.git,
		httpSecret: record.HttpSecret,
		person:     record.Person,
	}
	mount.remake = func(ctx context.Context) error { return self.makeBare(ctx, mount) }
	mount.sync = newEvsGitSyncEngine(self.client, mount)
	mount.receiver = newEvsGitReceiver(self, mount)
	return mount, nil
}

// Whether the bare repository of a mount stands as makeBare left it, by its HEAD and the setting makeBare writes last.
// One that is gone, that the bundled git made again in its place, or whose making was cut does not.
func (self *EvsLocalRepo) holdsMount() (bool, error) {
	if _, err := os.Stat(filepath.Join(self.BareDir, "HEAD")); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	config, err := os.ReadFile(filepath.Join(self.BareDir, "config"))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return bytes.Contains(bytes.ToLower(config), []byte("hookspath")), nil
}

// Whether git finds the mount's hooks, without which it refuses every push.
func (self *EvsLocalRepo) holdsHooks() bool {
	for _, hook := range []string{EvsGitHookPreReceive, EvsGitHookProcReceive} {
		if _, err := os.Stat(filepath.Join(self.HooksDir, hook)); os.IsNotExist(err) {
			return false
		}
	}
	return true
}

// Makes the mount's bare repository again where it no longer stands: a person can delete it while the daemon runs, and
// `ur git` can have made one with no hooks in its place. What was applied to the old one is forgotten first, so the
// replays fill the new one. Every caller holds the mount's replay turn, so nothing replays into a half-made repository.
func (self *EvsGitSyncEngine) standWithSlot(ctx context.Context) error {
	stands, err := self.mount.holdsMount()
	switch {
	case err != nil:
		return err
	case !stands:
		if err := self.forgetAppliedWithSlot(ctx); err != nil {
			return err
		}
	case self.mount.holdsHooks():
		return nil
	}
	return self.mount.remake(ctx)
}

// See standWithSlot. The look alone takes no turn, which a long replay can hold.
func (self *EvsGitSyncEngine) stand(ctx context.Context) error {
	if stands, err := self.mount.holdsMount(); err != nil || stands && self.mount.holdsHooks() {
		return err
	}
	release, err := self.takeReplaySlot(ctx)
	if err != nil {
		return err
	}
	defer release()
	return self.standWithSlot(ctx)
}

// Has the bare repository stand before git serves a session of it, and holds its history again where it was made again:
// an empty one would have a client's fetch prune what it holds.
func (self *EvsGitSyncEngine) ready(ctx context.Context) error {
	if err := self.stand(ctx); err != nil {
		return err
	}
	if !self.awaitsHistory() {
		return nil
	}
	return self.ReplayFollowed(ctx)
}

// Whether the bare repository was made again and its history is not all back yet.
func (self *EvsGitSyncEngine) awaitsHistory() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.unfilled
}

// Makes mount's bare repository SHA-1 where there is none, and configures it and its hooks.
func (self *EvsMounts) makeBare(ctx context.Context, mount *EvsLocalRepo) error {
	// MkdirAll makes the tree's missing parents 0700 too
	if err := os.MkdirAll(mount.HooksDir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(mount.BareDir, "HEAD")); os.IsNotExist(err) {
		// no template: git's sample hooks would lie in <state>, readable by everybody
		_, err := self.git.Run(ctx, "", "init", "--bare", "--quiet", "--object-format=sha1", "--template=",
			"--shared="+evsLocalSharedRepository, mount.BareDir)
		if err != nil {
			return err
		}
	}
	if err := mount.hardenGit(ctx); err != nil {
		return err
	}
	procReceiveRefs := [][]string{
		{"config", "--replace-all", "receive.procReceiveRefs", "refs/heads"},
		{"config", "--add", "receive.procReceiveRefs", "refs/tags"},
	}
	// left alone where they stand: a tag pushed between the two would be git's own to take, and never reach evs
	if set, err := self.git.Run(ctx, mount.BareDir, "config", "--get-all", "receive.procReceiveRefs"); err == nil && string(set) == "refs/heads\nrefs/tags\n" {
		procReceiveRefs = nil
	}
	for _, setting := range append(procReceiveRefs, [][]string{
		{"config", "receive.advertiseAtomic", "false"},
		{"config", "core.sharedRepository", evsLocalSharedRepository},
		{"config", "--replace-all", "transfer.hideRefs", evsLocalDaemonRefPrefix},
		{"config", "gc.auto", "0"},
		{"config", "receive.autogc", "false"},
		{"config", "transfer.fsckObjects", "false"},
		{"config", "receive.denyNonFastForwards", "false"},
		{"config", "receive.denyDeletes", "false"},
		{"config", "core.logAllRefUpdates", "false"},
		// evs's main is the repo's default branch, which a clone checks out
		{"symbolic-ref", "HEAD", evsGitBranchPrefix + string(EvsMainRefName)},
	}...) {
		if _, err := self.git.Run(ctx, mount.BareDir, setting...); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(mount.BareDir, filepath.FromSlash(evsLocalDaemonRefPrefix)), 0o700); err != nil {
		return err
	}
	self.stateLock.Lock()
	hookCommand := self.hookCommand
	self.stateLock.Unlock()
	if err := mount.writeHooks(hookCommand); err != nil {
		return err
	}
	// last: what holdsMount reads the rest by
	_, err := self.git.Run(ctx, mount.BareDir, "config", "core.hooksPath", mount.HooksDir)
	return err
}

// Mounts repoId: its bare repository created SHA-1 and configured, or reopened; the working clone's committer set
// when args names one that is a git repository; the record kept. An implicit mount names no directory.
func (self *EvsMounts) Add(ctx context.Context, repoId Id, args *EvsMountArgs) (*EvsLocalRepo, error) {
	self.mountLock.Lock()
	defer self.mountLock.Unlock()
	if err := self.workerCtx.Err(); err != nil {
		return nil, err
	}
	if args.Dir != "" && !filepath.IsAbs(args.Dir) {
		return nil, fmt.Errorf("%w: a mount by a relative path", errInvalidSettings)
	}
	// a repo whose kind is not known yet is mounted and filled with nothing: each read asks again
	if err := self.client.Repo(repoId).checkMailboxGit(); errors.Is(err, ErrEvsMailboxGit) {
		return nil, err
	}
	if err := self.client.Repo(repoId).admitContent(ctx, evsContentWhole, ""); err != nil {
		return nil, err
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	label := args.AgentLabel
	if label == "" {
		label = identity.SidecarId.String()
	}
	dir, others, err := self.dirWithLock(repoId, args)
	if err != nil {
		return nil, err
	}
	record := &evsMountRecord{Dir: dir, AgentLabel: label, Person: args.Person}
	held, ok := self.Get(repoId)
	if ok && held.person {
		record.Person = true
	}
	if ok && 0 < len(held.httpSecret) {
		record.HttpSecret = held.httpSecret
	} else {
		record.HttpSecret = make([]byte, evsLocalHttpSecretByteCount)
		// never fails: since Go 1.24 a broken system generator crashes the program instead
		cryptorand.Read(record.HttpSecret)
	}
	mount, err := self.localRepo(repoId, record)
	if err != nil {
		return nil, err
	}
	standing := mount
	if held, ok := self.Get(repoId); ok {
		standing = held
	}
	stands, err := standing.holdsMount()
	if err != nil {
		return nil, err
	}
	if _, ok := self.Get(repoId); !ok {
		// a stop during an earlier Add of it left no mount to start, and maybe git's lock of the settings
		if err := mount.removeStaleLocks(); err != nil {
			return nil, err
		}
	}
	if stands {
		// it takes today's settings and hooks
		err = self.makeBare(ctx, mount)
	} else {
		err = standing.sync.stand(ctx)
	}
	if err != nil {
		return nil, err
	}
	if args.Dir != "" {
		if _, err := os.Stat(filepath.Join(args.Dir, ".git")); err == nil {
			for _, setting := range [][]string{
				{"config", "committer.name", label},
				{"config", "committer.email", identity.ClientId.String() + evsCommitterDomain},
			} {
				if _, err := self.git.Run(ctx, args.Dir, setting...); err != nil {
					return nil, err
				}
			}
			// the clone's git-lfs agent, so its objects move through the daemon (§11.11's agent row), on the mount's own
			// network where the daemon hosts several
			self.stateLock.Lock()
			lfsAgentPath := self.lfsAgentPath
			self.stateLock.Unlock()
			if lfsAgentPath != "" {
				gitDir, err := self.git.Run(ctx, args.Dir, "rev-parse", "--absolute-git-dir")
				if err != nil {
					return nil, err
				}
				if err := EvsLfsConfigureClone(ctx, self.git, strings.TrimSpace(string(gitDir)), lfsAgentPath, EvsLfsAgentArgsFor(self.client.NetworkId().String()+"/id:"+repoId.String())); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, other := range others {
		if err := self.releaseDirWithLock(other); err != nil {
			return nil, err
		}
		if args.Released != nil {
			args.Released(other.RepoId)
		}
	}
	if err := self.keepRecord(repoId, record); err != nil {
		return nil, err
	}
	if held, ok := self.Get(repoId); ok {
		// the same mount again: its locks, its engine, which may be mid-replay, and its receive path stay
		mount.locks, mount.sync, mount.receiver = held.locks, held.sync, held.receiver
	} else if self.managed.Load() {
		self.startWorkerWithLock(mount)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdMounts[repoId] = mount
	return mount, nil
}

// Whether git's http and ssh listeners serve this mount: its person mounted it for a directory.
func (self *EvsLocalRepo) Served() bool {
	return self.Dir != "" && self.person
}

// Every mount, by repo id.
func (self *EvsMounts) List() []*EvsLocalRepo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	mounts := make([]*EvsLocalRepo, 0, len(self.repoIdMounts))
	for _, mount := range self.repoIdMounts {
		mounts = append(mounts, mount)
	}
	slices.SortFunc(mounts, func(a *EvsLocalRepo, b *EvsLocalRepo) int { return bytes.Compare(a.RepoId[:], b.RepoId[:]) })
	return mounts
}

// Serves the repo to stock git from a plaintext bare repository (§11.11): the client's mount registry adds or
// reopens it.
func (self *EvsRepo) Mount(ctx context.Context, args *EvsMountArgs) (*EvsMountInfo, error) {
	mounts := func() *EvsMounts {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		mounts, _ := self.client.localTier.(*EvsMounts)
		return mounts
	}()
	if mounts == nil {
		return nil, fmt.Errorf("%w: this client has no mount registry", ErrEvsNotBuilt)
	}
	mount, err := mounts.Add(ctx, self.repoId, args)
	if err != nil {
		return nil, err
	}
	return &EvsMountInfo{RepoId: self.repoId, Dir: mount.Dir, BareDir: mount.BareDir}, nil
}
