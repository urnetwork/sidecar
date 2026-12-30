//go:build !ios_extension && !sidecar_http

// Finish, Drop and Restore of work an enclave holds (DESIGN-COMPUTE §36.12's work, §36.13's who). The work lies in the
// agents' container, and the person's decision is made on a device of theirs. So the device previews, archives, takes
// the approval and publishes by its own rules, as for a folder of its own, and asks the enclave only for what must
// happen at the files:
//
//	read       the branch, and what is uncommitted on it, for a Finish
//	inspect    the inventory a Drop shows and archives
//	remove     only the inventory of the digest the device archived, looked at again right before
//	restorable whether nothing stands where a Restore would put the work back
//	restore    puts an archived inventory back, over nothing
//	settle     puts back what is missing of an inventory whose remove or restore stopped on its way
//	commit     the uncommitted work of the digest the person approved, on its branch
//	push       the branch, by the enclave's own daemon, under its own client and grants, as the agents' own `ur git
//	           push` is
//	fetch      the default branch after a Finish, so the next scan sees the merge
//	look       the repository's scan again, filed as the end check files it, where the work is no longer as its thread
//	           says and no run is there to end
//
// The first six and look run in a worker of the measured ur in the agents' namespaces (thread_scan_container.go), the
// others through QD-2070's Git worker. The container gets no key, no approval and no archive: an archive is sealed on the
// person's device under a key of that device's alone, and the erasure of an expired one stays with an owner device
// (QD-2064). All it answers is untrusted, held to a snapshot's own forms and to its objects' ids.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// What is asked of the container that holds a thread's work.
const (
	threadContainerRead       = "read"
	threadContainerInspect    = "inspect"
	threadContainerRemove     = "remove"
	threadContainerRestorable = "restorable"
	threadContainerRestore    = "restore"
	threadContainerSettle     = "settle"
	threadContainerCommit     = "commit"
	threadContainerPush       = "push"
	threadContainerFetch      = "fetch"
	threadContainerLook       = "look"
)

var (
	// The enclave that holds the work did not answer: it is stopped, or no link to it can be opened.
	errThreadContainerUnreachable = errors.New("the enclave that holds this work can't be reached")
	// Its Git refused what the person approved.
	errThreadContainerGit = errors.New("the enclave could not publish this branch")
	// The work was no longer the archived inventory, and all of it stands.
	errThreadContainerKept = fmt.Errorf("%w: the enclave removed nothing", ErrThreadReviewChanged)
)

// One container's Git and its files, as the enclave's own daemon reaches them.
type threadContainerWorker interface {
	// Writes the request to a worker in the container and returns all it answered, at most limit bytes and one more.
	threadContainerRun(ctx context.Context, request []byte, limit int64) ([]byte, error)
	// Runs one command of the bundled Git over the repository at directory, its remote reached by harness's daemon.
	threadContainerGit(ctx context.Context, harness *Harness, directory string, args []string) (*GitResult, error)
}

// The work a request names, by its place in the container.
type threadContainerThread struct {
	Id          string     `json:"id"`
	What        ThreadWhat `json:"what"`
	Dropped     bool       `json:"dropped,omitempty"`
	Repository  string     `json:"repository"`
	Branch      string     `json:"branch,omitempty"`
	Worktree    string     `json:"worktree,omitempty"`
	Oid         string     `json:"oid,omitempty"`
	Fingerprint []byte     `json:"fingerprint,omitempty"`
}

// One request of the person's device.
type threadContainerWork struct {
	Op     string                `json:"op"`
	Thread threadContainerThread `json:"thread"`
	// The hex SHA-256 of the inventory the person approved, for remove and commit.
	Inventory string `json:"inventory,omitempty"`
	// The archived inventory, for restore and settle, and without its contents for restorable.
	Snapshot *threadDropSnapshot `json:"snapshot,omitempty"`
}

// What the container answers a request.
type threadContainerWorked struct {
	// The inventory, whose bytes are what its digest is of.
	Snapshot json.RawMessage `json:"snapshot,omitempty"`
	// The address of the repository's origin, for read.
	Remote string `json:"remote,omitempty"`
	// Whether all of the work stands, for settle.
	Whole bool `json:"whole,omitempty"`
	// Why nothing was done, one of threadContainerRefusals' words.
	Refused string `json:"refused,omitempty"`
	// Git's own last words, for commit, push and fetch.
	Detail string `json:"detail,omitempty"`
}

// The refusals that keep their meaning on the person's device. Any other is errThreadContainerScan.
var threadContainerRefusals = map[string]error{
	"kept":    errThreadContainerKept,
	"changed": ErrThreadReviewChanged,
	"owner":   ErrThreadNeedsOwner,
	"folder":  ErrThreadFolderRefused,
	"full":    ErrGitWorkspaceFull,
	"git":     errThreadContainerGit,
	"failed":  errThreadContainerScan,
}

// The word that carries err.
func threadContainerRefused(err error) string {
	if errors.Is(err, errThreadDropKept) {
		return "kept"
	}
	for _, word := range []string{"kept", "changed", "owner", "folder", "full", "git"} {
		if errors.Is(err, threadContainerRefusals[word]) {
			return word
		}
	}
	return "failed"
}

// A thread's work as a request names it.
func threadContainerThreadOf(thread *Thread) threadContainerThread {
	where := &thread.Where
	named := threadContainerThread{Id: threadReviewId(thread.Id), What: thread.What, Dropped: thread.State == ThreadStateDropped,
		Repository: where.Repository, Branch: where.Branch, Worktree: where.Worktree, Fingerprint: where.Fingerprint}
	if where.Oid != nil {
		named.Oid = where.Oid.String()
	}
	return named
}

// The thread a request names, with its repository and its worktree under root. Refuses a place no thread of a container
// has.
func (self *threadContainerThread) thread(root string, settings *ThreadSettings) (*Thread, error) {
	id, err := threadReviewParseId(self.Id)
	if err != nil {
		return nil, err
	}
	switch self.What {
	case ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatChildBranch, ThreadWhatUncommitted, ThreadWhatWorktree, ThreadWhatStash:
	default:
		return nil, ErrThreadNeedsOwner
	}
	if !threadContainerPath(self.Repository, settings) || self.Worktree != "" && !threadContainerPath(self.Worktree, settings) ||
		self.Branch != "" && !threadFinishRef(self.Branch) {
		return nil, ErrThreadFolderRefused
	}
	thread := &Thread{Id: id, Kind: ThreadKindWork, What: self.What, State: ThreadStateOpen,
		Where: ThreadWhere{Repository: filepath.Join(root, self.Repository), Branch: self.Branch, Fingerprint: self.Fingerprint}}
	if self.Dropped {
		thread.State = ThreadStateDropped
	}
	if self.Worktree != "" {
		thread.Where.Worktree = filepath.Join(root, self.Worktree)
	}
	oid, err := evsGitOidDecodeHex([]byte(self.Oid))
	if err != nil {
		return nil, ErrThreadInvalid
	}
	thread.Where.Oid = &oid
	return thread, nil
}

// The worker's half: what one request asks of the files under root, the container's own.
func serveThreadContainerWork(ctx context.Context, root string, work *threadContainerWork, settings *ThreadSettings, out io.Writer) error {
	worked, err := work.serve(ctx, root, settings)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		worked = &threadContainerWorked{Refused: threadContainerRefused(err)}
	}
	return json.NewEncoder(out).Encode(worked)
}

// See serveThreadContainerWork.
func (self *threadContainerWork) serve(ctx context.Context, root string, settings *ThreadSettings) (*threadContainerWorked, error) {
	thread, err := self.Thread.thread(root, settings)
	if err != nil {
		return nil, err
	}
	local := &threadDropLocal{settings: settings, container: root, reads: self.Op == threadContainerRead}
	switch self.Op {
	case threadContainerRead, threadContainerInspect, threadContainerRemove:
		snapshot, err := local.inspect(ctx, thread)
		if err != nil {
			if self.Op == threadContainerRemove && errors.Is(err, ErrThreadReviewChanged) {
				err = errThreadContainerKept
			}
			if self.Op == threadContainerInspect && errors.Is(err, ErrGitFileTooLarge) {
				// no later look archives it either, as failed would say
				err = ErrGitWorkspaceFull
			}
			return nil, err
		}
		content, err := snapshot.encode(root)
		if err != nil {
			return nil, err
		}
		if settings.ArchiveByteCount < int64(len(content)) {
			return nil, ErrGitWorkspaceFull
		}
		if self.Op != threadContainerRemove {
			worked := &threadContainerWorked{Snapshot: content}
			if self.Op == threadContainerRead {
				worked.Remote, err = threadContainerOrigin(thread.Where.Repository, settings.Scan)
			}
			return worked, err
		}
		if self.Inventory != threadContainerDigest(content) {
			return nil, errThreadContainerKept
		}
		return &threadContainerWorked{}, local.remove(ctx, thread, snapshot)
	case threadContainerRestorable, threadContainerRestore, threadContainerSettle:
		snapshot := self.Snapshot
		if snapshot == nil {
			return nil, ErrThreadInvalid
		}
		snapshot = snapshot.at(func(name string) string { return filepath.Join(root, name) })
		if loss := &snapshot.Loss; snapshot.What != thread.What || loss.Repository != thread.Where.Repository || loss.Worktree != thread.Where.Worktree ||
			loss.Branch != thread.Where.Branch || loss.Tip != thread.Where.Oid.String() {
			return nil, ErrThreadReviewChanged
		}
		if self.Op == threadContainerRestorable {
			return &threadContainerWorked{}, local.restorable(ctx, thread, snapshot)
		}
		if self.Op == threadContainerSettle {
			whole, err := local.settle(ctx, thread, snapshot)
			return &threadContainerWorked{Whole: whole}, err
		}
		return &threadContainerWorked{}, local.restore(ctx, thread, snapshot)
	}
	return nil, ErrThreadInvalid
}

// The snapshot with each place of its own in to's form.
func (self *threadDropSnapshot) at(to func(string) string) *threadDropSnapshot {
	moved := *self
	moved.Loss.Repository = to(moved.Loss.Repository)
	if moved.Loss.Worktree != "" {
		moved.Loss.Worktree = to(moved.Loss.Worktree)
	}
	return &moved
}

// The snapshot's bytes, its places as the container under root names them.
func (self *threadDropSnapshot) encode(root string) ([]byte, error) {
	var outside error
	content := self.at(func(name string) string {
		within, err := filepath.Rel(root, name)
		if err != nil || !filepath.IsLocal(within) {
			outside = ErrThreadFolderRefused
		}
		return path.Join("/", filepath.ToSlash(within))
	})
	if outside != nil {
		return nil, outside
	}
	return json.Marshal(content)
}

// The digest that names an inventory between a device and the container.
func threadContainerDigest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// The address of the origin of the repository at folder, as its own config gives it; "" where it has none.
func threadContainerOrigin(folder string, settings *ThreadScanSettings) (string, error) {
	fileSystem, err := openThreadGitFileSystem(folder, settings)
	if err != nil {
		return "", err
	}
	defer fileSystem.Close()
	content, err := gitReadFile(fileSystem, gitConfigName, settings.Git.ConfigByteCount)
	if err != nil {
		return "", err
	}
	read, err := gitParseConfig(content)
	if err != nil {
		return "", err
	}
	return read.remoteUrls[GitRemoteName], nil
}

// The enclave's half: the whole answer to one request, a refusal's word included, whose reason stays in this log.
func (self *Harness) answerThreadContainerWork(ctx context.Context, request []byte) ([]byte, error) {
	work := &threadContainerWork{}
	if json.Unmarshal(request, work) != nil {
		return nil, ErrThreadInvalid
	}
	worked, err := self.threadContainerWork(ctx, work)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if self.log != nil {
			self.log.Infof("[harness]the person's %s of a thread's work here was refused: %v", threadTextCut(work.Op, self.threads.store.Settings().NextMaxCharCount), err)
		}
		worked = &threadContainerWorked{Refused: threadContainerRefused(err)}
	}
	return json.Marshal(worked)
}

// Carries one request of the person's device out, on work this enclave itself filed. The caller has
// checked that the device may ask.
func (self *Harness) threadContainerWork(ctx context.Context, work *threadContainerWork) (*threadContainerWorked, error) {
	container, ok := self.container.(threadContainerWorker)
	if !ok || self.profile() != HarnessProfileEnclave || work == nil {
		return nil, ErrThreadNoSession
	}
	store, err := self.threadDecisionStore()
	if err != nil {
		return nil, err
	}
	// what an agent put in the worker's way can hold it for good, and the device that asked waits no longer than this
	ctx, cancel := context.WithTimeout(ctx, store.Settings().ContainerWorkTimeout)
	defer cancel()
	id, err := threadReviewParseId(work.Thread.Id)
	if err != nil {
		return nil, err
	}
	version, err := store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	thread := version.Thread
	named := threadContainerThreadOf(thread)
	if device := threadDeviceOf(self.threads.store); device == (Id{}) || threadHolder(version) != device || thread.Kind != ThreadKindWork ||
		named.Repository != work.Thread.Repository || named.Branch != work.Thread.Branch || named.Worktree != work.Thread.Worktree {
		// not this container's work, or not where the thread has it
		if work.Op == threadContainerRemove {
			return nil, errThreadContainerKept
		}
		return nil, ErrThreadReviewChanged
	}
	settings := store.Settings()
	if _, err := work.Thread.thread("/", settings); err != nil {
		return nil, err
	}
	switch work.Op {
	case threadContainerCommit:
		return self.commitThreadContainer(ctx, container, work, settings)
	case threadContainerPush:
		return self.runThreadContainerGit(ctx, container, work, "push", GitRemoteName, GitBranchPrefix+work.Thread.Branch+":"+GitBranchPrefix+work.Thread.Branch)
	case threadContainerFetch:
		return self.runThreadContainerGit(ctx, container, work, "fetch", GitRemoteName, string(EvsMainRefName))
	case threadContainerLook:
		return self.lookThreadContainer(ctx, container, thread, settings)
	}
	return threadContainerAsk(ctx, container, work, settings)
}

// Reads the thread's repository again and files how it stands, for the person's next look at it. An agent can be at work
// there, so of what nobody filed yet only that thread's own branch is.
func (self *Harness) lookThreadContainer(ctx context.Context, container threadContainerWorker, thread *Thread, settings *ThreadSettings) (*threadContainerWorked, error) {
	return &threadContainerWorked{}, self.lookThreadWork(ctx, thread, func(store *ThreadStore, versions []*ThreadVersion, device Id) (*ThreadScanResult, error) {
		tips, all := threadContainerTips(versions, device)
		scans, err := threadContainerScans(ctx, container, thread.Where.Repository, tips, all, settings, store.Now().UnixMilli(), threadScanWords(store, nil))
		if err != nil {
			return nil, err
		}
		at := slices.IndexFunc(scans, func(scan *ThreadScanResult) bool { return scan.Repository == thread.Where.Repository })
		if at < 0 || scans[at].Unverified != nil {
			return nil, errThreadContainerScan
		}
		return scans[at], nil
	})
}

// Files how the thread's repository stands by what scan finds there: see lookThreadContainer.
func (self *Harness) lookThreadWork(ctx context.Context, thread *Thread, scan func(store *ThreadStore, versions []*ThreadVersion, device Id) (*ThreadScanResult, error)) error {
	store, err := self.threadDecisionStore()
	if err != nil {
		return err
	}
	versions, err := self.threads.store.List(ctx)
	if err != nil {
		return err
	}
	device := threadDeviceOf(self.threads.store)
	before, filed := map[Id]Id{}, map[string]bool{}
	for _, version := range versions {
		before[version.Thread.Id] = version.EntryId
		if version.Thread.State.Counted() && !threadElsewhere(version, device) {
			filed[version.Thread.Key()] = true
		}
	}
	found, err := scan(store, versions, device)
	if err != nil {
		return err
	}
	if _, err := ThreadReconcile(ctx, &ThreadReconcileArgs{
		// the run that left the thread's work left this too, and its taint marks the words a container's scan gave
		Store: self.threads.store, Scan: found, Source: thread.Source, Before: before,
		Found: func(string) bool { return true },
		FileIf: func(finding *Thread) bool {
			return filed[finding.Key()] || finding.Where.Branch != "" && finding.Where.Branch == thread.Where.Branch
		},
	}); err != nil {
		return err
	}
	// the device that asked reads the vault next
	return store.log.flush(ctx)
}

// One command of the container's Git, whose refusal the person reads.
func (self *Harness) runThreadContainerGit(ctx context.Context, container threadContainerWorker, work *threadContainerWork, args ...string) (*threadContainerWorked, error) {
	if work.Op != threadContainerFetch && (work.Thread.Branch == "" || work.Thread.Branch == string(EvsMainRefName)) {
		// whichever device asks, the branch work is merged into is not the enclave's to move
		return nil, ErrThreadNeedsOwner
	}
	result, err := container.threadContainerGit(ctx, self, work.Thread.Repository, args)
	if err != nil {
		return nil, errors.Join(errThreadContainerGit, err)
	}
	if result.ExitCode != 0 {
		return &threadContainerWorked{Refused: threadContainerRefused(errThreadContainerGit), Detail: result.Stderr}, nil
	}
	return &threadContainerWorked{}, nil
}

// Commits the work of the inventory the person approved. A file that changes between the look and the commit can reach
// this branch, as anything the agents push can, and nothing past it: the device holds the pushed commit's tree to the
// approved one before it merges.
func (self *Harness) commitThreadContainer(ctx context.Context, container threadContainerWorker, work *threadContainerWork, settings *ThreadSettings) (*threadContainerWorked, error) {
	if work.Thread.What != ThreadWhatUncommitted || work.Thread.Worktree != work.Thread.Repository || work.Thread.Branch == string(EvsMainRefName) {
		return nil, ErrThreadNeedsOwner
	}
	read := *work
	read.Op = threadContainerRead
	worked, err := threadContainerAsk(ctx, container, &read, settings)
	if err != nil || worked.Refused != "" {
		return worked, err
	}
	if work.Inventory != threadContainerDigest(worked.Snapshot) {
		return nil, ErrThreadReviewChanged
	}
	if worked, err := self.runThreadContainerGit(ctx, container, work, "add", "-A"); err != nil || worked.Refused != "" {
		return worked, err
	}
	return self.runThreadContainerGit(ctx, container, work, "commit", "-m", "Finish "+work.Thread.Branch)
}

// Runs one worker on the request and reads its answer.
func threadContainerAsk(ctx context.Context, container threadContainerWorker, work *threadContainerWork, settings *ThreadSettings) (*threadContainerWorked, error) {
	content, err := json.Marshal(&threadContainerRequest{Work: work, Settings: threadContainerSettings(settings)})
	if err != nil {
		return nil, err
	}
	limit := settings.ArchiveByteCount + settings.ContainerReplyByteCount
	output, err := container.threadContainerRun(ctx, content, limit)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	answered, ready := bytes.CutPrefix(output, []byte(threadContainerReady))
	if !ready {
		return nil, errThreadContainerWorker
	}
	worked := &threadContainerWorked{}
	if err != nil || limit < int64(len(output)) || json.Unmarshal(answered, worked) != nil {
		return nil, errThreadContainerScan
	}
	return worked, nil
}

// A request's settings: the daemon's own, without the clock, which is this process's and which no scan reads.
func threadContainerSettings(settings *ThreadSettings) *ThreadSettings {
	asked := *settings
	scan := *settings.Scan
	git := *scan.Git
	git.Clock = nil
	scan.Git, asked.Scan = &git, &scan
	return &asked
}

// The files of one enclave's container, as the person's device reaches them: what a Drop's threadDropFiles are for a
// folder of the device's own.
type threadContainerFiles struct {
	settings *ThreadSettings
	// The enclave's name, as the person gave it.
	name string
	// The enclave stopped, and its disk and this work with it (§11.9).
	gone bool
	// Has the enclave's daemon answer one request, at most limit bytes.
	ask func(ctx context.Context, request []byte, limit int64) ([]byte, error)
}

// Sends one request and takes the answer. Git's own words are untrusted: they are cut to one printable line.
func (self *threadContainerFiles) work(ctx context.Context, op string, thread *Thread, set func(*threadContainerWork)) (*threadContainerWorked, error) {
	if self.gone {
		return nil, errThreadContainerUnreachable
	}
	work := &threadContainerWork{Op: op, Thread: threadContainerThreadOf(thread)}
	if set != nil {
		set(work)
	}
	request, err := json.Marshal(work)
	if err != nil {
		return nil, err
	}
	answer, err := self.ask(ctx, request, self.settings.ArchiveByteCount+self.settings.ContainerReplyByteCount)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", errThreadContainerUnreachable, err)
	}
	worked := &threadContainerWorked{}
	if json.Unmarshal(answer, worked) != nil {
		return nil, errThreadContainerAnswer
	}
	if worked.Refused != "" {
		refusal := threadContainerRefusals[worked.Refused]
		if refusal == nil {
			return nil, errThreadContainerAnswer
		}
		if detail := threadTextCut(worked.Detail, self.settings.WhyMaxCharCount); detail != "" {
			return nil, fmt.Errorf("%w: %s", refusal, detail)
		}
		return nil, refusal
	}
	return worked, nil
}

// The inventory an answer holds, checked as an archive's is, and every word of it a person reads.
func (self *threadContainerFiles) snapshot(worked *threadContainerWorked, thread *Thread) (*threadDropSnapshot, error) {
	if self.settings.ArchiveByteCount < int64(len(worked.Snapshot)) {
		return nil, ErrGitWorkspaceFull
	}
	snapshot, err := readThreadDropSnapshot(worked.Snapshot, thread)
	if err != nil {
		return nil, err
	}
	content, err := json.Marshal(snapshot)
	if err != nil || !bytes.Equal(content, worked.Snapshot) {
		// its digest would not name it
		return nil, errThreadContainerAnswer
	}
	loss := &snapshot.Loss
	for _, oid := range slices.Concat(loss.Commits, loss.Stashes) {
		if _, err := evsGitOidDecodeHex([]byte(oid)); err != nil {
			return nil, errThreadContainerAnswer
		}
	}
	for _, file := range loss.Files {
		if !threadDropPathSafe(file.Name) || !threadFinishText(file.State) || !threadTextValid(file.State, self.settings.NextMaxCharCount) || file.Size < 0 {
			return nil, errThreadContainerAnswer
		}
	}
	if loss.Holder != "" || loss.Inventory != "" || loss.ArchiveBytes != 0 || loss.RestoreUntilMillis != 0 {
		// this device says those
		return nil, errThreadContainerAnswer
	}
	return snapshot, nil
}

// The inventory a Drop archives.
func (self *threadContainerFiles) inspect(ctx context.Context, thread *Thread) (*threadDropSnapshot, error) {
	worked, err := self.work(ctx, threadContainerInspect, thread, nil)
	if err != nil {
		return nil, err
	}
	return self.snapshot(worked, thread)
}

// Removes only what is archived. The container looks again right before.
func (self *threadContainerFiles) remove(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) error {
	content, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	_, err = self.work(ctx, threadContainerRemove, thread, func(work *threadContainerWork) { work.Inventory = threadContainerDigest(content) })
	return err
}

// Whether the work could be put back now. Its contents stay here.
func (self *threadContainerFiles) restorable(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) error {
	outline := *snapshot
	outline.Objects, outline.Work, outline.Index, outline.Inventory = nil, nil, nil, nil
	_, err := self.work(ctx, threadContainerRestorable, thread, func(work *threadContainerWork) { work.Snapshot = &outline })
	return err
}

// Puts the archived work back.
func (self *threadContainerFiles) restore(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) error {
	_, err := self.work(ctx, threadContainerRestore, thread, func(work *threadContainerWork) { work.Snapshot = snapshot })
	return err
}

// Has the enclave put back what is missing of the archived work.
func (self *threadContainerFiles) settle(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) (bool, error) {
	worked, err := self.work(ctx, threadContainerSettle, thread, func(work *threadContainerWork) { work.Snapshot = snapshot })
	if err != nil {
		return false, err
	}
	return worked.Whole, nil
}

// Has the enclave read the thread's repository again and file how it stands.
func (self *threadContainerFiles) look(ctx context.Context, thread *Thread) error {
	_, err := self.work(ctx, threadContainerLook, thread, nil)
	return err
}

// What the person reads where the enclave does not answer, or never will.
func (self *threadContainerFiles) unreachable(verb string) string {
	name := strings.TrimSpace(HarnessSanitizeLine(self.name))
	if self.gone {
		return fmt.Sprintf("%s was stopped, and the disk this work was on ended with it. There is nothing to %s", name, verb)
	}
	return fmt.Sprintf("%s can't be reached. Start it, then %s this", name, verb)
}

// What a thread store knows of the person's enclaves. A store that reaches none does not implement it.
type threadEnclaves interface {
	threadDeviceNames
	// Whether device is an enclave's incarnation, and whether the network's config has revoked it: its stop took its disk
	// and all work on it (§11.9).
	threadEnclaveHolder(device Id) (enclave bool, gone bool)
	// Has the daemon of the enclave that writes as device do one request for this device's person, and returns its
	// answer, at most limit bytes.
	threadEnclaveWork(ctx context.Context, device Id, request []byte, limit int64) ([]byte, error)
}

// The files of the enclave of the person's that writes as holder, nil where none does.
func (self *harnessThreads) containerFiles(ctx context.Context, holder Id) *threadContainerFiles {
	enclaves, ok := self.store.(threadEnclaves)
	if !ok || holder == (Id{}) || holder == threadDeviceOf(self.store) {
		return nil
	}
	enclave, gone := enclaves.threadEnclaveHolder(holder)
	if !enclave {
		return nil
	}
	name := self.enclaveName(ctx, enclaves, holder)
	if name == "" {
		// its roster row went with its incarnation
		name = "your enclave"
	}
	return &threadContainerFiles{settings: self.store.Settings(), name: name, gone: gone, ask: func(ctx context.Context, request []byte, limit int64) ([]byte, error) {
		return enclaves.threadEnclaveWork(ctx, holder, request, limit)
	}}
}

// See threadContainerAsker. On an enclave the person is its sponsor, whose devices alone its link admits.
func (self *harnessSidecarThreads) threadContainerAsker(device Id) bool {
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil || follower.Client().Fork() != nil {
		return false
	}
	authority, err := NewMemberHarnessConfigAuthority(follower.Client().State())
	if err != nil {
		return false
	}
	member, ok := authority.Member(device)
	return ok && authority.ConfigWriter(device, member) && authority.ApprovalCapable(device)
}
