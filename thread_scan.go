//go:build !ios_extension && !sidecar_http

// The scan of one repository for unmerged work (DESIGN-COMPUTE §36.7, §36.8's scanner), through the read-only view
// thread_git_fs.go gives the bundled git's own readers: no process, no hook, filter or fsmonitor, nothing written.
//
//	uncommitted  each worktree's status, staged, unstaged and untracked as git's status lists them (the bundled
//	             git's GitRepository.Status over the read-only view); in a linked worktree, a worktree thread
//	unpushed     a local branch's commits that no remote-tracking ref holds, whichever remote and branch; not
//	             filed where the repository has no remote at all, its default branch being where its work is kept
//	unmerged     a local branch's commits not in the default branch, local or remote, unless (a) none are, (c) each
//	             is patch-equivalent to one in the default branch, or (d) its whole diff from its merge base is; a
//	             branch with no merge base (gh-pages) and the default branch only behind are never threads; a
//	             branch whose remote branch is gone says so in its next step, a hint and never evidence
//	pulls        an open pull request and its branch are one finding, the pull request's, waiting on the person
//	             where the branch holds commits the host has not seen
//	activity     a branch's, a stash's and a detached HEAD's last commit time: what the work has waited since
//	worktrees    every linked worktree git lists, one under a temporary folder marked at risk, and a detached HEAD
//	             holding commits no ref holds
//	stashes      each entry of the stash's reflog
//	changes      in a jj repository, each change no remote ref holds, and each workspace's files (thread_jj_scan.go)
//	pushed       judged by the host's own heads where the person's connection reads them (§36.8's hosts), a head the
//	             repository has not fetched by its remote-tracking ref; with no connection by those refs as they
//	             stand, whose age the thread carries (RefsReadMillis)
//	unverified   a repository, or a part, the scan cannot read is filed unverified, never passed over
//
// Patch ids here are this scan's own: a commit's changed lines, file by file, with whitespace dropped and line
// numbers left out, as git patch-id's stable form means them, compared only with others this scan computes.

package sidecar

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The scan's bounds. Tunables, set only by DefaultThreadScanSettings.
type ThreadScanSettings struct {
	// The bundled git's readers' bounds.
	Git *GitSettings
	// What the walk of a commit's change may take: a push's limits.
	Tree *EvsGitTreeSettings
	// A `.git` file's and a commondir file's most bytes: 4 KiB.
	GitDirFileByteCount int64
	// The most commits one walk visits before the scan files the repository unverified: 200,000.
	CommitWalkCount int
	// The commits a walk reads past the point where only excluded commits remain, for clocks that went backward: 5,
	// git's slop.
	WalkSlopCount int
	// The most default-branch commits a branch's patch ids are compared with, newest first: 1,000.
	PatchCommitCount int
	// A blob past this is compared by its oid alone, not its lines: 1 MiB.
	PatchBlobByteCount int64
	// The longest delta chain a packed object resolves through: 10,000.
	DeltaChainCount int
	// The most packs a repository may hold: 1,000.
	PackCount int
	// The most object directories a repository may borrow from, directly or through one another: 16.
	AlternateCount int
	// The resolved packed objects a scan keeps for the deltas that follow: 64 MiB.
	PackCacheByteCount int64
	// The most stashes, linked worktrees and local branches one repository's scan reads: 1,000, 256 and 2,000.
	StashCount    int
	WorktreeCount int
	BranchCount   int
	// A jj state file's most bytes, the view of every bookmark and the record of a workspace's files among them: 64 MiB.
	JjFileByteCount int64
	// The most operations a jj repository's log may end in, one for each command run beside another: 64.
	JjHeadCount int
	// The most jj changes listed one by one, newest first; the rest are one finding with their number: 200.
	JjChangeCount int
	// The folders a worktree under is at risk, beside the system's temporary folder: /tmp and macOS's /var/folders.
	TempFolders []string
	// Folders a repository search never enters: dependency and build folders.
	SkipFolderNames []string
	// Folders a repository search never enters, by their whole path: none.
	SkipFolders []string
	// The folders of an enclave's container a search from its root never enters: the system's own.
	ContainerSkipFolders []string
	// The most repositories one search of an enclave's container scans: 256. The rest are filed as one, unverified.
	RepositoryCount int
	// The most bytes an enclave's container answers for all its repositories: 16 MiB.
	ContainerAnswerByteCount int64
	// The characters an enclave's container answers of a title, a next step and a stash's message past what a thread
	// keeps of them, so that a value across the cut is read whole here, where the person's list is: 4,096.
	ContainerWordsCharCount int
	// The longest a scan in an enclave's container takes before its folder is filed unverified: 90 seconds, which leaves
	// ThreadSettings.EndCheckTimeout time to file it and the run's questions.
	ContainerScanTimeout time.Duration

	// The container's own root on this host, which its worker sets for itself (serveThreadContainer) and no request
	// carries: "/" in the container, "" for a repository of the host's own.
	containerRoot string
}

// Where this host keeps the object directory that an alternates line names by its absolute path: a store of the
// container's (git_container_store.go) lies beneath the container's root, every other where the line says.
func (self *ThreadScanSettings) alternatePath(name string) string {
	name = filepath.Clean(name)
	if self.containerRoot != "" && strings.HasPrefix(filepath.ToSlash(name), gitContainerStoreRoot+"/") {
		return filepath.Join(self.containerRoot, name)
	}
	return name
}

// The scan's defaults.
func DefaultThreadScanSettings() *ThreadScanSettings {
	return &ThreadScanSettings{
		Git:                 DefaultGitSettings(),
		Tree:                DefaultEvsGitTreeSettings(),
		GitDirFileByteCount: 4 * 1024,
		CommitWalkCount:     200000,
		WalkSlopCount:       5,
		PatchCommitCount:    1000,
		PatchBlobByteCount:  1024 * 1024,
		DeltaChainCount:     10000,
		PackCount:           1000,
		AlternateCount:      16,
		PackCacheByteCount:  64 * 1024 * 1024,
		StashCount:          1000,
		WorktreeCount:       256,
		BranchCount:         2000,
		JjFileByteCount:     64 * 1024 * 1024,
		JjHeadCount:         64,
		JjChangeCount:       200,
		TempFolders:         []string{"/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders"},
		SkipFolderNames:     []string{"node_modules", "vendor", "target", "build", "dist", "Pods", "__pycache__", "venv"},
		ContainerSkipFolders: []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/opt", "/proc", "/run", "/sbin", "/sys", "/tmp",
			"/usr", "/var"},
		RepositoryCount:          256,
		ContainerAnswerByteCount: 16 * 1024 * 1024,
		ContainerWordsCharCount:  4096,
		ContainerScanTimeout:     90 * time.Second,
	}
}

// A single read through a policy-approved connection (§36.8). Heads includes other people's branches
// for push evidence only. The connection limits pull requests to those belonging to the member's work.
type ThreadRemoteSnapshot struct {
	// The host's name for the repository, acme/api, "" where a pull request is only ever named by its number.
	Repository    string
	DefaultBranch string
	Heads         map[string]EvsGitOid
	// The host has more heads than these: the remote-tracking refs stand for the rest.
	HeadsCut       bool
	Tags           []EvsGitOid
	PushedByMember map[string]bool
	PullRequests   []ThreadPullRequest
}

// A pull request read through the person's connection. Closed but unmerged remains counted.
type ThreadPullRequest struct {
	// "#12"
	Id     string
	Title  string
	Branch string
	// the branch it merges into, "" for the default one
	Base string
	Tip  EvsGitOid
	// for a merged one, the commit that brought it into its base, where the host names it
	MergeCommit *EvsGitOid
	WaitsOn     ThreadWaitsOn
	// for an open one, the next step
	Next string
	// when the host last saw it change, Unix milliseconds
	ActivityMillis int64
	Merged         bool
	Closed         bool
	By             ThreadCloser
	Who            string
}

// A local host with a person's configured default branch or a signed-policy connection can
// supply fresh evidence to the scanner. A missing connection returns no snapshot and no error.
// The reader resolves the folder locally. Only the person's approved connection may read a host.
type ThreadRepositoryReader interface {
	ThreadRepository(ctx context.Context, repository string) (defaultBranch string, remote *ThreadRemoteSnapshot, err error)
}

// ThreadScanArgs.Words over store, for the findings of runId.
func threadScanWords(store HarnessThreads, runId *Id) func(text string, maxCharCount int) string {
	return func(text string, maxCharCount int) string { return store.Words(runId, text, maxCharCount) }
}

// The same repository settings apply at a run's end and to the daemon's scanner.
func threadRepositoryReader(store HarnessThreads) ThreadRepositoryReader {
	reader, _ := store.(ThreadRepositoryReader)
	return reader
}

// What one scan reads.
type ThreadScanArgs struct {
	// Any worktree of the repository.
	Path string
	// Nil when the signed policy has no read connection. Never run a local credential helper.
	Remote *ThreadRemoteSnapshot
	// Optional host lookup of the default branch and fresh evidence for this repository.
	Reader ThreadRepositoryReader
	// A local Harness reads EVS through the same guard as its git tool.
	Evs ThreadScanEvs
	// The person's default branch for it (Settings › Agents), "" for the remote's HEAD, then main, then master.
	DefaultBranch string
	// Tips of threads filed before whose branch may be gone: how each stands now (ThreadScanResult.Tips).
	Tips     []EvsGitOid
	Settings *ThreadSettings
	// Cuts a pull request's title, a stash's message and the like for a finding, as HarnessThreads.Words does; nil only
	// cuts them.
	Words func(text string, maxCharCount int) string
	// For a repository whose folder is about to go: when that folder was made, in unix seconds, 0 where that isn't known.
	// It asks for ThreadScanResult.AloneCount.
	AloneSince *int64
}

// How a tip stands now.
type ThreadTipState struct {
	// the repository holds it
	Present bool
	// the default branch, local or remote, reaches it
	InDefault bool
	// some ref, a branch, a tag or a remote's, reaches it
	Referenced bool
	// a remote's ref reaches it, read in a jj repository alone
	Pushed bool
	// no ref reaches it, and the default branch holds its changes under other commits (§36.7's (c) and (d))
	Merged *ThreadClose
}

// What the host's word on a pull request that was closed and not merged reads as in its thread's close.
const threadPullClosedText = "pull request closed without merging"

// Whether t is a pull request that its host has closed without merging.
func threadPullClosed(t *Thread) bool {
	return t.What == ThreadWhatPullRequest && t.State == ThreadStateGoneUnmerged && t.Close != nil && t.Close.Text == threadPullClosedText
}

// A pull request closed without merging, by the branch it was of.
type threadClosedHead struct {
	id    string
	tip   EvsGitOid
	close *ThreadClose
}

// What one scan found.
type ThreadScanResult struct {
	// Git committer times, for first-scan grouping only.
	commitTimes map[EvsGitOid]int64
	// The repository's folder: its main worktree's, as threads name it.
	Repository string
	// Whether that is a folder of an enclave's container (thread_scan_container.go).
	Container bool
	// Repository is a place a search passed and found no repository at: it closes the thread of a search that failed
	// there, and says nothing of any other.
	Folder bool
	// The default branch, "" where none could be named.
	DefaultBranch string
	// Each finding as a work thread, open, with its where, title and next step; the caller sets its source.
	Findings []*Thread
	// The local branches and their tips.
	Branches map[string]EvsGitOid
	// The branches read merged, with the evidence (§36.7's merged).
	Merged map[string]*ThreadClose
	// The disposition of each closed pull request, keyed by its host id.
	ClosedPulls map[string]*ThreadClose
	// The host's name for the repository, where it was read.
	hostRepository string
	// The last pull request of each branch, where it was closed without merging.
	closedHeads map[string]*threadClosedHead
	// The stash entries.
	Stashes map[EvsGitOid]bool
	// The jj changes that no remote ref holds, by the id their threads carry; nil where there is no jj repository or its
	// state did not read.
	Changes map[string]bool
	// The worktrees and jj workspaces read, by folder, and whether each held nothing open.
	Worktrees map[string]bool
	// How each of ThreadScanArgs.Tips stands.
	Tips map[EvsGitOid]ThreadTipState
	// How many commits go with the repository's folder (ThreadScanArgs.AloneSince; threadScan.alone). Findings leaves
	// some of them out: a repository without a remote has nothing to push, a branch with a history of its own is no
	// thread, and a tag names what stands on no branch. What is merged into another branch counts by that one.
	AloneCount int
	// The repository could not be read: Findings holds one unreadable thread and nothing closes on this scan.
	Unverified error
}

// One commit as the walks read it.
type threadCommit struct {
	oid     EvsGitOid
	tree    EvsGitOid
	parents []EvsGitOid
	time    int64
}

// One repository's scan.
type threadScan struct {
	ctx        context.Context
	words      func(text string, maxCharCount int) string
	settings   *ThreadSettings
	scan       *ThreadScanSettings
	fileSystem *threadGitFileSystem
	objects    *GitObjectStore
	refs       *GitRefs
	// nil where the repository is not jj's
	jj       *threadJj
	commits  map[EvsGitOid]*threadCommit
	patchIds map[EvsGitOid][]byte
	visited  int
	// each branch's upstream, by the branch's name
	upstreams map[string]*gitConfigUpstream
}

// A scan of the repository in fileSystem that has read nothing. Its texts are only cut (ThreadScanArgs.Words).
func newThreadScan(ctx context.Context, settings *ThreadSettings, fileSystem *threadGitFileSystem) *threadScan {
	return &threadScan{
		ctx: ctx, words: threadTextCut, settings: settings, scan: settings.Scan, fileSystem: fileSystem,
		objects: newGitObjectStore(fileSystem, settings.Scan.Git), refs: newGitRefs(fileSystem, settings.Scan.Git),
		commits: map[EvsGitOid]*threadCommit{}, patchIds: map[EvsGitOid][]byte{},
	}
}

// Scans the repository whose worktree is at args.Path. An error is returned only for a context ended or a path that
// holds no repository; anything else the scan cannot read comes back as Unverified with its thread.
func ThreadScanRepository(ctx context.Context, args *ThreadScanArgs) (*ThreadScanResult, error) {
	settings := threadSettingsOr(args.Settings)
	jj, jjErr := openThreadJj(args.Path, settings.Scan)
	fileSystem, err := openThreadRepository(args.Path, jj, settings.Scan)
	if err != nil {
		if jj != nil || jjErr != nil {
			return threadScanJjUnreadable(args.Path, args.Path, errors.Join(jjErr, err), settings), nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrGitNoRepository, args.Path)
		}
		return threadScanUnreadable(args.Path, args.Path, err, settings), nil
	}
	defer fileSystem.Close()
	self := newThreadScan(ctx, settings, fileSystem)
	self.jj = jj
	if args.Words != nil {
		self.words = args.Words
	}
	repository := fileSystem.commonPath
	if filepath.Base(repository) == ".git" {
		repository = filepath.Dir(repository)
	}
	if jj != nil {
		repository = jj.mainPath
	}
	if args.Remote == nil && args.Evs != nil {
		request := *args
		request.Remote, err = self.evsSnapshot(args.Evs)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return threadScanUnreadable(repository, args.Path, err, settings), nil
		}
		args = &request
	}
	if args.Reader != nil && args.Remote == nil {
		request := *args
		branch, snapshot, err := args.Reader.ThreadRepository(ctx, repository)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return threadScanUnreadable(repository, args.Path, err, settings), nil
		}
		request.Remote = snapshot
		if request.DefaultBranch == "" {
			request.DefaultBranch = branch
		}
		args = &request
	}
	result, err := self.run(repository, args)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrThreadJjFormat) {
			return threadScanJjUnreadable(repository, args.Path, err, settings), nil
		}
		return threadScanUnreadable(repository, args.Path, err, settings), nil
	}
	if jjErr != nil {
		// git beside it reads, and what only jj knows does not
		result.Findings = append(result.Findings, threadJjUnreadable(repository, args.Path, settings))
	}
	return result, nil
}

// Opens the files of the repository at worktreePath: git's own there, or a jj repository's over the git directory it
// keeps.
func openThreadRepository(worktreePath string, jj *threadJj, settings *ThreadScanSettings) (*threadGitFileSystem, error) {
	switch {
	case jj == nil:
		return openThreadGitFileSystem(worktreePath, settings)
	case jj.colocated():
		return openThreadGitFileSystem(jj.mainPath, settings)
	}
	return openThreadGitFileSystemOver(jj.mainPath, jj.gitPath, settings)
}

// The result of a repository the scan could not read: one unverified thread naming it.
func threadScanUnreadable(repository string, worktree string, cause error, settings *ThreadSettings) *ThreadScanResult {
	name := filepath.Base(repository)
	thread := &Thread{
		Kind: ThreadKindWork, What: ThreadWhatUnreadable, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
		Title:      threadTextCut(name+": the check could not read this repository", settings.TitleMaxCharCount),
		Next:       "check the repository",
		Where:      ThreadWhere{Repository: repository, Worktree: worktree},
		Unverified: true,
	}
	return &ThreadScanResult{Repository: repository, Findings: []*Thread{thread}, Unverified: cause}
}

// The result of a jj repository the scan could not read, with no git beside it to read instead.
func threadScanJjUnreadable(repository string, worktree string, cause error, settings *ThreadSettings) *ThreadScanResult {
	return &ThreadScanResult{
		Repository: repository, Findings: []*Thread{threadJjUnreadable(repository, worktree, settings)}, Unverified: cause,
	}
}

// The whole scan, failing as one where a part the result rests on does not read.
func (self *threadScan) run(repository string, args *ThreadScanArgs) (*ThreadScanResult, error) {
	if err := self.checkConfig(); err != nil {
		return nil, err
	}
	result := &ThreadScanResult{
		Repository: repository, Branches: map[string]EvsGitOid{}, Merged: map[string]*ThreadClose{}, ClosedPulls: map[string]*ThreadClose{},
		closedHeads: map[string]*threadClosedHead{},

		Stashes: map[EvsGitOid]bool{}, Worktrees: map[string]bool{}, Tips: map[EvsGitOid]ThreadTipState{},
	}
	branches, err := self.refs.List(GitBranchPrefix)
	if err != nil {
		return nil, err
	}
	if self.scan.BranchCount < len(branches) {
		return nil, fmt.Errorf("more than %d branches", self.scan.BranchCount)
	}
	remotes, err := self.refs.List("refs/remotes/")
	if err != nil {
		return nil, err
	}
	remoteTags := []EvsGitOid{}
	if self.jj != nil && !self.jj.colocated() {
		// jj writes no git refs of its own accord there, and its view has them all
		branches, remotes, remoteTags = self.jj.view.branches(), self.jj.view.remotes, self.jj.view.tags
	}
	named := args.DefaultBranch
	// whether a remote-tracking ref is judged by, so its age counts
	tracked := args.Remote == nil && 0 < len(remotes)
	if snapshot := args.Remote; snapshot != nil {
		if named == "" {
			named = snapshot.DefaultBranch
		}
		result.hostRepository = snapshot.Repository
		// a connected scan replaces stale tracking refs in memory only
		remoteTags = nil
		var stale bool
		remotes, stale, err = self.freshRemotes(snapshot, remotes)
		if err != nil {
			return nil, err
		}
		tracked = stale
	}
	tags, err := self.refs.List(GitTagPrefix)
	if err != nil {
		return nil, err
	}
	own := slices.Clone(branches)
	for _, branch := range branches {
		result.Branches[strings.TrimPrefix(branch.Name, GitBranchPrefix)] = branch.Oid
	}
	remoteTips := remoteTags
	for _, remote := range remotes {
		remoteTips = append(remoteTips, remote.Oid)
	}
	if args.Remote != nil && len(args.Remote.Tags) > 0 {
		peeled, err := self.peelAll(args.Remote.Tags)
		if err != nil {
			return nil, err
		}
		remoteTips = append(remoteTips, peeled...)
	}
	refsReadMillis := int64(0)
	if tracked {
		refsReadMillis = self.refsReadMillis()
	}
	hasRemote := args.Remote != nil || 0 < len(remotes)
	defaultName, defaultTips := self.defaultBranch(named, branches, remotes)
	result.DefaultBranch = defaultName
	if err := self.openUrJj(repository); err != nil {
		if self.ctx.Err() != nil {
			return nil, self.ctx.Err()
		}
		result.Findings = append(result.Findings, threadJjUnreadable(repository, repository, self.settings))
	}
	if self.jj != nil {
		if err := self.addJj(result, repository, remoteTips, defaultTips, hasRemote); err != nil {
			return nil, err
		}
	}
	tagTips, err := self.peelAll(threadRefOids(tags))
	if err != nil {
		return nil, err
	}
	allTips := slices.Concat(remoteTips, threadRefOids(branches), tagTips)

	// the worktrees: the main one where it stands, then each linked one
	worktrees, err := self.worktrees(repository)
	if err != nil {
		return nil, err
	}
	checkedOut := map[string]*threadWorktree{}
	for _, worktree := range worktrees {
		if worktree.branch != "" {
			checkedOut[worktree.branch] = worktree
		}
	}
	for _, worktree := range worktrees {
		if self.jj != nil && self.jj.workspaceAt(worktree.path) != nil {
			continue
		}
		findings, err := self.worktreeFindings(repository, worktree, allTips)
		if err != nil {
			return nil, err
		}
		result.Worktrees[worktree.path] = len(findings) == 0
		result.Findings = append(result.Findings, findings...)
	}

	// Remote-only work belongs to this member only when their own push is known.
	pulls := map[string]*Thread{}
	if snapshot := args.Remote; snapshot != nil {
		for _, remote := range remotes {
			name := strings.TrimPrefix(remote.Name, GitRemotePrefix)
			if _, local := result.Branches[name]; !local && snapshot.PushedByMember[name] {
				branches = append(branches, GitRef{Name: GitBranchPrefix + name, Oid: remote.Oid})
				result.Branches[name] = remote.Oid
			}
		}
		for _, pull := range snapshot.PullRequests {
			if pull.Id == "" || pull.Branch == "" {
				return nil, ErrThreadInvalid
			}
			switch {
			case pull.Merged:
				base, merged := pull.Base, pull.Id
				if base == "" {
					base = defaultName
				}
				if pull.MergeCommit != nil {
					merged = threadShortOid(*pull.MergeCommit)
				}
				result.ClosedPulls[pull.Id] = &ThreadClose{By: ThreadCloserEvidence, Evidence: ThreadEvidenceMergedPullRequest,
					Text: threadTextCut(fmt.Sprintf("merged as %s into %s", merged, base), self.settings.WhyMaxCharCount)}
			case pull.Closed:
				by := pull.By
				if by == 0 {
					by = ThreadCloserUnknown
				}
				closed := &ThreadClose{By: by, Who: threadTextCut(pull.Who, self.settings.WhereMaxCharCount), Text: threadPullClosedText}
				result.ClosedPulls[pull.Id] = closed
				// the newest first, so the branch's last word is the one kept
				if result.closedHeads[pull.Branch] == nil {
					result.closedHeads[pull.Branch] = &threadClosedHead{id: pull.Id, tip: pull.Tip, close: closed}
				}
			default:
				if pulls[pull.Branch] != nil {
					// one branch into two bases is one piece of work
					continue
				}
				waits := pull.WaitsOn
				if waits == 0 {
					waits = ThreadWaitsOnPerson
				}
				title, next := pull.Id+": "+pull.Branch, pull.Next
				if pull.Title != "" {
					title = pull.Id + ": " + pull.Title
				}
				if next == "" {
					next = "review the pull request"
				}
				tip := pull.Tip
				pulls[pull.Branch] = &Thread{Kind: ThreadKindWork, What: ThreadWhatPullRequest, State: ThreadStateOpen, WaitsOn: waits,
					Title: self.words(title, self.settings.TitleMaxCharCount), Next: self.words(next, self.settings.NextMaxCharCount),
					Where: ThreadWhere{Repository: repository, Branch: pull.Branch, PullRequest: pull.Id, Oid: &tip}, ActivityMillis: pull.ActivityMillis}
			}
		}
	}
	// a branch with an open pull request is that one's, whatever an earlier one came to
	for branch := range pulls {
		delete(result.closedHeads, branch)
	}
	// the branches
	for _, branch := range branches {
		if err := self.ctx.Err(); err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(branch.Name, GitBranchPrefix)
		finding, merged, err := self.branchFinding(repository, name, branch.Oid, defaultName, defaultTips, remoteTips, hasRemote, self.goneUpstream(name, remotes))
		if err != nil {
			return nil, err
		}
		if self.jj != nil && finding != nil && finding.What == ThreadWhatUnpushed {
			// its commits are among the changes
			finding = nil
		}
		if args.Remote != nil && (merged == nil || merged.Evidence != ThreadEvidenceReachable) {
			for _, pull := range args.Remote.PullRequests {
				if pull.Merged && (pull.Tip == branch.Oid || (pull.Tip == (EvsGitOid{}) && pull.Branch == name)) {
					merged = result.ClosedPulls[pull.Id]
					finding = nil
					break
				}
			}
		}
		pull := pulls[name]
		if merged != nil {
			result.Merged[name] = merged
			if pull != nil && *pull.Where.Oid == branch.Oid {
				// merged here, which its host sees with the next push
				delete(pulls, name)
			}
		}
		if finding == nil {
			continue
		}
		if pull != nil {
			if finding.What == ThreadWhatUnpushed {
				// the person's own commits past what the pull request holds
				pull.WaitsOn, pull.Next = ThreadWaitsOnPerson, finding.Next
				pull.ActivityMillis = max(pull.ActivityMillis, finding.ActivityMillis)
				pull.Where.Oid = finding.Where.Oid
			}
			pull.Where.Count = finding.Where.Count
			finding = pull
			delete(pulls, name)
		}
		finding.Where.RefsReadMillis = refsReadMillis
		if worktree := checkedOut[name]; worktree != nil && worktree.linked {
			finding.Where.Worktree = worktree.path
			finding.Where.AtRisk = worktree.atRisk
		}
		result.Findings = append(result.Findings, finding)
	}

	if args.AloneSince != nil {
		alone := []EvsGitOid{}
		for _, branch := range own {
			if result.Merged[strings.TrimPrefix(branch.Name, GitBranchPrefix)] == nil {
				alone = append(alone, branch.Oid)
			}
		}
		if result.AloneCount, err = self.alone(alone, tags, remoteTips, hasRemote, *args.AloneSince); err != nil {
			return nil, err
		}
	}

	// the pull requests whose branch is only on the host
	for _, name := range slices.Sorted(maps.Keys(pulls)) {
		result.Findings = append(result.Findings, pulls[name])
	}

	// the stashes
	stashes, err := self.stashes()
	if err != nil {
		return nil, err
	}
	for _, stash := range stashes {
		result.Stashes[stash.oid] = true
		oid := stash.oid
		result.Findings = append(result.Findings, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatStash, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: self.words("stash: "+stash.message, self.settings.TitleMaxCharCount),
			Next:  "apply or drop the stash",
			Where: ThreadWhere{Repository: repository, Oid: &oid, Message: self.words(stash.message, self.settings.WhereMaxCharCount)},

			ActivityMillis: self.committedMillis(oid),
		})
	}

	// the tips of threads filed before
	for _, tip := range args.Tips {
		state := ThreadTipState{}
		if _, err := self.commit(tip); err == nil {
			state.Present = true
			if 0 < len(defaultTips) {
				outside, _, err := self.revList([]EvsGitOid{tip}, defaultTips)
				if err != nil {
					return nil, err
				}
				state.InDefault = len(outside) == 0
			}
			outside, _, err := self.revList([]EvsGitOid{tip}, allTips)
			if err != nil {
				return nil, err
			}
			state.Referenced = len(outside) == 0
			if self.jj != nil && hasRemote {
				if outside, _, err = self.revList([]EvsGitOid{tip}, remoteTips); err != nil {
					return nil, err
				}
				state.Pushed = len(outside) == 0
			}
			if !state.InDefault && !state.Referenced && 0 < len(defaultTips) {
				own, hasBase, err := self.revList([]EvsGitOid{tip}, defaultTips)
				if err != nil {
					return nil, err
				}
				if hasBase {
					if state.Merged, err = self.patchMerged(tip, own, defaultTips, defaultName); err != nil {
						return nil, err
					}
				}
			}
		} else if !errors.Is(err, ErrEvsGitObjectMissing) {
			return nil, err
		}
		result.Tips[tip] = state
	}
	result.commitTimes = map[EvsGitOid]int64{}
	for _, finding := range result.Findings {
		if oid := finding.Where.Oid; oid != nil {
			if commit := self.commits[*oid]; commit != nil {
				result.commitTimes[*oid] = commit.time
			}
		}
	}
	return result, nil
}

// Refuses a repository whose format this scan would misread: a format version past 1 with an extension other than
// those that change nothing it reads.
func (self *threadScan) checkConfig() error {
	content, err := gitReadFile(self.fileSystem, gitConfigName, self.scan.Git.ConfigByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	read, err := gitParseConfig(content)
	if err != nil {
		return err
	}
	for _, extension := range read.extensions {
		switch strings.ToLower(extension) {
		// a linked worktree may name its repository by a relative path, which is read as an absolute one is
		case "extensions.worktreeconfig", "extensions.noop", "extensions.preciousobjects", "extensions.relativeworktrees":
		default:
			return fmt.Errorf("%w: %s", ErrGitRepositoryFormat, extension)
		}
	}
	self.upstreams = read.upstreams
	return nil
}

// The remote's refs as a fresh read of its heads gives them, in memory only, and whether a remote-tracking ref stands
// for any of them: a head whose commits this repository has not fetched is judged by what the last fetch left there,
// and so is every branch past a cut list.
func (self *threadScan) freshRemotes(snapshot *ThreadRemoteSnapshot, tracking []GitRef) ([]GitRef, bool, error) {
	names := slices.Sorted(maps.Keys(snapshot.Heads))
	if len(names) > self.scan.BranchCount {
		return nil, false, fmt.Errorf("more than %d remote branches", self.scan.BranchCount)
	}
	fetched := map[string]EvsGitOid{}
	for _, ref := range tracking {
		_, branch, _ := strings.Cut(strings.TrimPrefix(ref.Name, "refs/remotes/"), "/")
		if _, held := fetched[branch]; !held || strings.HasPrefix(ref.Name, GitRemotePrefix) {
			fetched[branch] = ref.Oid
		}
	}
	remotes, stale := []GitRef{}, false
	for _, name := range names {
		if err := GitCheckRefName(GitBranchPrefix + name); err != nil {
			return nil, false, err
		}
		oid := snapshot.Heads[name]
		if _, err := self.commit(oid); errors.Is(err, ErrEvsGitObjectMissing) {
			held, found := fetched[name]
			if !found {
				continue
			}
			oid, stale = held, true
		} else if err != nil {
			return nil, false, err
		}
		remotes = append(remotes, GitRef{Name: GitRemotePrefix + name, Oid: oid})
	}
	if snapshot.HeadsCut {
		for _, name := range slices.Sorted(maps.Keys(fetched)) {
			if _, read := snapshot.Heads[name]; !read && name != "HEAD" {
				remotes, stale = append(remotes, GitRef{Name: GitRemotePrefix + name, Oid: fetched[name]}), true
			}
		}
	}
	return remotes, stale, nil
}

// The remote branch name's upstream was, where it is gone: "" for one that stands, or a branch that follows none.
func (self *threadScan) goneUpstream(name string, remotes []GitRef) string {
	upstream := self.upstreams[name]
	if upstream == nil || upstream.remote == "" || upstream.remote == "." {
		return ""
	}
	branch, found := strings.CutPrefix(upstream.merge, GitBranchPrefix)
	if !found {
		return ""
	}
	read := false
	for _, ref := range remotes {
		rest, of := strings.CutPrefix(ref.Name, "refs/remotes/"+upstream.remote+"/")
		if rest == branch && of {
			return ""
		}
		read = read || of
	}
	if !read {
		// nothing of that remote was read, so nothing is known gone
		return ""
	}
	return upstream.remote + "/" + branch
}

// When a commit was made, Unix milliseconds, 0 where it does not read.
func (self *threadScan) committedMillis(oid EvsGitOid) int64 {
	commit, err := self.commit(oid)
	if err != nil {
		return 0
	}
	return commit.time * 1000
}

// A commit's name as a close gives it.
func threadShortOid(oid EvsGitOid) string {
	return oid.String()[:7]
}

// When the remote-tracking refs were last written: FETCH_HEAD's time, else the newest loose remote ref's or
// packed-refs', in Unix milliseconds; 0 where none reads.
func (self *threadScan) refsReadMillis() int64 {
	newest := time.Time{}
	note := func(name string) {
		if info, err := self.fileSystem.Lstat(name); err == nil && newest.Before(info.ModTime()) {
			newest = info.ModTime()
		}
	}
	note(".git/FETCH_HEAD")
	if newest.IsZero() {
		note(gitPackedRefsName)
		var walk func(directory string, depth int)
		walk = func(directory string, depth int) {
			entries, err := self.fileSystem.ReadDir(directory)
			if err != nil || 8 < depth {
				return
			}
			for _, entry := range entries {
				name := directory + "/" + entry.Name()
				if entry.IsDir() {
					walk(name, depth+1)
				} else {
					note(name)
				}
			}
		}
		walk(".git/refs/remotes", 0)
	}
	if newest.IsZero() {
		return 0
	}
	return newest.UnixMilli()
}

// The default branch's name and every tip of it, local and on each remote (§36.7's default).
func (self *threadScan) defaultBranch(named string, branches []GitRef, remotes []GitRef) (string, []EvsGitOid) {
	remoteNames := []string{}
	for _, remote := range remotes {
		name, _, _ := strings.Cut(strings.TrimPrefix(remote.Name, "refs/remotes/"), "/")
		if !slices.Contains(remoteNames, name) {
			remoteNames = append(remoteNames, name)
		}
	}
	slices.SortStableFunc(remoteNames, func(a string, b string) int {
		// origin first, as git's own default remote
		switch {
		case a == b:
			return 0
		case a == GitRemoteName:
			return -1
		case b == GitRemoteName:
			return 1
		}
		return strings.Compare(a, b)
	})
	if named == "" {
		for _, remote := range remoteNames {
			content, err := gitReadFile(self.fileSystem, ".git/refs/remotes/"+remote+"/HEAD", self.scan.Git.RefByteCount)
			if err != nil {
				continue
			}
			_, target, err := gitParseRefContents(content)
			if err != nil || target == "" {
				continue
			}
			if branch, found := strings.CutPrefix(target, "refs/remotes/"+remote+"/"); found {
				named = branch
				break
			}
		}
	}
	holds := func(branch string) bool {
		for _, ref := range branches {
			if ref.Name == GitBranchPrefix+branch {
				return true
			}
		}
		for _, ref := range remotes {
			if strings.HasSuffix(ref.Name, "/"+branch) {
				for _, remote := range remoteNames {
					if ref.Name == "refs/remotes/"+remote+"/"+branch {
						return true
					}
				}
			}
		}
		return false
	}
	if named == "" {
		for _, candidate := range []string{"main", "master"} {
			if holds(candidate) {
				named = candidate
				break
			}
		}
	}
	if named == "" {
		return "", nil
	}
	tips := []EvsGitOid{}
	for _, ref := range branches {
		if ref.Name == GitBranchPrefix+named {
			tips = append(tips, ref.Oid)
		}
	}
	for _, remote := range remoteNames {
		for _, ref := range remotes {
			if ref.Name == "refs/remotes/"+remote+"/"+named {
				tips = append(tips, ref.Oid)
			}
		}
	}
	return named, tips
}

// The oids of refs.
func threadRefOids(refs []GitRef) []EvsGitOid {
	oids := make([]EvsGitOid, 0, len(refs))
	for _, ref := range refs {
		oids = append(oids, ref.Oid)
	}
	return oids
}

// One worktree of the repository.
type threadWorktree struct {
	path   string
	linked bool
	atRisk bool
	// the branch its HEAD names, "" when detached
	branch string
	view   *threadGitFileSystem
}

// The repository's worktrees: the main one where its folder holds `.git`, then each linked one git lists whose folder
// stands. Each holds its own read-only view, closed by the scan's.
func (self *threadScan) worktrees(repository string) ([]*threadWorktree, error) {
	worktrees := []*threadWorktree{}
	if filepath.Base(self.fileSystem.commonPath) == ".git" {
		worktrees = append(worktrees, &threadWorktree{path: repository})
	}
	entries, err := self.fileSystem.ReadDir(".git/worktrees")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if self.scan.WorktreeCount <= len(worktrees) {
			return nil, fmt.Errorf("more than %d worktrees", self.scan.WorktreeCount)
		}
		content, err := gitReadFile(self.fileSystem, ".git/worktrees/"+entry.Name()+"/gitdir", self.scan.GitDirFileByteCount)
		if err != nil {
			continue
		}
		dotGit := strings.TrimSpace(string(content))
		if !filepath.IsAbs(dotGit) {
			dotGit = filepath.Join(self.fileSystem.commonPath, "worktrees", entry.Name(), dotGit)
		}
		folder := filepath.Dir(filepath.Clean(dotGit))
		if _, err := os.Lstat(dotGit); err != nil {
			// a worktree whose folder is gone, which git prune would remove
			continue
		}
		worktrees = append(worktrees, &threadWorktree{path: folder, linked: true, atRisk: self.atRisk(folder)})
	}
	for _, worktree := range worktrees {
		view := self.fileSystem
		if worktree.path != self.fileSystem.worktreePath {
			opened, err := openThreadGitFileSystem(worktree.path, self.scan)
			if err != nil {
				return nil, err
			}
			view = opened
			// closed with the main view
			self.fileSystem.linked = append(self.fileSystem.linked, opened)
		}
		worktree.view = view
		head, err := newGitRefs(view, self.scan.Git).Head()
		if err != nil {
			return nil, err
		}
		worktree.branch = strings.TrimPrefix(head.Symbolic, GitBranchPrefix)
	}
	return worktrees, nil
}

// Whether folder is under a temporary folder (§36.7's at risk).
func (self *threadScan) atRisk(folder string) bool {
	candidates := []string{filepath.Clean(folder)}
	if resolved, err := filepath.EvalSymlinks(folder); err == nil {
		candidates = append(candidates, resolved)
	}
	temps := append(slices.Clone(self.scan.TempFolders), filepath.Clean(os.TempDir()))
	for _, candidate := range candidates {
		for _, temp := range temps {
			if candidate == temp || strings.HasPrefix(candidate, strings.TrimSuffix(temp, string(filepath.Separator))+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

// A worktree's findings: its uncommitted changes, and a detached HEAD holding commits no ref holds.
func (self *threadScan) worktreeFindings(repository string, worktree *threadWorktree, allTips []EvsGitOid) ([]*Thread, error) {
	findings := []*Thread{}
	status, err := threadWorktreeStatus(self.ctx, worktree.view, self.scan.Git)
	if err != nil && self.ctx.Err() != nil {
		return nil, err
	}
	label := worktree.branch
	if label == "" {
		label = filepath.Base(worktree.path)
	}
	what, next := ThreadWhatUncommitted, "commit or discard the changes"
	if worktree.linked {
		what = ThreadWhatWorktree
		label = "worktree " + filepath.Base(worktree.path)
	}
	switch {
	case err != nil:
		findings = append(findings, &Thread{
			Kind: ThreadKindWork, What: what, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title:      threadTextCut(label+": changes could not be read", self.settings.TitleMaxCharCount),
			Next:       "check the worktree",
			Where:      ThreadWhere{Repository: repository, Branch: worktree.branch, Worktree: worktree.path, AtRisk: worktree.atRisk},
			Unverified: true,
		})
	case 0 < len(status.Files)+len(status.Untracked):
		paths := []string{}
		for _, file := range status.Files {
			paths = append(paths, file.Path)
		}
		paths = append(paths, status.Untracked...)
		count := len(paths)
		noun := "files"
		if count == 1 {
			noun = "file"
		}
		findings = append(findings, &Thread{
			Kind: ThreadKindWork, What: what, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: threadTextCut(fmt.Sprintf("%s: %d %s not committed", label, count, noun), self.settings.TitleMaxCharCount),
			Next:  next,
			Where: ThreadWhere{
				Repository: repository, Branch: worktree.branch, Worktree: worktree.path, AtRisk: worktree.atRisk,
				Paths: threadCutPaths(paths, self.settings), Count: uint32(count), Oid: status.Head,
				Fingerprint: threadStatusFingerprint(worktree.view, status),
			},
		})
	}
	if err == nil && worktree.branch == "" && status.Head != nil {
		outside, _, err := self.revList([]EvsGitOid{*status.Head}, allTips)
		if err != nil {
			return nil, err
		}
		if 0 < len(outside) {
			head := *status.Head
			findings = append(findings, &Thread{
				Kind: ThreadKindWork, What: ThreadWhatWorktree, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
				Title: threadTextCut(fmt.Sprintf("%s: %d commits on no branch", "worktree "+filepath.Base(worktree.path), len(outside)), self.settings.TitleMaxCharCount),
				Next:  "put the commits on a branch",
				Where: ThreadWhere{Repository: repository, Worktree: worktree.path, AtRisk: worktree.atRisk, Oid: &head, Count: uint32(len(outside))},

				ActivityMillis: self.committedMillis(head),
			})
		}
	}
	return findings, nil
}

// A worktree's status through the bundled git's own, over the read-only view: its state and habits as .git/ur holds
// them where the bundled git made the repository, else this device's.
func threadWorktreeStatus(ctx context.Context, view GitFileSystem, settings *GitSettings) (*GitStatus, error) {
	repository, err := threadWorktreeRepository(view, settings)
	if err != nil {
		return nil, err
	}
	return repository.Status(ctx)
}

// The bundled git's repository over a worktree's read-only view.
func threadWorktreeRepository(view GitFileSystem, settings *GitSettings) (*GitRepository, error) {
	state := &gitRepositoryState{Version: gitRepositoryStateVersion}
	content, err := gitReadFile(view, gitStateName, settings.StateFileByteCount)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(content, state); err != nil || state.Version != gitRepositoryStateVersion {
			return nil, fmt.Errorf("%w: .git/ur/state does not read", ErrGitNoRepository)
		}
	}
	habits, err := gitReadHabits(view, settings)
	if err != nil {
		return nil, err
	}
	if habits == nil {
		execBit, symlinks := gitLegHabits()
		folds := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
		habits = &GitWorktreeHabits{ExecBit: execBit, Symlinks: symlinks, CaseFold: folds, NormalizationFold: runtime.GOOS == "darwin"}
	}
	repository := &GitRepository{fileSystem: view, settings: settings, state: state}
	repository.wire(habits)
	return repository, nil
}

// At most PathMaxCount paths, each cut to its bound.
func threadCutPaths(paths []string, settings *ThreadSettings) []string {
	cut := []string{}
	for _, path := range paths[:min(len(paths), settings.PathMaxCount)] {
		cut = append(cut, threadTextCut(path, settings.WhereMaxCharCount))
	}
	return cut
}

// The uncommitted state's fingerprint (§36.9's again): HEAD, each status line, and each changed or untracked file's
// size and time.
func threadStatusFingerprint(view GitFileSystem, status *GitStatus) []byte {
	hash := sha256.New()
	if status.Head != nil {
		hash.Write(status.Head[:])
	}
	note := func(name string) {
		hash.Write([]byte(name + "\x00"))
		if info, err := view.Lstat(strings.TrimSuffix(name, "/")); err == nil {
			hash.Write([]byte(strconv.FormatInt(info.Size(), 10) + "\x00" + strconv.FormatInt(info.ModTime().UnixNano(), 10) + "\x00"))
		}
	}
	for _, file := range status.Files {
		hash.Write([]byte(file.Index + file.Worktree))
		note(file.Path)
	}
	for _, untracked := range status.Untracked {
		hash.Write([]byte("?"))
		note(untracked)
	}
	return hash.Sum(nil)
}

// One local branch's finding and, where it reads merged, the evidence (§36.7's merged, default and pushed).
func (self *threadScan) branchFinding(repository string, name string, tip EvsGitOid, defaultName string, defaultTips []EvsGitOid,
	remoteTips []EvsGitOid, hasRemote bool, goneUpstream string) (*Thread, *ThreadClose, error) {
	unpushed := 0
	if hasRemote {
		outside, _, err := self.revList([]EvsGitOid{tip}, remoteTips)
		if err != nil {
			return nil, nil, err
		}
		unpushed = len(outside)
	}
	tipCopy := tip
	finding := func(what ThreadWhat, count int, title string, next string) *Thread {
		if goneUpstream != "" {
			next = fmt.Sprintf("%s (%s is gone)", next, goneUpstream)
		}
		return &Thread{
			Kind: ThreadKindWork, What: what, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: self.words(title, self.settings.TitleMaxCharCount),
			Next:  self.words(next, self.settings.NextMaxCharCount),
			Where: ThreadWhere{Repository: repository, Branch: name, Oid: &tipCopy, Count: uint32(count)},

			ActivityMillis: self.committedMillis(tip),
		}
	}
	commitsNoun := func(count int) string {
		if count == 1 {
			return "1 commit"
		}
		return fmt.Sprintf("%d commits", count)
	}
	if name == defaultName || defaultName == "" {
		if 0 < unpushed {
			return finding(ThreadWhatUnpushed, unpushed, fmt.Sprintf("%s: %s not pushed", name, commitsNoun(unpushed)), "push "+name), nil, nil
		}
		return nil, nil, nil
	}
	outside, hasBase, err := self.revList([]EvsGitOid{tip}, defaultTips)
	if err != nil {
		return nil, nil, err
	}
	if len(outside) == 0 {
		return nil, threadReachable(tip, defaultName), nil
	}
	if !hasBase {
		// no merge base, as gh-pages: never a thread
		return nil, nil, nil
	}
	merged, err := self.patchMerged(tip, outside, defaultTips, defaultName)
	if err != nil {
		return nil, nil, err
	}
	if merged != nil {
		return nil, merged, nil
	}
	if 0 < unpushed {
		return finding(ThreadWhatUnpushed, unpushed, fmt.Sprintf("%s: %s not pushed", name, commitsNoun(unpushed)), "push "+name), nil, nil
	}
	return finding(ThreadWhatUnmerged, len(outside), fmt.Sprintf("%s: %s not in %s", name, commitsNoun(len(outside)), defaultName),
		fmt.Sprintf("merge %s into %s", name, defaultName)), nil, nil
}

// §36.7's (a): tip is in the default branch as it is.
func threadReachable(tip EvsGitOid, defaultName string) *ThreadClose {
	return &ThreadClose{By: ThreadCloserEvidence, Evidence: ThreadEvidenceReachable, Text: fmt.Sprintf("merged as %s into %s", threadShortOid(tip), defaultName)}
}

// §36.7's (c) and (d): each of the branch's commits patch-equivalent to one in the default branch, or its whole diff
// from its merge base equal to one commit there; nil where neither holds.
func (self *threadScan) patchMerged(tip EvsGitOid, outside []EvsGitOid, defaultTips []EvsGitOid, defaultName string) (*ThreadClose, error) {
	theirs, _, err := self.revList(defaultTips, []EvsGitOid{tip})
	if err != nil {
		return nil, err
	}
	theirs = theirs[:min(len(theirs), self.scan.PatchCommitCount)]
	ids := map[string]EvsGitOid{}
	for _, oid := range theirs {
		id, err := self.commitPatchId(oid)
		if err != nil {
			return nil, err
		}
		if id != nil {
			ids[string(id)] = oid
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	// (c)
	matched, considered := 0, 0
	// the default branch's commit that holds the branch's newest one
	var newest EvsGitOid
	for _, oid := range outside {
		id, err := self.commitPatchId(oid)
		if err != nil {
			return nil, err
		}
		if id == nil {
			continue
		}
		considered += 1
		if theirs, found := ids[string(id)]; found {
			if matched == 0 {
				newest = theirs
			}
			matched += 1
		}
	}
	if 0 < considered && matched == considered {
		return &ThreadClose{By: ThreadCloserEvidence, Evidence: ThreadEvidencePatchIds, Text: fmt.Sprintf("merged as %s into %s", threadShortOid(newest), defaultName)}, nil
	}
	// (d): the merge base is the boundary commit the walk met last
	base, err := self.mergeBase(outside)
	if err != nil || base == nil {
		return nil, err
	}
	baseCommit, err := self.commit(*base)
	if err != nil {
		return nil, err
	}
	tipCommit, err := self.commit(tip)
	if err != nil {
		return nil, err
	}
	id, err := self.treePatchId(&baseCommit.tree, tipCommit.tree)
	if err != nil || id == nil {
		return nil, err
	}
	if squash, found := ids[string(id)]; found {
		return &ThreadClose{By: ThreadCloserEvidence, Evidence: ThreadEvidenceDiffPatchId,
			Text: fmt.Sprintf("merged as %s into %s", threadShortOid(squash), defaultName)}, nil
	}
	return nil, nil
}

// The parent outside commits lead to that is not among them, the latest by time: the merge base the walk met.
func (self *threadScan) mergeBase(outside []EvsGitOid) (*EvsGitOid, error) {
	inside := map[EvsGitOid]bool{}
	for _, oid := range outside {
		inside[oid] = true
	}
	var best *threadCommit
	for _, oid := range outside {
		commit, err := self.commit(oid)
		if err != nil {
			return nil, err
		}
		for _, parent := range commit.parents {
			if inside[parent] {
				continue
			}
			candidate, err := self.commit(parent)
			if err != nil {
				return nil, err
			}
			if best == nil || best.time < candidate.time {
				best = candidate
			}
		}
	}
	if best == nil {
		return nil, nil
	}
	return &best.oid, nil
}

// A commit's tree, parents and committer time, read once a scan.
func (self *threadScan) commit(oid EvsGitOid) (*threadCommit, error) {
	if commit := self.commits[oid]; commit != nil {
		return commit, nil
	}
	if err := self.ctx.Err(); err != nil {
		return nil, err
	}
	self.visited += 1
	if self.scan.CommitWalkCount < self.visited {
		return nil, fmt.Errorf("more than %d commits to read", self.scan.CommitWalkCount)
	}
	kind, content, err := self.objects.ReadGitObject(self.ctx, oid)
	if err != nil {
		return nil, err
	}
	if kind != evsGitCommitKind {
		return nil, fmt.Errorf("%w: a %s where a commit was named", ErrEvsGitObjectInvalid, kind)
	}
	tree, parents, err := EvsGitCommitGraph(content)
	if err != nil {
		return nil, err
	}
	commit := &threadCommit{oid: oid, tree: tree, parents: parents, time: threadCommitTime(content)}
	self.commits[oid] = commit
	return commit, nil
}

// The commits tips name, an annotated tag followed to what it tags, a tag of no commit left out.
func (self *threadScan) peelAll(tips []EvsGitOid) ([]EvsGitOid, error) {
	peeled := []EvsGitOid{}
	for _, tip := range tips {
		oid := tip
		for hop := 0; ; hop += 1 {
			kind, content, err := self.objects.ReadGitObject(self.ctx, oid)
			if err != nil {
				return nil, err
			}
			if kind == evsGitCommitKind {
				peeled = append(peeled, oid)
				break
			}
			if kind != evsGitTagKind || self.scan.Git.SymbolicRefHopCount < hop {
				break
			}
			target, found := strings.CutPrefix(string(content), "object ")
			if !found || len(target) < 40 {
				break
			}
			next, _, err := gitParseRefContents([]byte(target[:40]))
			if err != nil || next == nil {
				break
			}
			oid = *next
		}
	}
	return peeled, nil
}

// A commit's committer time in seconds, 0 where its header holds none that reads.
func threadCommitTime(content []byte) int64 {
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" {
			break
		}
		identity, found := strings.CutPrefix(line, "committer ")
		if !found {
			continue
		}
		fields := strings.Fields(identity[strings.LastIndexByte(identity, '>')+1:])
		if len(fields) == 2 {
			if seconds, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
				return seconds
			}
		}
	}
	return 0
}

// A walk's queue: the newest commit first.
type threadCommitQueue []*threadCommit

// The commits queued.
func (self threadCommitQueue) Len() int { return len(self) }

// Newest committer time first, as git's rev-list walks.
func (self threadCommitQueue) Less(i, j int) bool { return self[i].time > self[j].time }

// Swaps two queued commits.
func (self threadCommitQueue) Swap(i, j int) { self[i], self[j] = self[j], self[i] }

// Queues a commit.
func (self *threadCommitQueue) Push(x any) { *self = append(*self, x.(*threadCommit)) }

// Takes the last commit, heap's newest after its swap.
func (self *threadCommitQueue) Pop() any {
	old := *self
	last := old[len(old)-1]
	*self = old[:len(old)-1]
	return last
}

// git rev-list include --not exclude: the commits include reaches that exclude does not, newest first, and whether
// the two histories meet (a merge base) where exclude names any. The walk goes newest first and stops once only
// excluded commits are left, past WalkSlopCount more, as git's limit_list does.
func (self *threadScan) revList(include []EvsGitOid, exclude []EvsGitOid) ([]EvsGitOid, bool, error) {
	const (
		seen     = 1
		excluded = 2
		reached  = 4
	)
	flags := map[EvsGitOid]int{}
	queue := &threadCommitQueue{}
	push := func(oid EvsGitOid, flag int) error {
		commit, err := self.commit(oid)
		if err != nil {
			return err
		}
		heap.Push(queue, commit)
		return nil
	}
	everyoneExcluded := func() bool {
		for _, queued := range *queue {
			if flags[queued.oid]&excluded == 0 {
				return false
			}
		}
		return true
	}
	for _, oid := range exclude {
		if flags[oid]&seen != 0 {
			continue
		}
		flags[oid] |= seen | excluded
		if err := push(oid, excluded); err != nil {
			return nil, false, err
		}
	}
	met := false
	for _, oid := range include {
		if flags[oid]&seen != 0 {
			flags[oid] |= reached
			met = met || flags[oid]&excluded != 0
			continue
		}
		flags[oid] |= seen | reached
		if err := push(oid, 0); err != nil {
			return nil, false, err
		}
	}
	order := []EvsGitOid{}
	slop := self.scan.WalkSlopCount
	for 0 < queue.Len() {
		commit := heap.Pop(queue).(*threadCommit)
		flag := flags[commit.oid]
		if flag&excluded != 0 && flag&reached != 0 {
			met = true
		}
		if flag&excluded == 0 {
			order = append(order, commit.oid)
		}
		for _, parent := range commit.parents {
			parentFlag := flags[parent]
			switch {
			case flag&excluded != 0:
				if parentFlag&excluded != 0 {
					continue
				}
				flags[parent] = parentFlag | seen | excluded
				if parentFlag&reached != 0 {
					met = true
				}
				if parentFlag&seen == 0 || parentFlag&reached != 0 {
					if err := push(parent, excluded); err != nil {
						return nil, false, err
					}
				}
			default:
				if parentFlag&seen != 0 {
					flags[parent] = parentFlag | reached
					if parentFlag&excluded != 0 {
						met = true
					}
					continue
				}
				flags[parent] = parentFlag | seen | reached
				if err := push(parent, 0); err != nil {
					return nil, false, err
				}
			}
		}
		if everyoneExcluded() {
			if slop <= 0 {
				break
			}
			slop -= 1
		}
	}
	outside := []EvsGitOid{}
	for _, oid := range order {
		if flags[oid]&excluded == 0 {
			outside = append(outside, oid)
		}
	}
	return outside, met, nil
}

// A non-merge commit's patch id against its parent, nil for a merge or a commit that changes nothing.
func (self *threadScan) commitPatchId(oid EvsGitOid) ([]byte, error) {
	if id, held := self.patchIds[oid]; held {
		return id, nil
	}
	commit, err := self.commit(oid)
	if err != nil {
		return nil, err
	}
	var id []byte
	switch len(commit.parents) {
	case 0:
		if id, err = self.treePatchId(nil, commit.tree); err != nil {
			return nil, err
		}
	case 1:
		parent, err := self.commit(commit.parents[0])
		if err != nil {
			return nil, err
		}
		if id, err = self.treePatchId(&parent.tree, commit.tree); err != nil {
			return nil, err
		}
	}
	self.patchIds[oid] = id
	return id, nil
}

// The patch id of the change from one tree to another (nil for none): each changed path in order, with its changed
// lines, whitespace dropped, or its blob oids where a side is binary or past PatchBlobByteCount.
func (self *threadScan) treePatchId(from *EvsGitOid, to EvsGitOid) ([]byte, error) {
	hash := sha256.New()
	changed := false
	tally := &evsGitTreeTally{settings: self.scan.Tree}
	read := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return self.objects.ReadTree(self.ctx, oid) }
	var walk func(prefix string, one *EvsGitOid, two *EvsGitOid) error
	walk = func(prefix string, one *EvsGitOid, two *EvsGitOid) error {
		if one != nil && two != nil && *one == *two {
			return nil
		}
		if err := self.ctx.Err(); err != nil {
			return err
		}
		sides, err := tally.openTrees(len(prefix), read, one, two)
		if err != nil {
			return err
		}
		defer tally.leave()
		entries := map[string][2]*EvsGitRawEntry{}
		for side, tree := range sides {
			for at := range tree {
				entry := &tree[at]
				pair := entries[string(entry.Name)]
				pair[side] = entry
				entries[string(entry.Name)] = pair
			}
		}
		names := slices.Sorted(func(yield func(string) bool) {
			for name := range entries {
				if !yield(name) {
					return
				}
			}
		})
		for _, name := range names {
			pair := entries[name]
			full := path.Join(prefix, name)
			isTree := func(entry *EvsGitRawEntry) bool { return entry != nil && entry.CanonMode == EvsGitModeDirectory }
			if isTree(pair[0]) || isTree(pair[1]) {
				var subOne, subTwo *EvsGitOid
				if isTree(pair[0]) {
					subOne = &pair[0].Oid
				}
				if isTree(pair[1]) {
					subTwo = &pair[1].Oid
				}
				if err := walk(full, subOne, subTwo); err != nil {
					return err
				}
				// a file that became a folder, or a folder a file: its file side as its own change
				if isTree(pair[0]) && pair[1] != nil && !isTree(pair[1]) {
					pair[0] = nil
				} else if isTree(pair[1]) && pair[0] != nil && !isTree(pair[0]) {
					pair[1] = nil
				} else {
					continue
				}
			}
			if pair[0] != nil && pair[1] != nil && pair[0].Oid == pair[1].Oid && pair[0].CanonMode == pair[1].CanonMode {
				continue
			}
			changed = true
			if err := tally.file(len(full)); err != nil {
				return err
			}
			if err := self.filePatch(hash, full, pair[0], pair[1]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk("", from, &to); err != nil {
		return nil, err
	}
	if !changed {
		return nil, nil
	}
	return hash.Sum(nil), nil
}

// One file's part of a patch id.
func (self *threadScan) filePatch(hash hash.Hash, name string, one *EvsGitRawEntry, two *EvsGitRawEntry) error {
	hash.Write([]byte("diff " + name + "\x00"))
	sides := [2][]byte{}
	byOid := false
	for side, entry := range []*EvsGitRawEntry{one, two} {
		if entry == nil {
			continue
		}
		if entry.CanonMode == EvsGitModeGitlink {
			byOid = true
			continue
		}
		kind, content, err := self.objects.ReadGitObject(self.ctx, entry.Oid)
		if err != nil {
			return err
		}
		if kind != evsGitBlobKind || self.scan.PatchBlobByteCount < int64(len(content)) {
			byOid = true
			continue
		}
		if slices.Contains(content[:min(len(content), self.scan.Git.BinarySniffByteCount)], 0) {
			byOid = true
		}
		sides[side] = content
	}
	if byOid {
		for _, entry := range []*EvsGitRawEntry{one, two} {
			if entry == nil {
				hash.Write([]byte("none\x00"))
			} else {
				hash.Write([]byte(entry.Oid.String() + "\x00"))
			}
		}
		return nil
	}
	changes, lines1, lines2 := gitMyers(sides[0], sides[1], self.scan.Git.Diff)
	strip := func(line []byte) []byte {
		return []byte(strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, string(line)))
	}
	for _, change := range changes {
		for at := change.Start1; at < change.Start1+change.Count1; at++ {
			hash.Write([]byte("-"))
			hash.Write(strip(lines1[at]))
			hash.Write([]byte("\x00"))
		}
		for at := change.Start2; at < change.Start2+change.Count2; at++ {
			hash.Write([]byte("+"))
			hash.Write(strip(lines2[at]))
			hash.Write([]byte("\x00"))
		}
	}
	return nil
}

// One stash entry.
type threadStash struct {
	oid     EvsGitOid
	message string
}

// The stash's entries from its reflog, newest first, up to StashCount.
func (self *threadScan) stashes() ([]threadStash, error) {
	content, err := gitReadFile(self.fileSystem, ".git/logs/refs/stash", self.scan.Git.ReflogByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stashes := []threadStash{}
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" {
			continue
		}
		fields, message, _ := strings.Cut(line, "\t")
		parts := strings.Fields(fields)
		if len(parts) < 2 {
			return nil, fmt.Errorf("%w: a stash reflog line that does not read", ErrGitRefCorrupt)
		}
		oid, _, err := gitParseRefContents([]byte(parts[1]))
		if err != nil || oid == nil {
			return nil, fmt.Errorf("%w: a stash reflog line that does not read", ErrGitRefCorrupt)
		}
		stashes = append(stashes, threadStash{oid: *oid, message: message})
	}
	slices.Reverse(stashes)
	if self.scan.StashCount < len(stashes) {
		return nil, fmt.Errorf("more than %d stashes", self.scan.StashCount)
	}
	return stashes, nil
}

// The repositories in folder, depth folders down at most, past hidden folders, SkipFolderNames and SkipFolders: each
// folder holding `.git` or `.jj`, whose own folders are not searched further. Links are never followed.
func ThreadFindRepositories(ctx context.Context, folder string, depth int, settings *ThreadScanSettings) ([]string, error) {
	found := []string{}
	var walk func(directory string, level int) error
	walk = func(directory string, level int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if held, _ := threadHoldsRepository(directory); held {
			found = append(found, directory)
			return nil
		}
		if depth <= level {
			return nil
		}
		entries, err := os.ReadDir(directory)
		if err != nil {
			// a folder this device may not read is passed over, as git's own search would
			return nil
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() || strings.HasPrefix(name, ".") || slices.Contains(settings.SkipFolderNames, name) {
				continue
			}
			folder := filepath.Join(directory, name)
			if slices.Contains(settings.SkipFolders, folder) {
				continue
			}
			if err := walk(folder, level+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(filepath.Clean(folder), 0); err != nil {
		return nil, err
	}
	return found, nil
}
