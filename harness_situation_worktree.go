//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1

// Reads bounded worktree facts for the local Harness situation note (DESIGN-COMPUTE §33.8).
// The repository stays inside the agent's held workspace and Git's readers cannot write or fetch.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// A snapshot-wide refusal that makes Git status fail even while reading an optional ignore file.
var errHarnessSituationWorktreeBudget = errors.New("worktree facts exceeded the snapshot read budget")

// Opens a link through the platform's bounded, rooted reader. Platforms without one withhold link-dependent status.
var harnessSituationOpenLink = func(*os.Root, string) (harnessSituationGitLink, error) {
	return nil, fs.ErrPermission
}

// A link with a held parent directory and a measured target size. Reads use the caller's buffer once.
type harnessSituationGitLink interface {
	io.Closer
	size() int64
	read([]byte) (int, error)
}

// Facts from one contained worktree. A nil status means its counts were unavailable.
type harnessSituationWorktree struct {
	branch    string
	detached  bool
	status    *harnessSituationGitStatus
	commitIds []EvsGitOid
}

// Numbers of entries in the short status. An untracked directory may stand for several files.
type harnessSituationGitStatus struct {
	stagedPathCount     int
	unstagedPathCount   int
	untrackedEntryCount int
	conflictPathCount   int
}

// Captures and counts the current prompt's native facts under one copy of the prompt's limits.
func (self *Harness) situationNote(ctx context.Context, agentId Id, runId Id, settings *HarnessSituationSettings, countTokens func(string) (int64, error)) string {
	limits := settings.limits()
	if ctx.Err() != nil || countTokens == nil || limits.TokenCount <= 0 || limits.ByteCount <= 0 {
		return ""
	}
	agent, err := self.workAgent(agentId, runId)
	if err != nil || agent.profile != HarnessProfileLocal && agent.template == nil {
		return ""
	}
	promptCount := agent.run.PromptCount()
	var worktree *harnessSituationWorktree
	if agent.profile == HarnessProfileLocal {
		// a checkout in the agents' container is written by untrusted commands, so none of it is trusted text
		worktree = self.situationWorktree(ctx, agentId, runId, &limits)
	}
	snapshot := self.situationSnapshot(ctx, agentId, runId)
	if snapshot == nil || agent.run.PromptCount() != promptCount {
		return ""
	}
	// A branch is free text a tainted run may have named; the note is trusted text, so it names none then.
	snapshot.worktreeLines = worktree.noteLines(!agent.run.Tainted())
	note := snapshot.render(agentId, runId, &limits, countTokens)
	current, err := self.workAgent(agentId, runId)
	if err != nil || current != agent || agent.run.PromptCount() != promptCount || ctx.Err() != nil {
		return ""
	}
	return note
}

// Formats only the bounded reader's Git facts. A long branch yields space to the status and commit ids. Without
// withBranch a named branch is left out, a detached head still said.
func (self *harnessSituationWorktree) noteLines(withBranch bool) []string {
	if self == nil {
		return nil
	}
	lines := make([]string, 0, 3)
	if status := self.status; status != nil {
		lines = append(lines, fmt.Sprintf("Worktree status %d staged, %d unstaged, %d untracked, %d conflicts",
			status.stagedPathCount, status.unstagedPathCount, status.untrackedEntryCount, status.conflictPathCount))
	}
	if len(self.commitIds) != 0 {
		commitIds := make([]string, len(self.commitIds))
		for i, commitId := range self.commitIds {
			commitIds[i] = commitId.String()
		}
		lines = append(lines, "Recent commits "+strings.Join(commitIds, " "))
	}
	switch {
	case self.detached:
		lines = append(lines, "Worktree head detached")
	case self.branch != "" && withBranch:
		lines = append(lines, fmt.Sprintf("Worktree branch %q", self.branch))
	}
	return lines
}

// Reads only the named local agent's current workspace. The result carries no paths or free-form Git text.
func (self *Harness) situationWorktree(ctx context.Context, agentId Id, runId Id, noteSettings *HarnessSituationSettings) *harnessSituationWorktree {
	if ctx.Err() != nil || agentId == (Id{}) || runId == (Id{}) {
		return nil
	}
	agent, err := self.workAgent(agentId, runId)
	if err != nil || agent.profile != HarnessProfileLocal || agent.workspace == nil {
		return nil
	}
	settings := DefaultGitSettings()
	if network, ok := self.network.(*harnessSidecarNetwork); ok && network != nil && network.sidecar != nil &&
		network.sidecar.settings != nil && network.sidecar.settings.Git != nil {
		settings = network.sidecar.settings.Git
	}
	snapshot := harnessSituationReadWorktree(ctx, agent.workspace, settings, noteSettings, self.gitStoreDirectory)
	current, err := self.workAgent(agentId, runId)
	if err != nil || current != agent || agent.workspace.usable() != nil || ctx.Err() != nil {
		return nil
	}
	return snapshot
}

// Selects the workspace root or its sole candidate among immediate subdirectories, charging the snapshot budget.
func harnessSituationWorktreeName(ctx context.Context, workspace *os.Root, remainingEntryCount *int) (string, error) {
	if _, err := workspace.Lstat(".git"); !errors.Is(err, fs.ErrNotExist) {
		return ".", err
	}
	entries, err := harnessSituationReadDirectory(ctx, workspace, remainingEntryCount)
	if err != nil {
		return "", err
	}
	name := ""
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !entry.IsDir() {
			continue
		}
		if _, err := workspace.Lstat(gitOsName(path.Join(entry.Name(), ".git"))); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", err
		}
		if name != "" {
			return "", errGitToolWhichWorktree
		}
		name = entry.Name()
	}
	if name == "" {
		return "", ErrGitNoRepository
	}
	held, err := harnessWorkspacePath(name)
	if err != nil || held != name {
		return "", ErrHarnessWorkspacePath
	}
	return held, nil
}

// Anchors worktree, metadata, refs and objects in separate held directories before reading Git's data.
func harnessSituationReadWorktree(ctx context.Context, workspace *harnessWorkspace, settings *GitSettings, noteSettings *HarnessSituationSettings, storeOf func(remote string) string) *harnessSituationWorktree {
	limits := noteSettings.limits()
	if ctx.Err() != nil || workspace.usable() != nil || settings.FileCount <= 0 || workspace.CapByteCount() <= 0 ||
		limits.TokenCount <= 0 || limits.ByteCount <= 0 {
		return nil
	}
	remainingEntryCount := settings.FileCount
	name, err := harnessSituationWorktreeName(ctx, workspace.root, &remainingEntryCount)
	if err != nil {
		return nil
	}
	worktree, err := harnessSituationOpenDirectory(workspace.root, gitOsName(name))
	if err != nil {
		return nil
	}
	defer worktree.Close()
	metadata, err := harnessSituationOpenDirectory(worktree, ".git")
	if err != nil {
		return nil
	}
	defer metadata.Close()
	refs, err := harnessSituationOpenDirectory(metadata, "refs")
	if err != nil {
		return nil
	}
	defer refs.Close()
	objects, err := harnessSituationOpenDirectory(metadata, "objects")
	if err != nil {
		return nil
	}
	defer objects.Close()
	local, err := harnessSituationOpenDirectory(metadata, "ur")
	if err != nil {
		return nil
	}
	defer local.Close()
	info, infoErr := harnessSituationOpenDirectory(metadata, "info")
	if info != nil {
		defer info.Close()
	}
	files := &harnessSituationGitFiles{ctx: ctx, worktree: worktree, metadata: metadata, refs: refs, objects: objects,
		local: local, info: info, infoErr: infoErr,
		remainingEntryCount: remainingEntryCount, remainingByteCount: workspace.CapByteCount()}
	if _, err := files.Lstat(gitUntrustedName); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if _, err := gitReadConfig(files, settings); err != nil {
		return nil
	}
	snapshot := files.facts(settings, limits, storeOf)
	if _, err := files.Lstat(gitUntrustedName); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if !harnessSituationSameDirectory(workspace.root, gitOsName(name), worktree) ||
		!harnessSituationSameDirectory(worktree, ".git", metadata) || !harnessSituationSameDirectory(metadata, "refs", refs) ||
		!harnessSituationSameDirectory(metadata, "objects", objects) || !harnessSituationSameDirectory(metadata, "ur", local) {
		return nil
	}
	return snapshot
}

// Reads branch, local history and status through the existing parsers. A moved head invalidates the snapshot.
func (self *harnessSituationGitFiles) facts(settings *GitSettings, limits HarnessSituationSettings, storeOf func(remote string) string) *harnessSituationWorktree {
	refs := newGitRefs(self, settings)
	view, err := openGitView(self, settings, storeOf)
	if err != nil {
		return nil
	}
	defer view.Close()
	objects := view.objects
	head, err := refs.Head()
	if err != nil {
		return nil
	}
	headId := head.Oid
	snapshot := &harnessSituationWorktree{detached: headId != nil}
	branch, isBranch := strings.CutPrefix(head.Symbolic, GitBranchPrefix)
	if headId == nil {
		if !isBranch {
			return nil
		}
		if harnessSituationSafeBranch(branch, limits.ByteCount) {
			snapshot.branch = branch
		}
		headId, err = refs.Read(head.Symbolic)
		if err != nil {
			return nil
		}
	}
	snapshot.commitIds = harnessSituationCommits(self.ctx, objects, headId, limits.CommitCount)
	if habits, err := gitReadHabits(self, settings); err == nil && habits != nil {
		// This read view has no promisor, upstream lookup or repository setup.
		repository := &GitRepository{fileSystem: self, settings: settings, state: &gitRepositoryState{}, refs: refs,
			objects: objects, worktree: newGitWorktree(self, settings, objects, habits)}
		if status, err := repository.Status(self.ctx); err == nil && status.Branch == branch &&
			harnessSituationSameGitId(status.Head, headId) {
			snapshot.status = harnessSituationStatusCounts(status)
		}
	}
	current, err := refs.Head()
	if err != nil || current.Symbolic != head.Symbolic || !harnessSituationSameGitId(current.Oid, head.Oid) {
		return nil
	}
	if current.Oid == nil {
		currentId, err := refs.Read(current.Symbolic)
		if err != nil || !harnessSituationSameGitId(currentId, headId) {
			return nil
		}
	}
	if snapshot.status != nil && !self.currentInfo() {
		snapshot.status = nil
	}
	if self.ctx.Err() != nil || snapshot.branch == "" && !snapshot.detached && snapshot.status == nil && len(snapshot.commitIds) == 0 {
		return nil
	}
	return snapshot
}

// Checks the directory from which status reads repository-local ignore rules, including a proved absence.
func (self *harnessSituationGitFiles) currentInfo() bool {
	if self.info != nil {
		return harnessSituationSameDirectory(self.metadata, "info", self.info)
	}
	_, err := self.metadata.Lstat("info")
	return errors.Is(self.infoErr, fs.ErrNotExist) && errors.Is(err, fs.ErrNotExist)
}

// Compares optional Git tips, including the absence of a commit on an unborn branch.
func harnessSituationSameGitId(left *EvsGitOid, right *EvsGitOid) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

// Allows only a bounded branch identifier on one line. The full ref has already passed Git's parser.
func harnessSituationSafeBranch(branch string, byteCount int) bool {
	return branch != "" && len(branch) <= byteCount && strings.IndexFunc(branch, func(c rune) bool {
		return !(('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || strings.ContainsRune("-._/", c))
	}) < 0
}

// Reads at most three validated commits on the selected head's first-parent history.
func harnessSituationCommits(ctx context.Context, objects *GitObjectStore, headId *EvsGitOid, commitCount int) []EvsGitOid {
	commitIds := []EvsGitOid{}
	for headId != nil && len(commitIds) < commitCount && ctx.Err() == nil {
		if *headId == (EvsGitOid{}) || slices.Contains(commitIds, *headId) {
			break
		}
		commit, err := objects.ReadCommit(ctx, *headId)
		if err != nil {
			break
		}
		commitIds = append(commitIds, commit.Oid)
		headId = nil
		if len(commit.ParentOids) != 0 {
			headId = &commit.ParentOids[0]
		}
	}
	return commitIds
}

// Keeps only status counts, with unmerged paths counted once.
func harnessSituationStatusCounts(status *GitStatus) *harnessSituationGitStatus {
	counts := &harnessSituationGitStatus{untrackedEntryCount: len(status.Untracked)}
	for _, file := range status.Files {
		if gitStatusUnmerged(file) {
			counts.conflictPathCount += 1
			continue
		}
		if file.Index != " " {
			counts.stagedPathCount += 1
		}
		if file.Worktree != " " {
			counts.unstagedPathCount += 1
		}
	}
	return counts
}

// Takes a child directory through its held parent, rejecting links and replacements during open.
func harnessSituationOpenDirectory(parent *os.Root, name string) (*os.Root, error) {
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, fs.ErrPermission
	}
	directory, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := directory.Stat(".")
	if err != nil || !os.SameFile(before, opened) || !harnessSituationSameDirectory(parent, name, directory) {
		directory.Close()
		return nil, fs.ErrPermission
	}
	return directory, nil
}

// Checks that the held directory still stands directly at its expected place.
func harnessSituationSameDirectory(parent *os.Root, name string, directory *os.Root) bool {
	current, err := parent.Lstat(name)
	if err != nil || !current.IsDir() {
		return false
	}
	held, err := directory.Stat(".")
	return err == nil && os.SameFile(current, held)
}

// Reads entries within the remaining budget. A full batch without end-of-directory cannot prove completeness.
func harnessSituationReadDirectory(ctx context.Context, directory *os.Root, remainingEntryCount *int) ([]fs.DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entryCount := *remainingEntryCount
	if entryCount <= 0 {
		return nil, errHarnessSituationWorktreeBudget
	}
	file, err := directory.Open(".")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries, err := file.ReadDir(entryCount)
	*remainingEntryCount -= len(entries)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) == entryCount && err == nil {
		return nil, errHarnessSituationWorktreeBudget
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// A read-only Git file system over separately anchored subdirectories. One snapshot owns its budgets.
type harnessSituationGitFiles struct {
	ctx                 context.Context
	worktree            *os.Root
	metadata            *os.Root
	refs                *os.Root
	objects             *os.Root
	local               *os.Root
	info                *os.Root
	infoErr             error
	remainingEntryCount int
	remainingByteCount  int64
}

// Keeps each Git read inside its fixed directory even where a nested component is a link.
func (self *harnessSituationGitFiles) location(name string) (*os.Root, string, error) {
	if err := self.ctx.Err(); err != nil {
		return nil, "", err
	}
	if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") {
		return nil, "", fs.ErrInvalid
	}
	if name == ".git" {
		return self.metadata, ".", nil
	}
	if name, ok := strings.CutPrefix(name, ".git/"); ok {
		directory, rest, _ := strings.Cut(name, "/")
		if rest == "" {
			rest = "."
		}
		switch directory {
		case "refs":
			return self.refs, gitOsName(rest), nil
		case "objects":
			return self.objects, gitOsName(rest), nil
		case "ur":
			return self.local, gitOsName(rest), nil
		case "info":
			if self.info == nil {
				return nil, "", self.infoErr
			}
			return self.info, gitOsName(rest), nil
		default:
			return self.metadata, gitOsName(name), nil
		}
	}
	for component := range strings.SplitSeq(name, "/") {
		if harnessGitPathComponent(component) {
			return nil, "", fs.ErrPermission
		}
	}
	return self.worktree, gitOsName(name), nil
}

// Checks whether the budget allows a regular file or link read.
func (self *harnessSituationGitFiles) canRead(byteCount int64) bool {
	return 0 < self.remainingEntryCount && 0 <= byteCount && byteCount <= self.remainingByteCount
}

// Reports a path's own metadata, without taking its final link.
func (self *harnessSituationGitFiles) Lstat(name string) (fs.FileInfo, error) {
	root, relative, err := self.location(name)
	if err != nil {
		return nil, err
	}
	return root.Lstat(relative)
}

// Opens only a regular file for reading and charges its held size to this snapshot.
func (self *harnessSituationGitFiles) Open(name string) (io.ReadCloser, error) {
	root, relative, err := self.location(name)
	if err != nil {
		return nil, err
	}
	before, err := root.Lstat(relative)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fs.ErrPermission
	}
	if !self.canRead(before.Size()) {
		return nil, errHarnessSituationWorktreeBudget
	}
	self.remainingEntryCount -= 1
	file, err := root.OpenFile(relative, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || before.Size() != opened.Size() {
		file.Close()
		return nil, fs.ErrPermission
	}
	self.remainingByteCount -= opened.Size()
	return &harnessSituationGitFile{ctx: self.ctx, reader: io.LimitReader(file, opened.Size()), Closer: file}, nil
}

// The fixed-size reader of one held regular file, with ownership of its descriptor.
type harnessSituationGitFile struct {
	ctx    context.Context
	reader io.Reader
	io.Closer
}

// Stops reading the held file once the snapshot owner cancels.
func (self *harnessSituationGitFile) Read(content []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(content)
}

// Enumerates the named directory in Git's required order, charging the snapshot's entry budget.
func (self *harnessSituationGitFiles) ReadDir(name string) ([]fs.DirEntry, error) {
	root, relative, err := self.location(name)
	if err != nil {
		return nil, err
	}
	directory, err := harnessSituationOpenDirectory(root, relative)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	entries, err := harnessSituationReadDirectory(self.ctx, directory, &self.remainingEntryCount)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(left fs.DirEntry, right fs.DirEntry) int { return strings.Compare(left.Name(), right.Name()) })
	return entries, nil
}

// Reads and charges a held link's spelling for Git's status comparison without opening the target.
func (self *harnessSituationGitFiles) Readlink(name string) (string, error) {
	root, relative, err := self.location(name)
	if err != nil {
		return "", err
	}
	if !self.canRead(1) {
		return "", errHarnessSituationWorktreeBudget
	}
	link, err := harnessSituationOpenLink(root, relative)
	if err != nil {
		return "", err
	}
	defer link.Close()
	return self.readHeldLink(link)
}

// Fits the measured target plus one byte to detect truncation. A full buffer cannot verify the spelling.
func (self *harnessSituationGitFiles) readHeldLink(link harnessSituationGitLink) (string, error) {
	if err := self.ctx.Err(); err != nil {
		return "", err
	}
	size := link.size()
	if size <= 0 || math.MaxInt <= size || !self.canRead(size+1) {
		return "", errHarnessSituationWorktreeBudget
	}
	buffer := make([]byte, int(size)+1)
	self.remainingEntryCount -= 1
	count, err := link.read(buffer)
	if count < 0 || len(buffer) < count {
		return "", fs.ErrPermission
	}
	self.remainingByteCount -= int64(count)
	if count == len(buffer) {
		return "", errHarnessSituationWorktreeBudget
	}
	if err != nil {
		return "", err
	}
	if int64(count) != size {
		return "", fs.ErrPermission
	}
	return filepath.ToSlash(string(buffer[:count])), nil
}

// This view cannot create lockfiles or write files.
func (self *harnessSituationGitFiles) Create(string, fs.FileMode, bool) (GitFile, error) {
	return nil, fs.ErrPermission
}

// This view cannot rename paths.
func (self *harnessSituationGitFiles) Rename(string, string) error {
	return fs.ErrPermission
}

// This view cannot remove paths.
func (self *harnessSituationGitFiles) Remove(string) error {
	return fs.ErrPermission
}

// This view cannot materialize directories.
func (self *harnessSituationGitFiles) MkdirAll(string, fs.FileMode) error {
	return fs.ErrPermission
}

// This view cannot write symbolic links.
func (self *harnessSituationGitFiles) Symlink(string, string) error {
	return fs.ErrPermission
}

// This view cannot change permissions.
func (self *harnessSituationGitFiles) Chmod(string, fs.FileMode) error {
	return fs.ErrPermission
}
