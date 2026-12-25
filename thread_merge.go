//go:build !ios_extension && !sidecar_http

// Finish all's three-way conflict check (§36.12). Reuse the bundled merge's own graph, rename,
// recursive merge-base, mode and contents rules. Even temporary objects live only in bounded memory.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
)

// A fresh overlay per operation. Its backing view rejects every write, including chmod and symlink.
type threadMergeView struct {
	*threadGitFileSystem
	files  map[string]*threadMergeFile
	budget *GitCapBudget
}

// A temporary object and its file info.
type threadMergeFile struct {
	data   bytes.Buffer
	name   string
	budget *GitCapBudget
}

// Reserve space for each chunk before growing the in-memory object.
func (self *threadMergeFile) Write(data []byte) (int, error) {
	if err := self.budget.Reserve(int64(len(data))); err != nil {
		return 0, err
	}
	return self.data.Write(data)
}

// Writes are already visible in this overlay.
func (self *threadMergeFile) Sync() error { return nil }

// The overlay owns the bytes for the lifetime of the merge.
func (self *threadMergeFile) Close() error { return nil }

// The temporary or final Git object name within this view.
func (self *threadMergeFile) Name() string { return self.name }

// Bytes currently held against the operation budget.
func (self *threadMergeFile) Size() int64 { return int64(self.data.Len()) }

// Only the previewing process has access to temporary objects.
func (self *threadMergeFile) Mode() fs.FileMode { return 0o600 }

// Temporary objects have no filesystem clock.
func (self *threadMergeFile) ModTime() time.Time { return time.Time{} }

// The overlay creates only regular files.
func (self *threadMergeFile) IsDir() bool { return false }

// No host-specific stat data is exposed.
func (self *threadMergeFile) Sys() any { return nil }

// New objects shadow the backing repository for this view alone.
func (self *threadMergeView) Lstat(name string) (fs.FileInfo, error) {
	if file := self.files[name]; file != nil {
		return file, nil
	}
	if self.threadGitFileSystem == nil {
		return nil, fs.ErrNotExist
	}
	return self.threadGitFileSystem.Lstat(name)
}

// Read temporary objects directly and delegate existing ones to the scanner.
func (self *threadMergeView) Open(name string) (io.ReadCloser, error) {
	if file := self.files[name]; file != nil {
		return io.NopCloser(bytes.NewReader(file.data.Bytes())), nil
	}
	if self.threadGitFileSystem == nil {
		return nil, fs.ErrNotExist
	}
	return self.threadGitFileSystem.Open(name)
}

// An overlay file as its directory lists it.
type threadMergeEntry struct {
	fs.DirEntry
}

// The file's name within its directory.
func (self *threadMergeEntry) Name() string { return path.Base(self.DirEntry.Name()) }

// A directory's temporary objects beside the backing repository's, by name. A merge with no backing repository, as of
// two branches read from a vault, lists its own alone.
func (self *threadMergeView) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := []fs.DirEntry{}, error(fs.ErrNotExist)
	if self.threadGitFileSystem != nil {
		entries, err = self.threadGitFileSystem.ReadDir(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	for held, file := range self.files {
		if path.Dir(held) == name {
			entries = append(entries, &threadMergeEntry{DirEntry: fs.FileInfoToDirEntry(file)})
		}
	}
	if len(entries) == 0 {
		return nil, err
	}
	slices.SortFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// Only exclusive loose-object temporaries can be created.
func (self *threadMergeView) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	if self.files[name] != nil {
		return nil, fs.ErrExist
	}
	if !strings.HasPrefix(name, gitObjectsDirectory+"/tmp-") || !exclusive {
		return nil, ErrThreadScanReadOnly
	}
	file := &threadMergeFile{name: name, budget: self.budget}
	self.files[name] = file
	return file, nil
}

// Publish the temporary under an object name within the overlay.
func (self *threadMergeView) Rename(oldName string, newName string) error {
	file := self.files[oldName]
	if file == nil || !strings.HasPrefix(newName, gitObjectsDirectory+"/") || self.files[newName] != nil {
		return ErrThreadScanReadOnly
	}
	file.name = newName
	self.files[newName] = file
	delete(self.files, oldName)
	return nil
}

// Return discarded object space to the operation budget.
func (self *threadMergeView) Remove(name string) error {
	file := self.files[name]
	if file == nil {
		return ErrThreadScanReadOnly
	}
	self.budget.Release(file.Size())
	delete(self.files, name)
	return nil
}

// Object fanout directories are implicit and need no host write.
func (self *threadMergeView) MkdirAll(name string, perm fs.FileMode) error {
	if name != gitObjectsDirectory && !strings.HasPrefix(name, gitObjectsDirectory+"/") {
		return ErrThreadScanReadOnly
	}
	return nil
}

// A temporary index and its writes share the same read-only source as the scanner. Git porcelain never
// receives a filesystem capable of writing the backing repository.
func newThreadMergeRepository(source *threadGitFileSystem, limit int64) *GitRepository {
	view := &threadMergeView{threadGitFileSystem: source, files: map[string]*threadMergeFile{}, budget: NewGitCapBudget(limit, 0)}
	settings := DefaultThreadScanSettings().Git
	if source != nil {
		settings = source.settings.Git
	}
	repo := &GitRepository{fileSystem: view, settings: settings, state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
	exec, symlinks := gitLegHabits()
	repo.wire(&GitWorktreeHabits{ExecBit: exec, Symlinks: symlinks})
	return repo
}

// Compare the branch and default tips named in the preview. A missing object or unrelated history is an
// error, never a claim that the merge is clean.
func threadMergeCheck(ctx context.Context, repo *GitRepository, branch EvsGitOid, target EvsGitOid) (update bool, conflict bool, err error) {
	update, conflict, _, err = threadMergeResult(ctx, repo, branch, target)
	return update, conflict, err
}

// A clean merge also produces the exact in-memory tree checked before a confirmed EVS publication.
func threadMergeResult(ctx context.Context, repo *GitRepository, branch EvsGitOid, target EvsGitOid) (update bool, conflict bool, tree EvsGitOid, err error) {
	graph := newGitMergeGraph(repo.objects)
	current, err := graph.reaches(ctx, branch, target)
	if err != nil {
		return false, false, EvsGitOid{}, err
	}
	if current {
		node, err := graph.node(ctx, branch)
		if err != nil {
			return false, false, EvsGitOid{}, err
		}
		return false, false, node.tree, nil
	}
	base, label, err := repo.mergeBaseTree(ctx, graph, target, branch, 0)
	if err != nil {
		return false, false, EvsGitOid{}, err
	}
	ours, err := graph.node(ctx, target)
	if err != nil {
		return false, false, EvsGitOid{}, err
	}
	theirs, err := graph.node(ctx, branch)
	if err != nil {
		return false, false, EvsGitOid{}, err
	}
	sides := [3]map[string]*gitDiffSide{}
	for i, tree := range []EvsGitOid{base, ours.tree, theirs.tree} {
		if sides[i], err = repo.diffTreeSides(ctx, &tree); err != nil {
			return false, false, EvsGitOid{}, err
		}
	}
	merger := &gitTreeMerger{repository: repo, baseLabel: label, oursLabel: gitMergeOursLabel, theirsLabel: branch.String(), messages: map[string][]string{}}
	outcomes, err := merger.mergeSides(ctx, sides[0], sides[1], sides[2])
	if err != nil {
		return false, false, EvsGitOid{}, err
	}
	for _, outcome := range outcomes {
		if outcome.conflict {
			return true, true, EvsGitOid{}, nil
		}
	}
	index := &GitIndex{}
	for _, name := range slices.Sorted(maps.Keys(outcomes)) {
		if merged := outcomes[name].merged; merged != nil {
			index.Entries = append(index.Entries, &GitIndexEntry{Path: name, Mode: merged.mode, Oid: merged.oid})
		}
	}
	tree, err = repo.writeIndexTree(index)
	return true, false, tree, err
}

// The nearest merged pull request wins over a merge commit's shape. A connection that can open a pull
// request is the default only when neither form occurs. An empty practice asks the person once.
func threadMergePractice(ctx context.Context, repo *GitRepository, target EvsGitOid, pulls []ThreadPullRequest, canOpenPull bool, steps int) (string, error) {
	merged := map[EvsGitOid]bool{}
	for _, pull := range pulls {
		if pull.Merged {
			merged[pull.Tip] = true
		}
	}
	for range steps {
		node, err := repo.objects.ReadCommit(ctx, target)
		if err != nil {
			return "", err
		}
		if merged[target] {
			return ThreadFinishPull, nil
		}
		if len(node.ParentOids) > 1 {
			for _, parent := range node.ParentOids[1:] {
				if merged[parent] {
					return ThreadFinishPull, nil
				}
			}
			return ThreadFinishMerge, nil
		}
		if len(node.ParentOids) == 0 {
			break
		}
		target = node.ParentOids[0]
	}
	if canOpenPull {
		return ThreadFinishPull, nil
	}
	return "", nil
}

// The run resolver supplies a verified checkout, sanitized destination and authenticated session binding.
// A model cannot choose any field of this structure. The repository identity stays distinct from a temporary
// local materialization of a Harness workspace.
type ThreadFinishLocation struct {
	Run         Id
	Session     string
	Checkout    string
	Where       string
	Destination string
	Remote      string
	Target      string
	CanOpenPull bool
	Pulls       []ThreadPullRequest
	Checks      []string
}

// Read-only local inspection shared by Harness workspaces and authenticated attached sessions. The host
// supplies the checkout after resolving the exact recorded repository under its own existing guards.
func ThreadInspectFinish(ctx context.Context, v *ThreadVersion, location *ThreadFinishLocation, practice string, settings *ThreadSettings) (*ThreadFinishStep, error) {
	if v == nil || v.Thread == nil || location == nil || v.Forked || !threadFinishable(v.Thread) {
		return nil, ErrThreadInvalid
	}
	t := v.Thread
	if location.Run == (Id{}) || t.Source.Kind == ThreadSourceSession && location.Session == "" {
		return nil, ErrThreadNoSession
	}
	if !threadFinishRef(location.Target) || location.Checkout == "" {
		return nil, ErrThreadInvalid
	}
	if t.Where.Branch == "" || t.Where.Branch == location.Target {
		return nil, errThreadContainerBranch
	}
	if !threadFinishRef(t.Where.Branch) {
		return nil, ErrThreadInvalid
	}
	settings = threadSettingsOr(settings)
	source, err := openThreadGitFileSystem(location.Checkout, settings.Scan)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	repo := newThreadMergeRepository(source, settings.ArchiveByteCount)
	scan := &threadScan{ctx: ctx, fileSystem: source, settings: settings, scan: settings.Scan, objects: repo.objects, refs: repo.refs}
	if err := scan.checkConfig(); err != nil {
		return nil, err
	}
	tip, err := repo.refs.Read(GitBranchPrefix + t.Where.Branch)
	if err != nil || tip == nil || t.Where.Oid != nil && *tip != *t.Where.Oid {
		return nil, ErrThreadReviewChanged
	}
	base, err := repo.refs.Read(GitBranchPrefix + location.Target)
	if err != nil || base == nil {
		return nil, ErrThreadReviewChanged
	}
	step := &ThreadFinishStep{Thread: threadReviewId(t.Id), Version: threadReviewId(v.EntryId), Repository: t.Where.Repository, Branch: t.Where.Branch,
		Tip: tip.String(), Target: location.Target, Base: base.String(), Remote: location.Remote, Destination: location.Destination, Practice: practice,
		Run: threadReviewId(location.Run), Session: location.Session, Where: location.Where, Checks: slices.Clone(location.Checks)}
	if practice == "" {
		step.Practice, err = threadMergePractice(ctx, repo, *base, location.Pulls, location.CanOpenPull, settings.Scan.PatchCommitCount)
		if err != nil {
			return nil, err
		}
	}
	inspected := *tip
	if t.What == ThreadWhatUncommitted || t.What == ThreadWhatWorktree {
		// Bind the staged and working trees, including new files, even if their sizes have not changed.
		snapshot := &threadDropSnapshot{Refs: map[string]EvsGitOid{}, Metadata: map[string][]byte{}}
		if err := snapshot.captureTree(ctx, repo, source, settings, t); err != nil {
			return nil, err
		}
		inspected = snapshot.Refs["refs/archive/working"]
		for _, file := range snapshot.Loss.Files {
			if !strings.HasPrefix(file.State, "Ignored") {
				step.Commit = append(step.Commit, file.Name)
			}
		}
		if len(step.Commit) > 0 {
			raw, err := json.Marshal([]any{snapshot.Refs, snapshot.Inventory})
			if err != nil {
				return nil, err
			}
			hash := sha256.Sum256(raw)
			step.Content = hex.EncodeToString(hash[:])
		}
	}
	step.Update, step.Conflict, err = threadMergeCheck(ctx, repo, inspected, *base)
	if err != nil {
		return nil, err
	}
	return step, nil
}
