//go:build !ios_extension && !sidecar_http

// The scan's findings in a jj repository (DESIGN-THIRD-PASS.md 52.5), over the state thread_jj.go reads. jj keeps
// every file it has seen in a change, on a bookmark or not, so what is open is told by change:
//
//	changes     every visible change with content that no remote ref holds, newest first, each by its change id and
//	            description. A change is visible when a head of the log's newest view reaches it, so an older version of
//	            one is not. Content is a tree other than its parent's, or other than each parent's of a merge. Where the
//	            repository has no remote its default branch keeps the work, as §36.7 has it for git
//	files       each workspace's files that differ from what jj last recorded, which the next jj command puts in its
//	            change: git's status with that change in HEAD's place, and jj's own record of sizes and times as the
//	            index, so an unchanged file is not read
//	past count  past JjChangeCount changes, the rest are one finding with their number
//	unknown     a state that does not read is one finding saying so, beside what git shows where git is there
//
// ur jj keeps its own state beside git, in .git/ur/jj, and no .jj. Its changes are found the same way, by the heads of its
// newest operation; its files are git's worktrees', which the scan's own findings tell of. So a change that no branch
// holds is never passed over.
//
// These stand in place of what git's own files would say of the same work: a colocated workspace's HEAD is on no branch
// and its index is jj's, and a bookmark's commits not pushed are listed one by one as the changes they are.
//
// A workspace whose change holds a conflict has no one tree its files should match, so its files are not compared. The
// change itself is listed.

package sidecar

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
)

// The finding of a jj repository whose state does not read.
func threadJjUnreadable(repository string, worktree string, settings *ThreadSettings) *Thread {
	return &Thread{
		Kind: ThreadKindWork, What: ThreadWhatUnreadable, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
		Title:      threadTextCut(filepath.Base(repository)+": "+ErrThreadJjFormat.Error(), settings.TitleMaxCharCount),
		Next:       "check it with jj",
		Where:      ThreadWhere{Repository: repository, Worktree: worktree},
		Unverified: true,
	}
}

// The branches a jj repository without git beside it has: its bookmarks, but for a conflicted one, which stands at no
// one commit.
func (self *threadJjView) branches() []GitRef {
	branches := []GitRef{}
	for _, name := range slices.Sorted(maps.Keys(self.bookmarks)) {
		targets := self.bookmarks[name]
		conflicted := slices.ContainsFunc(targets, func(oid EvsGitOid) bool { return oid != targets[0] })
		if 0 < len(targets) && !conflicted && GitCheckRefName(GitBranchPrefix+name) == nil {
			branches = append(branches, GitRef{Name: GitBranchPrefix + name, Oid: targets[0]})
		}
	}
	return branches
}

// One change the scan lists.
type threadJjChangeRow struct {
	id      string
	summary string
	commit  *threadCommit
}

// The visible changes with content that no commit of held reaches, newest first.
func (self *threadScan) jjChanges(held []EvsGitOid) ([]*threadJjChangeRow, error) {
	outside, _, err := self.revList(self.jj.view.heads, held)
	if err != nil {
		return nil, err
	}
	rows := []*threadJjChangeRow{}
	for _, oid := range outside {
		commit, err := self.commit(oid)
		if err != nil {
			return nil, err
		}
		content, err := self.jjHasContent(commit)
		if err != nil {
			return nil, err
		}
		if !content {
			continue
		}
		_, encoded, err := self.objects.ReadGitObject(self.ctx, oid)
		if err != nil {
			return nil, err
		}
		id, summary := threadJjChange(oid, encoded)
		rows = append(rows, &threadJjChangeRow{id: id, summary: summary, commit: commit})
	}
	return rows, nil
}

// Whether a commit's tree is other than each parent's.
func (self *threadScan) jjHasContent(commit *threadCommit) (bool, error) {
	if len(commit.parents) == 0 {
		return commit.tree != EvsGitEmptyTreeOid, nil
	}
	for _, oid := range commit.parents {
		parent, err := self.commit(oid)
		if err != nil {
			return false, err
		}
		if parent.tree == commit.tree {
			return false, nil
		}
	}
	return true, nil
}

// The findings of rows, and the open changes by id. hasRemote says a push is what they wait for.
func (self *threadScan) jjChangeFindings(repository string, rows []*threadJjChangeRow, hasRemote bool) ([]*Thread, map[string]bool) {
	byId := map[string]int{}
	for _, row := range rows {
		byId[row.id] += 1
	}
	workspaces := map[EvsGitOid]*threadJjWorkspace{}
	for _, workspace := range self.jj.workspaces {
		if workspace.commit != nil && workspace.path != repository {
			workspaces[*workspace.commit] = workspace
		}
	}
	findings := []*Thread{}
	changes := map[string]bool{}
	for at, row := range rows {
		name, id := row.id[:threadJjChangeIdShortCount], row.id
		if 1 < byId[row.id] {
			// two visible commits of one change: jj calls it divergent, and each is work of its own
			name = fmt.Sprintf("%s (commit %s)", name, row.commit.oid.String()[:threadJjChangeIdShortCount])
			id = row.id + "/" + row.commit.oid.String()
		}
		changes[id] = true
		if self.scan.JjChangeCount <= at {
			continue
		}
		summary, next := row.summary, "push it with "+self.jj.command()+" git push -c "+row.id[:threadJjChangeIdShortCount]
		switch {
		case summary == "":
			summary, next = "no description", "describe it, or squash it into another change"
		case !hasRemote:
			next = "put it on the default branch, or abandon it"
		}
		oid := row.commit.oid
		where := ThreadWhere{Repository: repository, Message: id, Oid: &oid}
		if workspace := workspaces[oid]; workspace != nil {
			where.Worktree, where.AtRisk = workspace.path, self.atRisk(workspace.path)
		}
		findings = append(findings, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatChange, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: threadTextCut(name+": "+summary, self.settings.TitleMaxCharCount),
			Next:  threadTextCut(next, self.settings.NextMaxCharCount),
			Where: where,
		})
	}
	if rest := len(rows) - self.scan.JjChangeCount; 0 < rest {
		findings = append(findings, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatChange, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: threadTextCut(fmt.Sprintf("%s: %d more changes no remote holds", filepath.Base(repository), rest), self.settings.TitleMaxCharCount),
			Next:  "check them with " + self.jj.command() + " log",
			Where: ThreadWhere{Repository: repository, Count: uint32(rest)},
		})
	}
	return findings, changes
}

// The finding of a workspace's files that jj has not recorded, nil for none.
func (self *threadScan) jjFilesFinding(repository string, workspace *threadJjWorkspace) *Thread {
	where := ThreadWhere{Repository: repository, Worktree: workspace.path, AtRisk: workspace.path != repository && self.atRisk(workspace.path)}
	finding := func(title string, next string, unverified bool) *Thread {
		return &Thread{
			Kind: ThreadKindWork, What: ThreadWhatChange, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: threadTextCut("workspace "+workspace.name+": "+title, self.settings.TitleMaxCharCount), Next: next,
			Where: where, Unverified: unverified,
		}
	}
	status, view, err := self.jjWorkspaceStatus(workspace)
	if err != nil {
		return finding("files could not be read", "check the workspace with jj status", true)
	}
	if view != nil {
		defer view.Close()
	}
	if status == nil || len(status.Files)+len(status.Untracked) == 0 {
		return nil
	}
	paths := []string{}
	for _, file := range status.Files {
		paths = append(paths, file.Path)
	}
	paths = append(paths, status.Untracked...)
	noun := "files"
	if len(paths) == 1 {
		noun = "file"
	}
	where.Paths, where.Count = threadCutPaths(paths, self.settings), uint32(len(paths))
	where.Oid, where.Fingerprint = status.Head, threadStatusFingerprint(view, status)
	return finding(fmt.Sprintf("%d %s jj has not recorded", len(paths), noun), "record them with jj status", false)
}

// A workspace's status against its change, with the view it was read through; both nil where the change holds a
// conflict.
func (self *threadScan) jjWorkspaceStatus(workspace *threadJjWorkspace) (*GitStatus, *threadJjFileSystem, error) {
	if workspace.commit == nil {
		return nil, nil, fmt.Errorf("%w: a workspace with no change", ErrThreadJjFormat)
	}
	files, err := openThreadGitFileSystemOver(workspace.path, self.jj.gitPath, self.scan)
	if err != nil {
		return nil, nil, err
	}
	view := &threadJjFileSystem{threadGitFileSystem: files}
	done := false
	defer func() {
		if !done {
			view.Close()
		}
	}()
	if _, err := threadJjWorkspaceName(files.worktree, self.scan); err != nil {
		return nil, nil, err
	}
	const recordName = threadJjName + "/working_copy/tree_state"
	content, err := threadReadSmall(files.worktree, recordName, self.scan.JjFileByteCount)
	if err != nil {
		return nil, nil, err
	}
	if view.recordInfo, err = files.worktree.Lstat(recordName); err != nil {
		return nil, nil, err
	}
	recorded, err := threadJjRecordedFiles(content)
	if err != nil || recorded == nil {
		return nil, nil, err
	}
	commit, err := self.commit(*workspace.commit)
	if err != nil {
		return nil, nil, err
	}
	index, err := self.jjIndex(files, commit.tree, recorded)
	if err != nil {
		return nil, nil, err
	}
	if view.index, err = index.Encode(); err != nil {
		return nil, nil, err
	}
	view.head = []byte(workspace.commit.String() + "\n")
	status, err := threadWorktreeStatus(self.ctx, view, self.scan.Git)
	if err != nil {
		return nil, nil, err
	}
	done = true
	return status, view, nil
}

// The index git would keep for a workspace: each file of its change's tree, with the stat values it has now where they
// are the ones jj recorded, so only a file touched since is read. A path jj has no record of is one its sparse patterns
// leave out.
func (self *threadScan) jjIndex(files *threadGitFileSystem, tree EvsGitOid, recorded map[string]*threadJjFile) (*GitIndex, error) {
	tracked, err := (&GitWorktree{objects: self.objects, settings: self.scan.Git}).treeFiles(self.ctx, tree)
	if err != nil {
		return nil, err
	}
	index := &GitIndex{}
	for _, file := range tracked {
		entry := &GitIndexEntry{Path: file.path, Mode: file.mode, Oid: file.oid}
		held := recorded[file.path]
		if held == nil {
			entry.Unwritten = true
		} else if info, err := files.Lstat(file.path); err == nil && info.ModTime().UnixMilli() == held.mtimeMillis && uint64(info.Size()) == held.size {
			entry.Stat = gitStatDataOf(info)
		}
		index.Entries = append(index.Entries, entry)
	}
	return index, nil
}

// A jj workspace as git's readers see one: its change in HEAD's place, and an index made from its tree.
type threadJjFileSystem struct {
	*threadGitFileSystem
	head  []byte
	index []byte
	// jj's record of the workspace's files, whose time is the index's
	recordInfo fs.FileInfo
}

// Opens name, HEAD and the index from memory.
func (self *threadJjFileSystem) Open(name string) (io.ReadCloser, error) {
	switch name {
	case gitHeadName:
		return io.NopCloser(bytes.NewReader(self.head)), nil
	case gitIndexName:
		return io.NopCloser(bytes.NewReader(self.index)), nil
	}
	return self.threadGitFileSystem.Open(name)
}

// Stats name, the index as of jj's record.
func (self *threadJjFileSystem) Lstat(name string) (fs.FileInfo, error) {
	if name == gitIndexName {
		return self.recordInfo, nil
	}
	return self.threadGitFileSystem.Lstat(name)
}

// Lists a directory without what jj keeps in every workspace, which it never records in a change either.
func (self *threadJjFileSystem) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := self.threadGitFileSystem.ReadDir(name)
	return slices.DeleteFunc(entries, func(entry fs.DirEntry) bool {
		return entry.Name() == threadJjName
	}), err
}

// jj's part of a scan: its findings, the changes open by id, and each workspace's folder with whether jj has recorded all
// its files.
type threadJjFindings struct {
	findings   []*Thread
	changes    map[string]bool
	workspaces map[string]bool
}

// Adds jj's findings to result. A state that does not read leaves a colocated repository to git's own files, beside a
// finding that says so, and fails the scan of any other with ErrThreadJjFormat.
func (self *threadScan) addJj(result *ThreadScanResult, repository string, remoteTips []EvsGitOid, defaultTips []EvsGitOid, hasRemote bool) error {
	held := remoteTips
	if !hasRemote {
		held = defaultTips
	}
	found, err := self.jjFindings(repository, held, hasRemote)
	switch {
	case self.ctx.Err() != nil:
		return self.ctx.Err()
	case err != nil && self.jj.colocated():
		self.jj = nil
		result.Findings = append(result.Findings, threadJjUnreadable(repository, repository, self.settings))
		return nil
	case err != nil:
		return fmt.Errorf("%w: %w", ErrThreadJjFormat, err)
	}
	result.Findings = append(result.Findings, found.findings...)
	result.Changes = found.changes
	maps.Copy(result.Worktrees, found.workspaces)
	return nil
}

// Takes in the changes ur jj's state names, where the repository has one: see the file header. An error is a state that
// does not read.
func (self *threadScan) openUrJj(repository string) error {
	store := &jjStore{fileSystem: self.fileSystem, refs: self.refs, settings: self.scan.Git}
	newest, err := store.newest()
	if err != nil || newest == nil {
		return err
	}
	view, err := newest.view()
	if err != nil {
		return err
	}
	jj := self.jj
	if jj == nil {
		jj = &threadJj{mainPath: repository, gitPath: filepath.Join(repository, ".git"), view: newThreadJjView(0), bundled: true}
	}
	for _, oid := range slices.SortedFunc(maps.Keys(view.heads), func(a EvsGitOid, b EvsGitOid) int { return bytes.Compare(a[:], b[:]) }) {
		if !jjIsRoot(oid) {
			jj.view.heads = append(jj.view.heads, oid)
		}
	}
	self.jj = jj
	return nil
}

// The findings of the scan's jj repository.
func (self *threadScan) jjFindings(repository string, held []EvsGitOid, hasRemote bool) (*threadJjFindings, error) {
	rows, err := self.jjChanges(held)
	if err != nil {
		return nil, err
	}
	found := &threadJjFindings{workspaces: map[string]bool{}}
	found.findings, found.changes = self.jjChangeFindings(repository, rows, hasRemote)
	for _, workspace := range self.jj.workspaces {
		finding := self.jjFilesFinding(repository, workspace)
		if err := self.ctx.Err(); err != nil {
			return nil, err
		}
		found.workspaces[workspace.path] = finding == nil
		if finding != nil {
			found.findings = append(found.findings, finding)
		}
	}
	return found, nil
}
