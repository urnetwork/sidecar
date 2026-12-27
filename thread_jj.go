//go:build !ios_extension && !sidecar_http

// jj's own state, read for the scan (DESIGN-THIRD-PASS.md 52.5; DESIGN-COMPUTE §36.7): what a repository made by stock
// jj holds that git's refs don't name. It is read from jj's files, read-only, and jj is never run:
//
//	.jj                     a directory marks a workspace
//	.jj/repo                the repository every workspace of it shares: a directory in its main workspace, and in the
//	                        others a file naming that directory
//	repo/store              the commits: `type` git, and git_target naming the git directory that holds them
//	repo/op_heads/heads     the operation log's newest operations by id, more than one after commands ran at once
//	repo/op_store           each operation, naming its view, and each view: the visible heads, each workspace's change,
//	                        the local bookmarks and every remote's
//	repo/workspace_store    where each workspace's folder is
//	.jj/working_copy        a workspace's own name, and each file as jj last recorded it, by size and time
//
// The formats are protobuf messages whose fields jj has kept through the releases sidecartest's JjReleases names. The
// readers here take the fields they need and pass over the rest, so a release that adds one still reads. What a newer
// one moves or renames is ErrThreadJjFormat, which the scan shows as a repository it can't check.
//
// The files are whoever made the repository's, so they are read as hostile: each is a regular file read up to
// JjFileByteCount, inside an os.Root, so no link leaves the folder it is in, and what its lists may name is counted. The
// two names that may lead elsewhere are held to a rule each: another workspace is read only where it and the repository
// name each other, and a git directory only inside the main workspace. A repository over a git directory kept elsewhere
// (jj git init --git-repo), or one whose workspace also holds a git repository of its own, is ErrThreadJjFormat.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

// A jj repository whose state this version does not read.
var ErrThreadJjFormat = errors.New("a jj repository this version can't check")

// What marks a jj workspace, and the names jj gives the stores this reads.
const (
	threadJjName              = ".jj"
	threadJjStoreType         = "git"
	threadJjOperationsType    = "simple_op_store"
	threadJjOperationHeadType = "simple_op_heads_store"
	threadJjWorkspacesType    = "simple_workspace_store"
	threadJjWorkingCopyType   = "local"
	// jj's name for the git repository itself among the remotes, whose bookmarks are local
	threadJjGitRemote = "git"
	// an operation's or a view's id, a BLAKE2b-512
	threadJjOperationIdByteCount = 64
	// a change id, and the header git keeps it in
	threadJjChangeIdByteCount  = 16
	threadJjChangeIdHeader     = "change-id "
	threadJjChangeIdShortCount = 8
	// the kinds jj records a file as that git's tree names otherwise
	threadJjFileGitSubmodule = 4
)

// A jj repository as one of its workspaces leads to it.
type threadJj struct {
	// The main workspace's folder, as threads name the repository.
	mainPath string
	// The git directory that holds its commits, inside mainPath.
	gitPath string
	view    *threadJjView
	// Its workspaces whose folders stand, the main one first.
	workspaces []*threadJjWorkspace
	// The state is ur jj's beside git (jj_operation.go), whose worktrees git's own findings tell of.
	bundled bool
}

// The command that works on it, for what a finding says to do next.
func (self *threadJj) command() string {
	if self.bundled {
		return "ur jj"
	}
	return "jj"
}

// One workspace of a jj repository.
type threadJjWorkspace struct {
	name string
	path string
	// its change, nil where the view names none
	commit *EvsGitOid
}

// The operation log's newest view, or the union of several where commands ran at once. One of several may name a commit
// another did, so its lists may repeat one.
type threadJjView struct {
	heads         []EvsGitOid
	workingCopies map[string]EvsGitOid
	// Each local bookmark's commits, different ones where it is conflicted.
	bookmarks map[string][]EvsGitOid
	// The bookmarks and tags of every remote.
	remotes []GitRef
	tags    []EvsGitOid
	// The bytes the remotes' bookmarks may still take, each counted as git's packed-refs would write it. A view names a
	// remote or a bookmark once for many refs, so the file's own bound is not theirs.
	refByteCount int64
}

// A view of nothing, whose remotes' bookmarks may take refByteCount.
func newThreadJjView(refByteCount int64) *threadJjView {
	return &threadJjView{workingCopies: map[string]EvsGitOid{}, bookmarks: map[string][]EvsGitOid{}, refByteCount: refByteCount}
}

// Whether the main workspace's `.git` holds the commits, so git's own commands work there.
func (self *threadJj) colocated() bool {
	return self.gitPath == filepath.Join(self.mainPath, ".git")
}

// Whether one of its workspaces is the folder at path, however path spells it.
func (self *threadJj) names(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(self.workspaces, func(workspace *threadJjWorkspace) bool {
		held, err := os.Stat(workspace.path)
		return err == nil && os.SameFile(info, held)
	})
}

// The workspace whose folder is path, nil for none.
func (self *threadJj) workspaceAt(path string) *threadJjWorkspace {
	for _, workspace := range self.workspaces {
		if workspace.path == path {
			return workspace
		}
	}
	return nil
}

// Whether folder holds a repository the scan reads, git's or jj's.
func threadHoldsRepository(folder string) (bool, error) {
	for _, name := range []string{".git", threadJjName} {
		_, err := os.Lstat(filepath.Join(folder, name))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// Reads the jj repository of the workspace at workspacePath: nil where the folder is no jj workspace, and
// ErrThreadJjFormat where its state does not read.
func openThreadJj(workspacePath string, settings *ThreadScanSettings) (*threadJj, error) {
	workspacePath = filepath.Clean(workspacePath)
	if _, err := os.Lstat(filepath.Join(workspacePath, threadJjName)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	refused := func(err error) (*threadJj, error) {
		if errors.Is(err, ErrThreadJjFormat) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrThreadJjFormat, err)
	}
	mainPath, err := threadJjMainPath(workspacePath, settings)
	if err != nil {
		return refused(err)
	}
	main, err := os.OpenRoot(mainPath)
	if err != nil {
		return refused(err)
	}
	defer main.Close()
	reader := &threadJjReader{root: main, settings: settings}
	self := &threadJj{mainPath: mainPath}
	if self.gitPath, err = reader.gitPath(mainPath); err != nil {
		return refused(err)
	}
	if self.view, err = reader.readView(); err != nil {
		return refused(err)
	}
	if self.workspaces, err = reader.readWorkspaces(mainPath, self.view); err != nil {
		return refused(err)
	}
	if !self.names(workspacePath) {
		return refused(fmt.Errorf("%w: a workspace its repository does not name", ErrThreadJjFormat))
	}
	if !self.colocated() {
		if _, err := main.Lstat(".git"); !errors.Is(err, fs.ErrNotExist) {
			return refused(fmt.Errorf("%w: a git repository beside a jj one of its own", ErrThreadJjFormat))
		}
	}
	return self, nil
}

// The folder of the main workspace: the one asked for, or the one its `.jj/repo` file names.
func threadJjMainPath(workspacePath string, settings *ThreadScanSettings) (string, error) {
	workspace, err := threadOpenFolder(workspacePath)
	if err != nil {
		return "", err
	}
	defer workspace.Close()
	if info, err := workspace.Lstat(threadJjName); err != nil || !info.IsDir() {
		return "", errors.Join(fmt.Errorf("%w: .jj is no directory", ErrThreadJjFormat), err)
	}
	info, err := workspace.Lstat(threadJjName + "/repo")
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return workspacePath, nil
	}
	content, err := threadReadSmall(workspace, threadJjName+"/repo", settings.GitDirFileByteCount)
	if err != nil {
		return "", err
	}
	repoPath := threadJjPath(filepath.Join(workspacePath, threadJjName), content)
	if filepath.Base(repoPath) != "repo" || filepath.Base(filepath.Dir(repoPath)) != threadJjName {
		return "", fmt.Errorf("%w: .jj/repo names no repository", ErrThreadJjFormat)
	}
	mainPath := filepath.Dir(filepath.Dir(repoPath))
	info, err = os.Lstat(repoPath)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: .jj/repo names another workspace", ErrThreadJjFormat)
	}
	return mainPath, nil
}

// A path jj wrote, slashes and all, from the directory it is relative to.
func threadJjPath(directory string, content []byte) string {
	named := filepath.FromSlash(strings.TrimSpace(string(content)))
	if !filepath.IsAbs(named) {
		named = filepath.Join(directory, named)
	}
	return filepath.Clean(named)
}

// Reads one repository's files inside its main workspace's folder.
type threadJjReader struct {
	root     *os.Root
	settings *ThreadScanSettings
}

// A file beneath .jj/repo.
func (self *threadJjReader) read(name string, limit int64) ([]byte, error) {
	return threadReadSmall(self.root, threadJjName+"/repo/"+name, limit)
}

// Refuses a store of another kind than the one this reads.
func (self *threadJjReader) checkType(store string, want string) error {
	kind, err := self.read(store+"/type", self.settings.GitDirFileByteCount)
	if err != nil {
		return err
	}
	if string(kind) != want {
		return fmt.Errorf("%w: %s is of another kind", ErrThreadJjFormat, store)
	}
	return nil
}

// The git directory the store names, inside the main workspace.
func (self *threadJjReader) gitPath(mainPath string) (string, error) {
	if err := self.checkType("store", threadJjStoreType); err != nil {
		return "", err
	}
	content, err := self.read("store/git_target", self.settings.GitDirFileByteCount)
	if err != nil {
		return "", err
	}
	gitPath := threadJjPath(filepath.Join(mainPath, threadJjName, "repo", "store"), content)
	inside, err := filepath.Rel(mainPath, gitPath)
	if err != nil || inside == "." || !filepath.IsLocal(inside) {
		return "", fmt.Errorf("%w: its git directory is outside its workspace", ErrThreadJjFormat)
	}
	info, err := self.root.Lstat(filepath.ToSlash(inside))
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: its git directory is no directory", ErrThreadJjFormat)
	}
	return gitPath, nil
}

// The union of the newest operations' views. jj makes one of several at its next command; until then each holds work.
func (self *threadJjReader) readView() (*threadJjView, error) {
	if err := self.checkType("op_store", threadJjOperationsType); err != nil {
		return nil, err
	}
	if err := self.checkType("op_heads", threadJjOperationHeadType); err != nil {
		return nil, err
	}
	const headsName = threadJjName + "/repo/op_heads/heads"
	if info, err := self.root.Lstat(headsName); err != nil || !info.IsDir() {
		return nil, errors.Join(fmt.Errorf("%w: no operations", ErrThreadJjFormat), err)
	}
	directory, err := self.root.Open(headsName)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	// each operation, the store's lock file, and one more to tell that there are more
	names, err := directory.Readdirnames(self.settings.JjHeadCount + 2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		// jj's own reader passes over what is no id too
		return name == "lock"
	})
	if self.settings.JjHeadCount < len(names) {
		return nil, fmt.Errorf("%w: more than %d operations at once", ErrThreadJjFormat, self.settings.JjHeadCount)
	}
	slices.Sort(names)
	view := newThreadJjView(self.settings.Git.PackedRefsByteCount)
	operationCount := 0
	for _, name := range names {
		if _, ok := threadJjOperationId(name); !ok {
			continue
		}
		operationCount += 1
		content, err := self.read("op_store/operations/"+name, self.settings.JjFileByteCount)
		if err != nil {
			return nil, err
		}
		viewId, err := threadJjOperationView(content)
		if err != nil {
			return nil, err
		}
		if slices.Max(viewId) == 0 {
			// the root operation's, which holds nothing
			continue
		}
		if content, err = self.read("op_store/views/"+hex.EncodeToString(viewId), self.settings.JjFileByteCount); err != nil {
			return nil, err
		}
		if err := view.add(content); err != nil {
			return nil, err
		}
	}
	if operationCount == 0 {
		return nil, fmt.Errorf("%w: no operation", ErrThreadJjFormat)
	}
	return view, nil
}

// An operation's or a view's id by its file's name.
func threadJjOperationId(name string) ([]byte, bool) {
	id, err := hex.DecodeString(name)
	return id, err == nil && len(id) == threadJjOperationIdByteCount && hex.EncodeToString(id) == name
}

// The repository's workspaces whose folders stand and lead back to it, the main one first. One whose folder is gone,
// or that another repository now holds, is passed over: its change is still among the visible ones.
func (self *threadJjReader) readWorkspaces(mainPath string, view *threadJjView) ([]*threadJjWorkspace, error) {
	paths := map[string]string{}
	content, err := self.read("workspace_store/index", self.settings.JjFileByteCount)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// a repository from before jj kept them, whose main workspace names itself
	case err != nil:
		return nil, err
	default:
		if err := self.checkType("workspace_store", threadJjWorkspacesType); err != nil {
			return nil, err
		}
		if paths, err = threadJjWorkspacePaths(content); err != nil {
			return nil, err
		}
	}
	name, err := threadJjWorkspaceName(self.root, self.settings)
	if err != nil {
		return nil, err
	}
	workspace := func(name string, path string) *threadJjWorkspace {
		workspace := &threadJjWorkspace{name: name, path: path}
		if commit, held := view.workingCopies[name]; held {
			workspace.commit = &commit
		}
		return workspace
	}
	if self.settings.WorktreeCount < len(paths) {
		return nil, fmt.Errorf("%w: more than %d workspaces", ErrThreadJjFormat, self.settings.WorktreeCount)
	}
	workspaces := []*threadJjWorkspace{workspace(name, mainPath)}
	repoPath := filepath.Join(mainPath, threadJjName, "repo")
	repoInfo, err := os.Lstat(repoPath)
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		path := threadJjPath(repoPath, []byte(paths[name]))
		if path == mainPath {
			continue
		}
		main, err := threadJjMainPath(path, self.settings)
		if err != nil {
			continue
		}
		if info, err := os.Lstat(filepath.Join(main, threadJjName, "repo")); err != nil || !os.SameFile(info, repoInfo) || main == path {
			continue
		}
		workspaces = append(workspaces, workspace(name, path))
	}
	return workspaces, nil
}

// The name a workspace goes by in the view, from the checkout record beneath its folder.
func threadJjWorkspaceName(root *os.Root, settings *ThreadScanSettings) (string, error) {
	kind, err := threadReadSmall(root, threadJjName+"/working_copy/type", settings.GitDirFileByteCount)
	if err != nil {
		return "", err
	}
	if string(kind) != threadJjWorkingCopyType {
		return "", fmt.Errorf("%w: a working copy of another kind", ErrThreadJjFormat)
	}
	content, err := threadReadSmall(root, threadJjName+"/working_copy/checkout", settings.GitDirFileByteCount)
	if err != nil {
		return "", err
	}
	name := ""
	err = threadJjFields(content, func(number protowire.Number, value []byte) error {
		if number == 3 {
			name = string(value)
		}
		return nil
	})
	if err != nil || name == "" {
		return "", errors.Join(fmt.Errorf("%w: a working copy with no name", ErrThreadJjFormat), err)
	}
	return name, nil
}

// Calls visit with each field of a protobuf message: a length-delimited one's bytes, any other's as encoded.
func threadJjFields(content []byte, visit func(number protowire.Number, value []byte) error) error {
	for 0 < len(content) {
		number, wire, tagByteCount := protowire.ConsumeTag(content)
		if tagByteCount < 0 {
			return fmt.Errorf("%w: %w", ErrThreadJjFormat, protowire.ParseError(tagByteCount))
		}
		content = content[tagByteCount:]
		valueByteCount := protowire.ConsumeFieldValue(number, wire, content)
		if valueByteCount < 0 {
			return fmt.Errorf("%w: %w", ErrThreadJjFormat, protowire.ParseError(valueByteCount))
		}
		value := content[:valueByteCount]
		if wire == protowire.BytesType {
			value, _ = protowire.ConsumeBytes(value)
		}
		if err := visit(number, value); err != nil {
			return err
		}
		content = content[valueByteCount:]
	}
	return nil
}

// The view an operation names.
func threadJjOperationView(content []byte) ([]byte, error) {
	viewId := []byte(nil)
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		if number == 1 {
			viewId = value
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(viewId) != threadJjOperationIdByteCount {
		return nil, fmt.Errorf("%w: an operation that names no view", ErrThreadJjFormat)
	}
	return viewId, nil
}

// A commit's id as jj writes it, false for the root commit, which git has none for.
func threadJjCommit(value []byte) (EvsGitOid, bool, error) {
	if len(value) != len(EvsGitOid{}) {
		return EvsGitOid{}, false, fmt.Errorf("%w: a commit id of %d bytes", ErrThreadJjFormat, len(value))
	}
	oid := EvsGitOid(value)
	return oid, oid != EvsGitOid{}, nil
}

// Adds one view's fields.
func (self *threadJjView) add(content []byte) error {
	headCount := 0
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		switch number {
		case 1:
			// a visible head
			headCount += 1
			oid, named, err := threadJjCommit(value)
			if err == nil && named {
				self.heads = append(self.heads, oid)
			}
			return err
		case 5:
			return self.addBookmark(value)
		case 8:
			return self.addWorkingCopy(value)
		case 11:
			return self.addRemote(value)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if headCount == 0 {
		// jj keeps one always, the root commit in an empty repository
		return fmt.Errorf("%w: a view with no head", ErrThreadJjFormat)
	}
	return nil
}

// Adds a workspace's change.
func (self *threadJjView) addWorkingCopy(content []byte) error {
	name, commit := "", []byte(nil)
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		switch number {
		case 1:
			name = string(value)
		case 2:
			commit = value
		}
		return nil
	})
	if err != nil {
		return err
	}
	oid, named, err := threadJjCommit(commit)
	if err == nil && named {
		self.workingCopies[name] = oid
	}
	return err
}

// Adds a local bookmark, with the remotes' bookmarks of its name where a release writes them in it.
func (self *threadJjView) addBookmark(content []byte) error {
	name, targets := "", []EvsGitOid{}
	type remoteBookmark struct {
		remote  string
		targets []EvsGitOid
	}
	remotes := []remoteBookmark{}
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		var err error
		switch number {
		case 1:
			name = string(value)
		case 2:
			targets, err = threadJjTargets(value)
		case 3:
			remote := remoteBookmark{}
			err = threadJjFields(value, func(number protowire.Number, value []byte) error {
				var err error
				switch number {
				case 1:
					remote.remote = string(value)
				case 2:
					remote.targets, err = threadJjTargets(value)
				}
				return err
			})
			remotes = append(remotes, remote)
		}
		return err
	})
	if err != nil {
		return err
	}
	self.bookmarks[name] = append(self.bookmarks[name], targets...)
	for _, remote := range remotes {
		if err := self.addRemoteBookmark(remote.remote, name, remote.targets); err != nil {
			return err
		}
	}
	return nil
}

// Adds a remote's bookmarks and tags.
func (self *threadJjView) addRemote(content []byte) error {
	remote := ""
	type remoteRef struct {
		tag     bool
		name    string
		targets []EvsGitOid
	}
	refs := []remoteRef{}
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		switch number {
		case 1:
			remote = string(value)
		case 2, 3:
			ref := remoteRef{tag: number == 3}
			// the terms of a conflicted ref come by turns, one it points to and one it left
			termCount := 0
			err := threadJjFields(value, func(number protowire.Number, value []byte) error {
				switch number {
				case 1:
					ref.name = string(value)
				case 2:
					termCount += 1
					if termCount%2 == 0 {
						return nil
					}
					targets, err := threadJjTerm(value)
					ref.targets = append(ref.targets, targets...)
					return err
				}
				return nil
			})
			refs = append(refs, ref)
			return err
		}
		return nil
	})
	if err != nil || remote == threadJjGitRemote {
		return err
	}
	for _, ref := range refs {
		if ref.tag {
			self.tags = append(self.tags, ref.targets...)
		} else if err := self.addRemoteBookmark(remote, ref.name, ref.targets); err != nil {
			return err
		}
	}
	return nil
}

// Keeps a remote's bookmark as git's ref for it. A name no git ref could have is passed over, so what it holds is
// listed rather than missed.
func (self *threadJjView) addRemoteBookmark(remote string, name string, targets []EvsGitOid) error {
	if remote == threadJjGitRemote || len(targets) == 0 {
		return nil
	}
	const prefix = "refs/remotes/"
	// a packed-refs line: the id, a space, the name and a newline
	self.refByteCount -= int64(len(targets)) * int64(2*len(EvsGitOid{})+len(" "+prefix+"/"+"\n")+len(remote)+len(name))
	if self.refByteCount < 0 {
		return fmt.Errorf("%w: more remote bookmarks than git's packed-refs may hold", ErrThreadJjFormat)
	}
	refName := prefix + remote + "/" + name
	if GitCheckRefName(refName) != nil {
		return nil
	}
	for _, oid := range targets {
		self.remotes = append(self.remotes, GitRef{Name: refName, Oid: oid})
	}
	return nil
}

// The commits a RefTarget points to: one, or each side of a conflict.
func threadJjTargets(content []byte) ([]EvsGitOid, error) {
	targets := []EvsGitOid{}
	add := func(value []byte) error {
		oid, named, err := threadJjCommit(value)
		if err == nil && named {
			targets = append(targets, oid)
		}
		return err
	}
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		switch number {
		case 1:
			return add(value)
		case 2:
			// the sides as bare ids, as releases before the terms wrote them
			return threadJjFields(value, func(number protowire.Number, value []byte) error {
				if number != 2 {
					return nil
				}
				return add(value)
			})
		case 3:
			return threadJjFields(value, func(number protowire.Number, value []byte) error {
				if number != 2 {
					return nil
				}
				terms, err := threadJjTerm(value)
				targets = append(targets, terms...)
				return err
			})
		}
		return nil
	})
	return targets, err
}

// The commit one term names, none for a side that deleted the ref.
func threadJjTerm(content []byte) ([]EvsGitOid, error) {
	targets := []EvsGitOid{}
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		if number != 1 {
			return nil
		}
		oid, named, err := threadJjCommit(value)
		if err == nil && named {
			targets = append(targets, oid)
		}
		return err
	})
	return targets, err
}

// Each workspace's folder by its name, as the repository's record of them has it.
func threadJjWorkspacePaths(content []byte) (map[string]string, error) {
	paths := map[string]string{}
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		if number != 1 {
			return nil
		}
		name, path := "", ""
		err := threadJjFields(value, func(number protowire.Number, value []byte) error {
			switch number {
			case 1:
				name = string(value)
			case 2:
				path = string(value)
			}
			return nil
		})
		if err == nil && (name == "" || path == "") {
			err = fmt.Errorf("%w: a workspace with no name or no folder", ErrThreadJjFormat)
		}
		paths[name] = path
		return err
	})
	return paths, err
}

// One file as jj last recorded it.
type threadJjFile struct {
	mtimeMillis int64
	size        uint64
	kind        uint64
}

// The files of a workspace's record, by path. A record that holds a conflict has no one tree to compare with, and
// answers nil.
func threadJjRecordedFiles(content []byte) (map[string]*threadJjFile, error) {
	files := map[string]*threadJjFile{}
	treeCount := 0
	err := threadJjFields(content, func(number protowire.Number, value []byte) error {
		switch number {
		case 5:
			treeCount += 1
		case 2:
			path, file := "", &threadJjFile{}
			err := threadJjFields(value, func(number protowire.Number, value []byte) error {
				switch number {
				case 1:
					path = string(value)
				case 2:
					return threadJjFields(value, func(number protowire.Number, value []byte) error {
						varint, _ := protowire.ConsumeVarint(value)
						switch number {
						case 1:
							file.mtimeMillis = int64(varint)
						case 2:
							file.size = varint
						case 3:
							file.kind = varint
						}
						return nil
					})
				}
				return nil
			})
			files[path] = file
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if 1 < treeCount {
		return nil, nil
	}
	return files, nil
}

// A commit's change id in the letters jj writes ids with, k to z, from its header, or as jj derives one for a commit
// that has none; and the first line of its description.
func threadJjChange(oid EvsGitOid, content []byte) (string, string) {
	header, message, _ := strings.Cut(string(content), "\n\n")
	summary, _, _ := strings.Cut(strings.TrimLeft(message, "\n"), "\n")
	for _, line := range strings.Split(header, "\n") {
		id, found := strings.CutPrefix(line, threadJjChangeIdHeader)
		if found && len(id) == 2*threadJjChangeIdByteCount && strings.Trim(id, "klmnopqrstuvwxyz") == "" {
			return id, summary
		}
	}
	// the last bytes of the commit's id, each bit in reverse order
	id := make([]byte, 0, 2*threadJjChangeIdByteCount)
	for at := len(oid) - 1; len(oid)-threadJjChangeIdByteCount <= at; at-- {
		reversed := byte(0)
		for bit := range 8 {
			reversed |= (oid[at] >> bit & 1) << (7 - bit)
		}
		id = append(id, 'z'-reversed>>4, 'z'-reversed&0xf)
	}
	return string(id), summary
}
