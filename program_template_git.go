//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A template's repository, read and written through the bundled git over EVS (DESIGN-COMPUTE §41.6). The fetch leaves
// every file on EVS until it is asked for, and all of it stays in memory: nothing of the repository reaches this
// device's disk. A copy is kept while it is used, since an offer is asked for again around every step, and each time it
// fetches only what is new.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
)

const (
	// what one repository may hold in memory, its history's trees and commits and the files that were read
	templateGitByteCount = 512 << 20
	// what a tree's files may hold together, and how many there may be
	templateTreeByteCount = 256 << 20
	templateTreeFileCount = 50_000
)

// One file of a tree. A link's text is where it points.
type templateGitFile struct {
	oid  EvsGitOid
	mode uint32
}

// A tree at one commit. Links are held apart: a check gets them, but nobody can edit through one.
type templateGitTree struct {
	commit EvsGitOid
	files  map[string]templateGitFile
	links  map[string]templateGitFile
}

// One repository's copy. The lock is held for a whole read or write.
type templateGit struct {
	lock   sync.Mutex
	evs    *EvsClient
	repoId Id
	git    *GitRepository
	tree   *templateGitTree
}

// The repository a person names, by its id as every list shows it. Another spelling would be another repository to the
// approvals, so there is one.
func templateRepositoryId(repository string) (Id, error) {
	id, err := ParseId(repository)
	if err != nil || id == (Id{}) || id.String() != repository {
		return Id{}, ErrProgramTemplateUnavailable
	}
	return id, nil
}

// Opens the copy at its first use.
func (self *templateGit) openWithLock(ctx context.Context) error {
	if self.git != nil {
		return nil
	}
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{Clock: self.evs.clock, CapByteCount: templateGitByteCount})
	fileSystem, err := newGitMemoryWorkspace(workspace, "repo")
	if err != nil {
		return err
	}
	url := (&GitRemoteUrl{Network: self.evs.args.NetworkId.String(), RepoId: self.repoId}).String()
	repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Remote: url, Branch: string(EvsMainRefName)})
	if err != nil {
		return err
	}
	repository.state.Lazy = true
	// No agent on this device reads what is fetched. The enclave's own run counts everything it reads there as untrusted.
	trust := func(ctx context.Context, signerSidecarId Id, provenance *EvsPushProvenance) bool { return true }
	if err := repository.Connect(&GitEvsArgs{Evs: self.evs, Trust: trust}); err != nil {
		return err
	}
	self.git = repository
	return nil
}

// A branch's tip now, nil for a branch that doesn't stand.
func (self *templateGit) tipWithLock(ctx context.Context, branch string) (*EvsGitOid, error) {
	if err := self.openWithLock(ctx); err != nil {
		return nil, err
	}
	fetched, err := self.git.Fetch(ctx, []string{branch})
	if err != nil {
		return nil, err
	}
	if len(fetched.Refs) != 1 || len(fetched.Refs[0].Refused) != 0 {
		return nil, ErrProgramTemplateUnavailable
	}
	if fetched.Refs[0].Missing {
		return nil, nil
	}
	return fetched.Refs[0].Tip, nil
}

// The main branch's tree now.
func (self *templateGit) head(ctx context.Context) (*templateGitTree, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.headWithLock(ctx)
}

// The tree of the main branch's newest commit.
func (self *templateGit) headWithLock(ctx context.Context) (*templateGitTree, error) {
	tip, err := self.tipWithLock(ctx, string(EvsMainRefName))
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	if self.tree != nil && self.tree.commit == *tip {
		return self.tree, nil
	}
	tree, err := self.readTree(ctx, *tip)
	if err != nil {
		return nil, err
	}
	self.tree = tree
	return tree, nil
}

// Every file of a commit by its path. A name that a check's folder couldn't hold as it is refuses the repository, as
// do too many files or folders, and another repository inside it (a submodule) is left out.
func (self *templateGit) readTree(ctx context.Context, commit EvsGitOid) (*templateGitTree, error) {
	view, err := self.git.objects.ReadCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	tree := &templateGitTree{commit: commit, files: map[string]templateGitFile{}, links: map[string]templateGitFile{}}
	settings := DefaultEvsGitTreeSettings()
	settings.DepthCount, settings.FolderCount = 64, templateTreeFileCount
	tally := &evsGitTreeTally{settings: settings, refusal: ErrProgramTemplateUnavailable}
	read := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return self.git.objects.ReadTree(ctx, oid) }
	var walk func(oid EvsGitOid, directory string) error
	walk = func(oid EvsGitOid, directory string) error {
		sides, err := tally.openTrees(len(directory), read, &oid)
		if err != nil {
			return err
		}
		defer tally.leave()
		entries := sides[0]
		if len(tree.files)+len(tree.links)+len(entries) > templateTreeFileCount {
			return fmt.Errorf("%w: the repository has too many files", ErrProgramTemplateUnavailable)
		}
		for _, entry := range entries {
			name := path.Join(directory, string(entry.Name))
			if !templatePath(name) {
				return fmt.Errorf("%w: a file's name can't be used", ErrProgramTemplateUnavailable)
			}
			switch entry.CanonMode {
			case EvsGitModeDirectory:
				if err := walk(entry.Oid, name); err != nil {
					return err
				}
			case EvsGitModeSymlink:
				tree.links[name] = templateGitFile{oid: entry.Oid, mode: entry.CanonMode}
			case EvsGitModeGitlink:
			default:
				tree.files[name] = templateGitFile{oid: entry.Oid, mode: entry.CanonMode}
			}
		}
		return nil
	}
	if err := walk(view.TreeOid, ""); err != nil {
		return nil, err
	}
	if len(tree.files) == 0 {
		return nil, ErrProgramTemplateUnavailable
	}
	return tree, nil
}

// The files' text by path, those that wanted answers, nil for every one.
func (self *templateGit) texts(ctx context.Context, files map[string]templateGitFile, wanted func(name string) bool) (map[string]string, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.textsWithLock(ctx, files, wanted)
}

// The text of each file that is wanted, by its path; of every file where wanted is nil. An error above the tree's
// limit.
func (self *templateGit) textsWithLock(ctx context.Context, files map[string]templateGitFile, wanted func(name string) bool) (map[string]string, error) {
	names, oids := []string{}, []EvsGitOid{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if wanted == nil || wanted(name) {
			names, oids = append(names, name), append(oids, files[name].oid)
		}
	}
	if err := self.git.objects.FetchPromised(ctx, oids); err != nil {
		return nil, err
	}
	texts, byteCount := map[string]string{}, 0
	for i, name := range names {
		kind, content, err := self.git.objects.ReadGitObject(ctx, oids[i])
		if err != nil {
			return nil, err
		}
		if byteCount += len(content); kind != "blob" || byteCount > templateTreeByteCount {
			return nil, fmt.Errorf("%w: the repository's files are too large", ErrProgramTemplateUnavailable)
		}
		texts[name] = string(content)
	}
	return texts, nil
}

// What a commit changes: each path's new text, nil where it goes.
type templateGitChange struct {
	branch  string
	files   map[string]*string
	message string
	author  string
	agentId *Id
}

// One commit on base, pushed as a new branch. The room's identity signs the push, and it counts as an untrusted run's.
// A branch that stands already is left as it is and refused.
func (self *templateGit) push(ctx context.Context, base EvsGitOid, change *templateGitChange) (EvsGitOid, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	tip, err := self.tipWithLock(ctx, change.branch)
	if err != nil {
		return EvsGitOid{}, err
	}
	if tip != nil {
		return EvsGitOid{}, ErrProgramVersionConflict
	}
	identity := self.evs.args.Identity()
	if identity == nil {
		return EvsGitOid{}, ErrProgramTemplateUnavailable
	}
	view, err := self.git.objects.ReadCommit(ctx, base)
	if err != nil {
		return EvsGitOid{}, err
	}
	next := view.TreeOid
	for _, name := range slices.Sorted(maps.Keys(change.files)) {
		if !templatePath(name) {
			return EvsGitOid{}, ErrProgramInvalid
		}
		names, err := evsPathNames(name)
		if err != nil {
			return EvsGitOid{}, err
		}
		write := &EvsWriteAtTipArgs{Path: name, Remove: change.files[name] == nil}
		if text := change.files[name]; text != nil {
			write.Content = strings.NewReader(*text)
		}
		if next, err = gitTreeWithPath(ctx, self.git.objects, next, names, write); err != nil {
			return EvsGitOid{}, err
		}
	}
	if next == view.TreeOid {
		return EvsGitOid{}, ErrEvsGitWriteUnchanged
	}
	ident, err := (&EvsGitIdent{
		Name: []byte(change.author), Email: []byte(SidecarCommitterEmail(identity.ClientId)),
		TimeSeconds: self.evs.clock.Now().Unix(), TimeZone: "+0000",
	}).Encode()
	if err != nil {
		return EvsGitOid{}, err
	}
	commit, err := self.git.objects.WriteCommit(&EvsGitCommit{
		TreeOid: next, ParentOids: []EvsGitOid{base}, Author: ident, Committer: ident, Message: []byte(change.message + "\n"),
	})
	if err != nil {
		return EvsGitOid{}, err
	}
	if err := self.git.refs.Update(GitBranchPrefix+change.branch, commit, nil); err != nil {
		return EvsGitOid{}, err
	}
	if _, err := self.git.push(ctx, &GitPushArgs{Branch: change.branch, RemoteBranch: change.branch, RunTainted: true, AgentId: change.agentId}, false); err != nil {
		// this copy holds a branch that may not stand: the next use starts anew
		self.git, self.tree = nil, nil
		return EvsGitOid{}, err
	}
	return commit, nil
}

// A small file on one of the template's own branches with who signed it, "" and no error where it doesn't stand.
func templateBranchFile(ctx context.Context, repo *EvsRepo, branch string, name string, limit int64) (string, Id, error) {
	content := &bytes.Buffer{}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{RefName: []byte(branch), Path: name, Fresh: true, MaxByteCount: limit}, content)
	if errors.Is(err, ErrEvsPathAbsent) {
		return "", Id{}, nil
	}
	if err != nil {
		return "", Id{}, err
	}
	if info == nil || info.Held || int64(content.Len()) > limit {
		return "", Id{}, ErrProgramTemplateUnavailable
	}
	return content.String(), info.SignerSidecarId, nil
}

// Writes such a file once. One that stands with the same text is the earlier write of the same act.
func writeTemplateBranchFile(ctx context.Context, repo *EvsRepo, branch string, name string, text string, author string) error {
	_, err := repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{
		RefName: []byte(branch), Path: name, Content: strings.NewReader(text), Message: "Record " + path.Base(name), AgentLabel: author, Tainted: true,
	})
	if err == nil {
		return nil
	}
	held, signerId, readErr := templateBranchFile(ctx, repo, branch, name, int64(len(text)))
	identity := repo.client.args.Identity()
	if readErr == nil && held == text && identity != nil && signerId == identity.SidecarId {
		return nil
	}
	return cmp.Or(err, readErr)
}

// A branch's one newest commit, nil where the branch doesn't stand or its commit isn't one that git writes.
func (self *templateGit) commitAt(ctx context.Context, branch string) (*EvsGitCommit, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	tip, err := self.tipWithLock(ctx, branch)
	if err != nil || tip == nil {
		return nil, err
	}
	view, err := self.git.objects.ReadCommit(ctx, *tip)
	if err != nil {
		return nil, err
	}
	return view.Commit, nil
}

// The names of a branch's files that start with prefix, sorted, none for a branch that doesn't stand.
func (self *templateGit) branchFiles(ctx context.Context, branch string, prefix string) ([]string, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	tip, err := self.tipWithLock(ctx, branch)
	if err != nil || tip == nil {
		return nil, err
	}
	tree, err := self.readTree(ctx, *tip)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Sorted(maps.Keys(tree.files)), func(name string) bool { return !strings.HasPrefix(name, prefix) }), nil
}
