//go:build !ios_extension && !sidecar_http

// One ur jj command at work on one repository (DESIGN-THIRD-PASS.md 52.4), from the state it finds to the one it leaves:
//
//	begin    takes the lock and what git did since, a branch that moved or a HEAD on another commit, then the files as
//	         they stand into the workspace's change. That is an operation of its own, so undoing the command after it
//	         keeps them
//	rewrite  a changed commit is a new one with the same change id. Every visible commit after it is written again on top,
//	         its own change applied to what its parents hold now, and what named the old ones names the new: bookmarks,
//	         workspaces and heads. Nothing trunk(), a tag or an untracked bookmark of origin holds is rewritten
//	finish   records the operation, writes the files of the change the workspace is on, and leaves git what stock jj
//	         does: a branch for each bookmark, HEAD on the change's first parent, and that parent's files as the index.
//	         A file in no change that would be written over stops the command before anything moved
//
// A change another workspace rewrote, or an undo moved, meets this workspace's files at its next command: what was
// written since goes on top of it.
//
// A jjCommand is one command's: not safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

const (
	// The branches as git was last left with, which tells what git moved since.
	jjGitRefsName = jjDirectory + "/git-refs"
	// What HEAD names while the change has no parent git knows, as stock jj leaves it.
	jjUnbornHead = "refs/jj/root"
)

// One command: see the file header.
type jjCommand struct {
	args       *GitRunArgs
	parsed     *JjParsedArgs
	settings   *GitSettings
	out        *gitRunOutput
	repository *GitRepository
	trees      *jjTrees
	store      *jjStore
	files      *jjFiles
	source     *gitPushSource
	random     io.Reader

	// The workspace the command runs in, and who writes: git idents, and the author's address.
	name      string
	author    []byte
	committer []byte
	address   []byte

	newest *jjOperation
	view   *jjView
	// What a command that fails leaves.
	before *jjView
	// Origin's branches as last fetched.
	remotes  map[string]EvsGitOid
	snapshot *jjSnapshot
	commits  map[EvsGitOid]*jjCommit

	// What this command put in a commit's place: its next version, or its parents where it was abandoned.
	replaced  map[EvsGitOid][]EvsGitOid
	abandoned map[EvsGitOid]bool
	made      []EvsGitOid
	// The older versions of each commit it made.
	former map[string][]string
	// The operation an undo goes back to.
	undone string
	// Bookmarks of abandoned commits move to their parents, else they go.
	keepBookmarks    bool
	deletedBookmarks []string
}

// The command over repository, which the caller opened.
func newJjCommand(args *GitRunArgs, parsed *JjParsedArgs, settings *GitSettings, repository *GitRepository, out *gitRunOutput) (*jjCommand, error) {
	random := rand.Reader
	redactor, err := NewRedactor(random)
	if err != nil {
		return nil, err
	}
	committer, err := repository.committerOf(args.Committer)
	if err != nil {
		return nil, err
	}
	seconds := clockOrReal(settings.Clock).Now().Unix()
	self := &jjCommand{
		args: args, parsed: parsed, settings: settings, out: out, repository: repository, random: random,
		trees:   &jjTrees{objects: repository.objects, settings: settings},
		store:   &jjStore{fileSystem: repository.fileSystem, refs: repository.refs, settings: settings},
		source:  newGitPushSource(repository.objects),
		name:    gitLinkedNameOf(repository.fileSystem),
		commits: map[EvsGitOid]*jjCommit{}, replaced: map[EvsGitOid][]EvsGitOid{}, abandoned: map[EvsGitOid]bool{}, former: map[string][]string{},
	}
	switch self.name {
	case "":
		self.name = jjDefaultWorkspace
	case jjDefaultWorkspace:
		return nil, errJjDefaultTaken
	}
	self.files = newJjFiles(repository, self.trees, self.name, redactor.Scan)
	if self.committer, err = committer.ident(seconds); err != nil {
		return nil, err
	}
	if self.author, err = repository.authorIdent(committer, self.committer, seconds); err != nil {
		return nil, err
	}
	ident, err := EvsGitIdentDecode(self.author)
	if err != nil {
		return nil, err
	}
	self.address = slices.Concat([]byte("<"), ident.Email, []byte(">"))
	return self, nil
}

// The commit at oid.
func (self *jjCommand) commit(ctx context.Context, oid EvsGitOid) (*jjCommit, error) {
	if jjIsRoot(oid) {
		return jjRootCommit(), nil
	}
	if commit := self.commits[oid]; commit != nil {
		return commit, nil
	}
	kind, content, err := self.repository.objects.ReadGitObject(ctx, oid)
	if err != nil {
		return nil, err
	}
	if kind != evsGitCommitKind {
		return nil, fmt.Errorf("%w: a %s where a commit was named", ErrEvsGitObjectInvalid, kind)
	}
	commit, err := jjDecodeCommit(oid, content)
	if err != nil {
		return nil, err
	}
	self.commits[oid] = commit
	return commit, nil
}

// The first letters of a commit's id.
func (self *jjCommand) short(oid EvsGitOid) string {
	return oid.String()[:self.settings.Jj.IdLength]
}

// Commits as a conflict's markers call them, one alone with what its description opens with.
func (self *jjCommand) label(commits ...*jjCommit) string {
	names := make([]string, len(commits))
	for i, commit := range commits {
		names[i] = commit.change[:self.settings.Jj.IdLength] + " " + self.short(commit.oid)
		if commit.subject() != "" && len(commits) == 1 {
			names[i] += ` "` + commit.subject() + `"`
		}
	}
	return strings.Join(names, ", ")
}

// The same for the commits at oids.
func (self *jjCommand) labelOf(ctx context.Context, oids []EvsGitOid) (string, error) {
	commits := make([]*jjCommit, len(oids))
	for i, oid := range oids {
		var err error
		if commits[i], err = self.commit(ctx, oid); err != nil {
			return "", err
		}
	}
	return self.label(commits...), nil
}

// The tree a commit on parents starts from: theirs merged, each over what it has in common with those before it.
func (self *jjCommand) baseTree(ctx context.Context, parents []EvsGitOid) (jjTree, error) {
	oids, err := self.mergeTerms(ctx, parents)
	if err != nil {
		return jjTree{}, err
	}
	trees, labels := make([]jjTree, len(oids)), make([]string, len(oids))
	for i, oid := range oids {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return jjTree{}, err
		}
		trees[i], labels[i] = commit.tree, self.label(commit)
	}
	if len(trees) == 1 {
		return trees[0], nil
	}
	return self.trees.merge(ctx, trees, labels)
}

// The commits whose trees that merge is made of, sides at the even places and bases between.
func (self *jjCommand) mergeTerms(ctx context.Context, parents []EvsGitOid) ([]EvsGitOid, error) {
	if len(parents) == 0 {
		return []EvsGitOid{{}}, nil
	}
	terms := []EvsGitOid{parents[0]}
	for i, other := range parents[1:] {
		common := jjCommitSet{}
		for _, before := range parents[:i+1] {
			if jjIsRoot(before) || jjIsRoot(other) {
				continue
			}
			bases, err := gitHistoryBases(ctx, self.source, before, other)
			if err != nil {
				return nil, err
			}
			for _, base := range bases {
				common[base] = true
			}
		}
		heads, err := self.headsOf(ctx, common)
		if err != nil {
			return nil, err
		}
		ordered, err := self.ordered(ctx, heads)
		if err != nil {
			return nil, err
		}
		bases, err := self.mergeTerms(ctx, ordered)
		if err != nil {
			return nil, err
		}
		terms = jjFlatten([][]EvsGitOid{terms, bases, {other}})
	}
	return terms, nil
}

// Whether commit changes nothing its parents hold.
func (self *jjCommand) empty(ctx context.Context, commit *jjCommit) (bool, error) {
	if jjIsRoot(commit.oid) {
		return true, nil
	}
	base, err := self.baseTree(ctx, commit.parents)
	return err == nil && base.same(commit.tree), err
}

// Writes commit as this command's.
func (self *jjCommand) write(ctx context.Context, commit *jjCommit) (*jjCommit, error) {
	commit.committer = self.committer
	written, err := self.trees.writeCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	self.commits[written.oid] = written
	self.made = append(self.made, written.oid)
	return written, nil
}

// Writes a new change on parents, with tree or what the parents hold.
func (self *jjCommand) create(ctx context.Context, parents []EvsGitOid, tree *jjTree, message string) (*jjCommit, error) {
	if len(parents) == 0 {
		parents = []EvsGitOid{{}}
	}
	if tree == nil {
		base, err := self.baseTree(ctx, parents)
		if err != nil {
			return nil, err
		}
		tree = &base
	}
	change, err := jjNewChangeId(self.random)
	if err != nil {
		return nil, err
	}
	return self.write(ctx, &jjCommit{parents: parents, tree: *tree, change: change, author: self.author, message: message})
}

// Puts what alter makes of old in its place.
func (self *jjCommand) rewrite(ctx context.Context, old *jjCommit, alter func(next *jjCommit)) (*jjCommit, error) {
	next := *old
	if old.message == "" && self.mine(old) {
		// a change nothing was put in yet begins when something is
		empty, err := self.empty(ctx, old)
		if err != nil {
			return nil, err
		}
		if empty {
			next.author = self.author
		}
	}
	alter(&next)
	written, err := self.write(ctx, &next)
	if err != nil || written.oid == old.oid {
		return written, err
	}
	// a change put back as it was, within the second it was written in, is the commit it was, which stands again
	delete(self.replaced, written.oid)
	delete(self.abandoned, written.oid)
	self.replaced[old.oid] = []EvsGitOid{written.oid}
	self.former[written.oid.String()] = append(self.former[written.oid.String()], old.oid.String())
	return written, nil
}

// Takes commit out, what comes after it going on its parents.
func (self *jjCommand) abandon(commit *jjCommit) {
	self.replaced[commit.oid], self.abandoned[commit.oid] = commit.parents, true
}

// What stands in oid's place now.
func (self *jjCommand) now(oid EvsGitOid) []EvsGitOid {
	next, ok := self.replaced[oid]
	if !ok {
		return []EvsGitOid{oid}
	}
	return self.nowAll(next)
}

// oids as a commit's parents: git has no merge with the root, so it stands only alone, as stock jj has it.
func jjWithoutRoot(oids []EvsGitOid) []EvsGitOid {
	if 1 < len(oids) {
		oids = slices.DeleteFunc(oids, jjIsRoot)
	}
	return oids
}

// What stands in oids' place, each once, the root only where it is alone.
func (self *jjCommand) nowAll(oids []EvsGitOid) []EvsGitOid {
	all := []EvsGitOid{}
	for _, oid := range oids {
		for _, next := range self.now(oid) {
			if !slices.Contains(all, next) {
				all = append(all, next)
			}
		}
	}
	return jjWithoutRoot(all)
}

// Refuses what may not be rewritten.
func (self *jjCommand) checkMutable(ctx context.Context, oids []EvsGitOid) error {
	mutable, err := self.mutable(ctx)
	if err != nil {
		return err
	}
	for _, oid := range oids {
		if jjIsRoot(oid) {
			return errors.New("The root commit is immutable")
		}
		if mutable[oid] {
			continue
		}
		heads, err := self.immutableHeads(ctx)
		if err != nil {
			return err
		}
		fixed, err := self.ancestors(ctx, heads)
		if err != nil {
			return err
		}
		if !fixed[oid] {
			return fmt.Errorf("Commit %s is hidden: an operation left it behind (evolog, op log)", self.short(oid))
		}
		return fmt.Errorf("Commit %s is immutable: trunk(), a tag or an untracked bookmark of origin holds it. Start a change on it with new", self.short(oid))
	}
	return nil
}

// Writes the commits after what was replaced again, and those of parents onto what it names, then has everything name
// the new ones. skipEmptied abandons one that thereby comes to change nothing. The answer counts the commits written.
func (self *jjCommand) rebase(ctx context.Context, parents map[EvsGitOid][]EvsGitOid, skipEmptied bool) (int, error) {
	mutable, err := self.mutable(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	// what the command wrote so far comes after what was replaced too
	made := jjSetOf(self.made...)
	seen, open := jjCommitSet{}, jjCommitSet{}
	var visit func(oid EvsGitOid) error
	visit = func(oid EvsGitOid) error {
		if _, gone := self.replaced[oid]; gone || seen[oid] || !mutable[oid] && !made[oid] {
			return nil
		}
		if open[oid] {
			return fmt.Errorf("Refusing to create a loop: commit %s would be both an ancestor and a descendant of itself", self.short(oid))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		open[oid] = true
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return err
		}
		wanted, given := parents[oid]
		if !given {
			wanted = commit.parents
		}
		// a parent that was replaced goes first too, as what stands in its place may itself move
		for _, parent := range slices.Concat(wanted, self.nowAll(wanted)) {
			if err := visit(parent); err != nil {
				return err
			}
		}
		delete(open, oid)
		seen[oid] = true
		if wanted = self.nowAll(wanted); slices.Equal(wanted, commit.parents) {
			return nil
		}
		count += 1
		return self.move(ctx, commit, wanted, skipEmptied)
	}
	for _, held := range []jjCommitSet{mutable, made} {
		for oid := range held {
			if err := visit(oid); err != nil {
				return 0, err
			}
		}
	}
	return count, self.update(ctx)
}

// Writes commit onto parents, its own change applied to what they hold.
func (self *jjCommand) move(ctx context.Context, commit *jjCommit, parents []EvsGitOid, skipEmptied bool) error {
	before, err := self.baseTree(ctx, commit.parents)
	if err != nil {
		return err
	}
	after, err := self.baseTree(ctx, parents)
	if err != nil {
		return err
	}
	tree := commit.tree
	if !before.same(after) {
		from, err := self.labelOf(ctx, commit.parents)
		if err != nil {
			return err
		}
		to, err := self.labelOf(ctx, parents)
		if err != nil {
			return err
		}
		if tree, err = self.trees.merge(ctx, []jjTree{after, before, commit.tree},
			[]string{to + " (rebase destination)", from + " (parents of rebased revision)", self.label(commit) + " (rebased revision)"}); err != nil {
			return err
		}
	}
	if skipEmptied && tree.same(after) && !commit.tree.same(before) {
		self.replaced[commit.oid], self.abandoned[commit.oid] = parents, true
		return nil
	}
	_, err = self.rewrite(ctx, commit, func(next *jjCommit) { next.parents, next.tree = parents, tree })
	return err
}

// Has bookmarks, workspaces and heads name what stands in the replaced commits' place.
func (self *jjCommand) update(ctx context.Context) error {
	for name, oid := range self.view.bookmarks {
		next := self.now(oid)[0]
		if jjIsRoot(next) || self.abandoned[oid] && !self.keepBookmarks {
			delete(self.view.bookmarks, name)
			self.deletedBookmarks = append(self.deletedBookmarks, name)
			continue
		}
		self.view.bookmarks[name] = next
	}
	started := map[EvsGitOid]EvsGitOid{}
	for name, oid := range self.view.workspaces {
		next := self.now(oid)
		if self.abandoned[oid] {
			if _, ok := started[oid]; !ok {
				commit, err := self.create(ctx, next, nil, "")
				if err != nil {
					return err
				}
				started[oid] = commit.oid
			}
			next = []EvsGitOid{started[oid]}
		}
		self.view.workspaces[name] = next[0]
	}
	heads := jjCommitSet{}
	for oid := range self.view.heads {
		for _, next := range self.now(oid) {
			heads[next] = true
		}
	}
	for _, oid := range self.made {
		for _, next := range self.now(oid) {
			heads[next] = true
		}
	}
	// what a replaced commit stood on stays, though all that came after it went elsewhere
	for oid := range self.replaced {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return err
		}
		for _, parent := range commit.parents {
			for _, next := range self.now(parent) {
				heads[next] = true
			}
		}
	}
	self.made = nil
	return self.settleHeads(ctx, heads)
}

// Keeps as heads what of heads, the workspaces and the bookmarks nothing else among them descends from.
func (self *jjCommand) settleHeads(ctx context.Context, heads jjCommitSet) error {
	for _, held := range []map[string]EvsGitOid{self.view.workspaces, self.view.bookmarks} {
		for _, oid := range held {
			heads[oid] = true
		}
	}
	kept, err := self.headsOf(ctx, heads)
	if err != nil {
		return err
	}
	self.view.heads = kept
	return nil
}

// Puts the workspace on the commit at oid, and drops the change it leaves where nothing was put in that and nothing
// names it.
func (self *jjCommand) enter(ctx context.Context, oid EvsGitOid) error {
	left, had := self.view.workspaces[self.name]
	self.view.workspaces[self.name] = oid
	if had && left != oid {
		if err := self.leave(ctx, left); err != nil {
			return err
		}
	}
	return self.settleHeads(ctx, self.view.heads)
}

// Drops the change at oid: see enter.
func (self *jjCommand) leave(ctx context.Context, oid EvsGitOid) error {
	commit, err := self.commit(ctx, oid)
	if err != nil || jjIsRoot(oid) || commit.message != "" {
		return err
	}
	if empty, err := self.empty(ctx, commit); err != nil || !empty {
		return err
	}
	others := jjCommitSet{}
	for head := range self.view.heads {
		if head != oid {
			others[head] = true
		}
	}
	for _, held := range []map[string]EvsGitOid{self.view.workspaces, self.view.bookmarks} {
		for _, named := range held {
			others[named] = true
		}
	}
	if tips, _ := others.inHistory(); others[oid] {
		return nil
	} else if 0 < len(tips) {
		if held, err := self.source.reachedBy(ctx, oid, tips); err != nil || held {
			return err
		}
	}
	for _, parent := range commit.parents {
		others[parent] = true
	}
	self.view.heads = others
	return nil
}

// The commit the workspace is on.
func (self *jjCommand) current(ctx context.Context) (*jjCommit, error) {
	return self.commit(ctx, self.view.workspaces[self.name])
}

// Opens the command: see the file header's begin row.
func (self *jjCommand) begin(ctx context.Context) error {
	if gitMergeInProgress(self.repository.fileSystem) {
		return errors.New("a git merge is unfinished here: commit or abort it with git first")
	}
	if err := self.store.lock(ctx); err != nil {
		return err
	}
	var err error
	if self.newest, err = self.store.newest(); err != nil {
		return err
	}
	self.view = &jjView{heads: map[EvsGitOid]bool{}, workspaces: map[string]EvsGitOid{}, bookmarks: map[string]EvsGitOid{}, tracked: map[string]EvsGitOid{}}
	if self.newest != nil {
		if self.view, err = self.newest.view(); err != nil {
			return err
		}
	}
	before := self.view.clone()
	if err := self.takeGit(ctx); err != nil {
		return err
	}
	description := "snapshot working copy"
	if !self.view.same(before) {
		description = "import git refs"
	}
	if err := self.takeFiles(ctx); err != nil {
		return err
	}
	return self.record(ctx, description)
}

// Takes the branches git moved, and what origin's tracked ones brought.
func (self *jjCommand) takeGit(ctx context.Context) error {
	refs := self.repository.refs
	branches, err := refs.List(GitBranchPrefix)
	if err != nil {
		return err
	}
	remotes, err := refs.List(GitRemotePrefix)
	if err != nil {
		return err
	}
	self.remotes = map[string]EvsGitOid{}
	for _, ref := range remotes {
		if name := strings.TrimPrefix(ref.Name, GitRemotePrefix); name != "HEAD" {
			self.remotes[name] = ref.Oid
		}
	}
	left, err := self.gitRefs()
	if err != nil {
		return err
	}
	stand := map[string]EvsGitOid{}
	for _, ref := range branches {
		name := strings.TrimPrefix(ref.Name, GitBranchPrefix)
		if stand[name] = ref.Oid; left[name] != ref.Oid.String() {
			self.view.bookmarks[name] = ref.Oid
		}
	}
	for name := range left {
		if _, ok := stand[name]; !ok {
			delete(self.view.bookmarks, name)
		}
	}
	for _, upstream := range self.repository.state.Branches {
		_, tracked := self.view.tracked[upstream.Name]
		_, held := self.view.bookmarks[upstream.Name]
		_, stands := self.remotes[upstream.Name]
		if !tracked && held && stands && upstream.Merge == GitBranchPrefix+upstream.Name {
			self.view.tracked[upstream.Name] = EvsGitOid{}
		}
	}
	for name, was := range self.view.tracked {
		if err := self.takeRemote(ctx, name, was); err != nil {
			return err
		}
	}
	return self.settleHeads(ctx, self.view.heads)
}

// Brings the local bookmark to where origin's went from was, where the one is in the other's history; two that parted
// are both left, for a rebase to join.
func (self *jjCommand) takeRemote(ctx context.Context, name string, was EvsGitOid) error {
	remote, stands := self.remotes[name]
	local, held := self.view.bookmarks[name]
	switch {
	case !stands:
		if held && local == was {
			delete(self.view.bookmarks, name)
		}
		delete(self.view.tracked, name)
		return nil
	case remote == was:
		return nil
	case held && local != was && local != remote:
		ahead, err := self.source.reachedBy(ctx, remote, []EvsGitOid{local})
		if err != nil {
			return err
		}
		if !ahead {
			behind, err := self.source.reachedBy(ctx, local, []EvsGitOid{remote})
			if err != nil || !behind {
				return err
			}
			self.view.bookmarks[name] = remote
		}
	case held || jjIsRoot(was):
		self.view.bookmarks[name] = remote
	}
	self.view.tracked[name] = remote
	return nil
}

// The branches git was last left with.
func (self *jjCommand) gitRefs() (map[string]string, error) {
	left := map[string]string{}
	content, err := gitReadFile(self.repository.fileSystem, jjGitRefsName, self.settings.Jj.OperationByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return left, nil
	}
	if err == nil && json.Unmarshal(content, &left) != nil {
		err = errJjOperationInvalid
	}
	return left, err
}

// Takes the files as they stand into the workspace's change.
func (self *jjCommand) takeFiles(ctx context.Context) error {
	head, err := self.repository.refs.ResolveHead()
	if err != nil {
		return err
	}
	state, err := self.store.workspace(self.name)
	if err != nil {
		return err
	}
	at, known := self.view.workspaces[self.name]
	recorded := known && state != nil && state.Head == gitOidHex(head)
	if !recorded {
		// ur jj is new here, or git put HEAD elsewhere: a change of its own on what git has
		parent := EvsGitOid{}
		if head != nil {
			parent = *head
		}
		started, err := self.create(ctx, []EvsGitOid{parent}, nil, "")
		if err != nil {
			return err
		}
		if err := self.update(ctx); err != nil {
			return err
		}
		if err := self.enter(ctx, started.oid); err != nil {
			return err
		}
		at, state = started.oid, &jjWorkspaceState{Commit: started.oid.String()}
	}
	base, err := evsGitOidDecodeHex([]byte(state.Commit))
	if err != nil {
		return errJjOperationInvalid
	}
	written, err := self.commit(ctx, base)
	if err != nil {
		return err
	}
	if self.snapshot, err = self.files.snapshot(ctx, written.tree, recorded); err != nil {
		return err
	}
	commit, err := self.commit(ctx, at)
	if err != nil {
		return err
	}
	tree := self.snapshot.tree
	if at != base {
		if tree = commit.tree; !self.snapshot.tree.same(written.tree) {
			if tree, err = self.trees.merge(ctx, []jjTree{commit.tree, written.tree, self.snapshot.tree},
				[]string{self.label(commit), self.label(written), "files of the workspace " + self.name}); err != nil {
				return err
			}
		}
	}
	if tree.same(commit.tree) {
		return nil
	}
	mutable, err := self.mutable(ctx)
	if err != nil {
		return err
	}
	if !mutable[at] {
		started, err := self.create(ctx, []EvsGitOid{at}, &tree, "")
		if err != nil {
			return err
		}
		if err := self.update(ctx); err != nil {
			return err
		}
		return self.enter(ctx, started.oid)
	}
	if _, err := self.rewrite(ctx, commit, func(next *jjCommit) { next.tree = tree }); err != nil {
		return err
	}
	_, err = self.rebase(ctx, nil, false)
	return err
}

// Records the state as an operation, none where nothing changed.
func (self *jjCommand) record(ctx context.Context, description string) error {
	if self.newest != nil {
		if held, err := self.newest.view(); err != nil {
			return err
		} else if held.same(self.view) {
			return nil
		}
	}
	operation := &jjOperation{
		TimeMs: clockOrReal(self.settings.Clock).Now().UnixMilli(), Workspace: self.name, Description: description, Undone: self.undone, Former: self.former,
	}
	if self.args.Committer != nil {
		operation.Agent = self.args.Committer.Name
	}
	operation.setView(self.view)
	if err := self.store.commit(ctx, self.newest, operation); err != nil {
		return err
	}
	self.newest, self.former = operation, map[string][]string{}
	return nil
}

// Closes the command: see the file header's finish row.
func (self *jjCommand) finish(ctx context.Context, description string) error {
	at, here := self.view.workspaces[self.name]
	if here {
		mutable, err := self.mutable(ctx)
		if err != nil {
			return err
		}
		if !mutable[at] {
			started, err := self.create(ctx, []EvsGitOid{at}, nil, "")
			if err != nil {
				return err
			}
			if err := self.update(ctx); err != nil {
				return err
			}
			if err := self.enter(ctx, started.oid); err != nil {
				return err
			}
		}
		commit, err := self.current(ctx)
		if err != nil {
			return err
		}
		if err := self.files.check(ctx, self.snapshot, commit.tree); err != nil {
			return err
		}
	}
	if err := self.record(ctx, cmp.Or(description, "new empty commit")); err != nil {
		return err
	}
	if err := self.leaveBranches(); err != nil {
		return err
	}
	if !here {
		return nil
	}
	return self.leaveFiles(ctx)
}

// Leaves git a branch for each bookmark.
func (self *jjCommand) leaveBranches() error {
	refs := self.repository.refs
	branches, err := refs.List(GitBranchPrefix)
	if err != nil {
		return err
	}
	stand := map[string]EvsGitOid{}
	for _, ref := range branches {
		stand[strings.TrimPrefix(ref.Name, GitBranchPrefix)] = ref.Oid
	}
	for name, oid := range stand {
		if _, ok := self.view.bookmarks[name]; !ok {
			if err := refs.Delete(GitBranchPrefix+name, &oid); err != nil {
				return err
			}
		}
	}
	left := map[string]string{}
	for name, oid := range self.view.bookmarks {
		if left[name] = oid.String(); stand[name] != oid {
			if err := refs.Set(GitBranchPrefix+name, oid); err != nil {
				return err
			}
		}
	}
	held, err := self.gitRefs()
	if err != nil || maps.Equal(held, left) {
		return err
	}
	content, err := json.Marshal(left)
	if err != nil {
		return err
	}
	return gitWriteFileAtomic(self.repository.fileSystem, jjDirectory, jjGitRefsName, content, 0o644, true)
}

// Writes the files of the workspace's change, and leaves git's HEAD and index on its first parent.
func (self *jjCommand) leaveFiles(ctx context.Context) error {
	commit, err := self.current(ctx)
	if err != nil {
		return err
	}
	index, err := self.files.checkout(ctx, self.snapshot, commit.tree)
	if err != nil {
		return err
	}
	head := &GitHead{Symbolic: jjUnbornHead}
	state := &jjWorkspaceState{Commit: commit.oid.String()}
	if !jjIsRoot(commit.parents[0]) {
		head = &GitHead{Oid: &commit.parents[0]}
		state.Head = commit.parents[0].String()
	}
	parent, err := self.commit(ctx, commit.parents[0])
	if err != nil {
		return err
	}
	base, _, err := self.trees.materialize(ctx, parent.tree)
	if err != nil {
		return err
	}
	staged, err := self.repository.indexOfTree(ctx, base, index)
	if err != nil {
		return err
	}
	lock, err := self.repository.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	held, err := self.repository.refs.Head()
	if err != nil {
		return err
	}
	if held.Symbolic != head.Symbolic || !gitOidEqual(held.Oid, head.Oid) {
		if err := self.repository.refs.SetHead(head); err != nil {
			return err
		}
	}
	if err := self.store.setWorkspace(self.name, state); err != nil {
		return err
	}
	return lock.Commit(staged)
}

// A commit's subject line for an answer: its change, its id, its bookmarks and its description.
func (self *jjCommand) summary(ctx context.Context, commit *jjCommit) (string, error) {
	line := strings.Builder{}
	fmt.Fprintf(&line, "%s %s ", commit.change[:self.settings.Jj.IdLength], self.short(commit.oid))
	if names := self.bookmarksAt(commit.oid); 0 < len(names) {
		line.WriteString(strings.Join(names, " ") + " | ")
	}
	if commit.tree.conflicted() {
		line.WriteString("(conflict) ")
	}
	empty, err := self.empty(ctx, commit)
	if err != nil {
		return "", err
	}
	if empty {
		line.WriteString("(empty) ")
	}
	if commit.subject() == "" {
		line.WriteString("(no description set)")
	} else {
		line.WriteString(commit.subject())
	}
	return line.String(), nil
}

// The bookmarks on a commit, here with a star where origin has not got it, then origin's where they stand elsewhere.
func (self *jjCommand) bookmarksAt(oid EvsGitOid) []string {
	names := []string{}
	for name, at := range self.view.bookmarks {
		if at != oid {
			continue
		}
		if _, tracked := self.view.tracked[name]; tracked && self.remotes[name] != oid {
			name += "*"
		}
		names = append(names, name)
	}
	for name, at := range self.remotes {
		if at == oid && self.view.bookmarks[name] != oid {
			names = append(names, name+"@"+GitRemoteName)
		}
	}
	slices.Sort(names)
	return names
}

// The message several -m make: each a paragraph that ends its line.
func jjMessage(paragraphs []string) string {
	message := bytes.Buffer{}
	for _, paragraph := range paragraphs {
		if 0 < message.Len() {
			message.WriteString("\n")
		}
		message.WriteString(paragraph)
		if paragraph != "" && !strings.HasSuffix(paragraph, "\n") {
			message.WriteString("\n")
		}
	}
	return message.String()
}
