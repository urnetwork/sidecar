//go:build !ios_extension && !sidecar_http

// A worktree's push to its outside host, written down before anything leaves (DESIGN-THIRD-PASS.md entry 6, §57; CO-191;
// approval_git_host_push.go's record): what the host has now, asked for in a session of its own, against what the worktree has.
//
//	fetch first  a branch whose commit on the host isn't here is refused: nobody could say what the push replaces
//	rewriting    a branch that would lose commits is refused where the agent didn't ask for that in git's own way
//	             (--force, or a + before the name), and says how many it loses on the card where it did
//	gets         the commits no ref the host lists has yet, and of a branch that stands those it doesn't have
//	pack         those commits, their trees and files, without what the trees they stand on hold already. A file left
//	             on the host at the clone is there, and never read back to be sent
//	approved     the approval is of every commit, the listed and the counted. Before it's sent, the push is made once
//	             more from the worktree's refs and the host's list as they are by then: any difference sends nothing
//	runs         the files that tell a host what to run, of a branch and of a tag, which runs those of its own commit.
//	             They are held against the commit a ref stood on, and for a new ref against the host's default branch.
//	             Where that isn't here, against each commit of the host's the new ones stand on, and a file that
//	             differs from any of them is said: one too many is no harm, and one too few is

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var (
	// The host has commits this worktree hasn't fetched.
	ErrGitHostFetchFirst = errors.New("git: the host has commits this worktree doesn't have. Fetch first")
	// The push would drop commits of the host's, and wasn't asked to.
	ErrGitHostNotForward = errors.New("git: the push would replace commits on the host")
)

// One ref an agent asked to push.
type gitHostPushRef struct {
	// Its full name on the host.
	Ref string
	// What it's moved to, nil to delete it, and the worktree's branch that stands there, "" for a tag.
	Source *EvsGitOid
	Branch string
	// The worktree's own ref it's from, "" for a deletion.
	Local string
	// Whether it may lose commits.
	Force bool
}

// What an agent asked to push.
type gitHostPushAsk struct {
	Refs []gitHostPushRef
	// The host's default branch as its fetching program listed it, "" for none: the program that takes a push never
	// names one, and the push made again before it's sent needs the same.
	DefaultRef string
}

// A push's making.
type gitHostPushMaker struct {
	repository *GitRepository
	settings   *GitHostSettings
	source     *gitPushSource
	defaultRef string
	// the commits of the host's refs that are here, and its default branch's where it is
	listed        []EvsGitOid
	seen          map[EvsGitOid]bool
	defaultCommit *EvsGitOid
}

// The push asked for, against what the host listed, nil where the host has it all already. read names the outside
// repositories the session has opened.
func (self *GitRepository) makeHostPush(ctx context.Context, name string, ask *gitHostPushAsk, listed *gitHostRefs, read []string) (*GitHostPush, error) {
	maker := &gitHostPushMaker{repository: self, seen: map[EvsGitOid]bool{}, settings: self.host.open.Settings, source: newGitPushSource(self.objects), defaultRef: ask.DefaultRef}
	if err := maker.see(ctx, listed); err != nil {
		return nil, err
	}
	push := &GitHostPush{Repository: name, AlsoRead: gitHostAlsoRead(read, name)}
	runs := []string{}
	for _, ref := range ask.Refs {
		old := listed.Oid(ref.Ref)
		if gitOidEqual(old, ref.Source) {
			continue
		}
		update, changed, err := maker.update(ctx, ref, old)
		if err != nil {
			return nil, err
		}
		push.Updates = append(push.Updates, *update)
		runs = append(runs, changed...)
	}
	if len(push.Updates) == 0 {
		return nil, nil
	}
	slices.Sort(runs)
	runs = slices.Compact(runs)
	push.Runs = runs[:min(len(runs), maker.settings.PushFileCount)]
	push.RunsMore = len(runs) - len(push.Runs)
	return push, push.check(maker.settings)
}

// Keeps the commits of the host's refs this worktree has.
func (self *gitHostPushMaker) see(ctx context.Context, listed *gitHostRefs) error {
	for _, ref := range listed.Refs {
		if !self.repository.objects.here(ref.Oid) {
			continue
		}
		commit, err := self.source.peel(ctx, ref.Oid)
		if errors.Is(err, ErrEvsGitObjectMissing) || errors.Is(err, ErrEvsGitUpdateInvalid) {
			// nothing a history stands on
			continue
		}
		if err != nil {
			return err
		}
		if !self.seen[commit] {
			self.seen[commit] = true
			self.listed = append(self.listed, commit)
		}
		if ref.Name == self.defaultRef {
			self.defaultCommit = &commit
		}
	}
	return nil
}

// One ref's update, with the files it changes that tell the host what to run.
func (self *gitHostPushMaker) update(ctx context.Context, ref gitHostPushRef, old *EvsGitOid) (*GitHostRefUpdate, []string, error) {
	update := &GitHostRefUpdate{Ref: ref.Ref, Old: gitOidHex(old), New: gitOidHex(ref.Source)}
	_, branch := strings.CutPrefix(ref.Ref, gitHostBranchPrefix)
	var oldCommit, newCommit *EvsGitOid
	for _, side := range []struct {
		tip    *EvsGitOid
		commit **EvsGitOid
	}{{tip: old, commit: &oldCommit}, {tip: ref.Source, commit: &newCommit}} {
		if side.tip == nil {
			continue
		}
		if !self.repository.objects.here(*side.tip) {
			return nil, nil, fmt.Errorf("%w: %s", ErrGitHostFetchFirst, ref.Ref)
		}
		commit, err := self.source.peel(ctx, *side.tip)
		if err != nil {
			return nil, nil, err
		}
		if branch && commit != *side.tip {
			return nil, nil, fmt.Errorf("%w: a branch stands at a commit", ErrGitHostPushInvalid)
		}
		*side.commit = &commit
	}
	if oldCommit != nil {
		walls := []EvsGitOid{}
		if newCommit != nil {
			walls = append(walls, *newCommit)
		}
		gone, err := self.source.past(ctx, *oldCommit, walls)
		if err != nil {
			return nil, nil, err
		}
		if branch && 0 < len(gone) && newCommit != nil && !ref.Force {
			return nil, nil, fmt.Errorf("%w: %s", ErrGitHostNotForward, ref.Ref)
		}
		if !branch && newCommit != nil && !ref.Force {
			// a tag that stands moves only where the agent says so, as with any git
			return nil, nil, fmt.Errorf("%w: %s", ErrGitHostNotForward, ref.Ref)
		}
		if branch && newCommit != nil {
			update.ReplacedCount = len(gone)
		}
	}
	if newCommit == nil {
		return update, nil, nil
	}
	walls := self.listed
	if oldCommit != nil {
		walls = []EvsGitOid{*oldCommit}
	}
	gets, err := self.source.past(ctx, *newCommit, walls)
	if err != nil {
		return nil, nil, err
	}
	order, bounds, err := self.source.carriedOrder(ctx, *newCommit, gets)
	if err != nil {
		return nil, nil, err
	}
	update.CommitCount = len(order)
	rest := sha256.New()
	for at, oid := range slices.Backward(order) {
		if len(update.Commits) == self.settings.PushCommitCount {
			fmt.Fprintf(rest, "%s\n", oid)
			if at == 0 {
				update.RestSha256 = hex.EncodeToString(rest.Sum(nil))
			}
			continue
		}
		_, content, err := self.repository.objects.ReadGitObject(ctx, oid)
		if err != nil {
			return nil, nil, err
		}
		// the message stands behind the first empty line
		_, message, _ := strings.Cut(string(content), "\n\n")
		update.Commits = append(update.Commits, GitHostCommit{Oid: oid.String(), Subject: gitHostLine(message, self.settings.PushLineByteCount)})
	}
	changed := []string{}
	for _, base := range self.runBases(oldCommit, bounds) {
		differ, err := self.runs(ctx, base, *newCommit)
		if err != nil {
			return nil, nil, err
		}
		changed = append(changed, differ...)
	}
	return update, changed, nil
}

// The commits a ref's files are held against to say what the host will run (the file header's runs), nil for none:
// old is where the ref stood, bounds what a new one's commits stand on.
func (self *gitHostPushMaker) runBases(old *EvsGitOid, bounds []EvsGitOid) []*EvsGitOid {
	if old != nil {
		return []*EvsGitOid{old}
	}
	if self.defaultCommit != nil {
		return []*EvsGitOid{self.defaultCommit}
	}
	if len(bounds) == 0 {
		return []*EvsGitOid{nil}
	}
	bases := []*EvsGitOid{}
	for at := range bounds {
		bases = append(bases, &bounds[at])
	}
	return bases
}

// The files that tell a host what to run and differ between two commits, none for the first.
func (self *gitHostPushMaker) runs(ctx context.Context, before *EvsGitOid, after EvsGitOid) ([]string, error) {
	treeOf := func(oid *EvsGitOid) (*EvsGitOid, error) {
		if oid == nil {
			return nil, nil
		}
		commit, err := self.repository.objects.ReadCommit(ctx, *oid)
		if err != nil {
			return nil, err
		}
		return &commit.TreeOid, nil
	}
	oldTree, err := treeOf(before)
	if err != nil {
		return nil, err
	}
	newTree, err := treeOf(&after)
	if err != nil {
		return nil, err
	}
	changed := []string{}
	// each side's tree is held to what a worktree's may hold
	tallies := []*evsGitTreeTally{newGitTreeTally(self.repository.settings), newGitTreeTally(self.repository.settings)}
	read := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return self.repository.objects.ReadTree(ctx, oid) }
	var walk func(prefix string, oldTree *EvsGitOid, newTree *EvsGitOid) error
	walk = func(prefix string, oldTree *EvsGitOid, newTree *EvsGitOid) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if gitOidEqual(oldTree, newTree) {
			return nil
		}
		type sides struct{ old, new *EvsGitOid }
		files, folders := map[string]*sides{}, map[string]*sides{}
		for side, tree := range []*EvsGitOid{oldTree, newTree} {
			if tree == nil {
				continue
			}
			tally := tallies[side]
			opened, err := tally.openTrees(len(prefix), read, tree)
			if err != nil {
				return err
			}
			defer tally.leave()
			for _, entry := range opened[0] {
				name := string(entry.Name)
				held := files
				if EvsGitCanonMode(entry.Mode) == EvsGitModeDirectory {
					held = folders
				} else if err := tally.file(len(prefix) + len(name)); err != nil {
					return err
				}
				if held[name] == nil {
					held[name] = &sides{}
				}
				if side == 0 {
					held[name].old = &entry.Oid
				} else {
					held[name].new = &entry.Oid
				}
			}
		}
		for name, file := range files {
			if !gitOidEqual(file.old, file.new) && gitHostRuns(prefix+name) {
				changed = append(changed, gitHostLine(prefix+name, self.settings.PushLineByteCount))
			}
		}
		for name, folder := range folders {
			if err := walk(prefix+name+"/", folder.old, folder.new); err != nil {
				return err
			}
		}
		return nil
	}
	return changed, walk("", oldTree, newTree)
}

// Answers what writes the pack of an approved push, where the worktree's refs still stand where they stood, and the push
// made from what the host lists now is the approved one, word for word. ErrGitHostRefMoved where a ref of the push
// stands elsewhere on the host, ErrGitHostPushDiffers where something else there makes it another push.
func (self *GitRepository) prepareHostPush(ctx context.Context, push *GitHostPush, ask *gitHostPushAsk, listed *gitHostRefs) (gitHostPackWriter, error) {
	for _, ref := range ask.Refs {
		if ref.Local == "" {
			continue
		}
		stands, err := self.refs.Read(ref.Local)
		if err != nil {
			return nil, err
		}
		if !gitOidEqual(stands, ref.Source) {
			return nil, ErrGitHostSourceMoved
		}
	}
	made, err := self.makeHostPush(ctx, push.Repository, ask, listed, push.AlsoRead)
	if errors.Is(err, ErrGitHostFetchFirst) || err == nil && made == nil {
		return nil, ErrGitHostRefMoved
	}
	if err != nil {
		return nil, err
	}
	made.Attempt = push.Attempt
	approved, err := programActionCanonical(push)
	if err != nil {
		return nil, err
	}
	if current, err := programActionCanonical(made); err != nil || !bytes.Equal(current, approved) {
		return nil, errors.Join(ErrGitHostPushDiffers, err)
	}
	return func(ctx context.Context, out io.Writer) error { return self.writeHostPack(ctx, push, listed, out) }, nil
}

// Writes the pack an approved push sends: what the host's refs, as they are listed now, don't have.
func (self *GitRepository) writeHostPack(ctx context.Context, push *GitHostPush, listed *gitHostRefs, out io.Writer) error {
	maker := &gitHostPushMaker{repository: self, seen: map[EvsGitOid]bool{}, settings: self.host.open.Settings, source: newGitPushSource(self.objects)}
	if err := maker.see(ctx, listed); err != nil {
		return err
	}
	oids, bounds := []EvsGitOid{}, []EvsGitOid{}
	for _, update := range push.Updates {
		tip, err := gitHostUpdateOid(update.New)
		if err != nil {
			return err
		}
		if tip == nil {
			continue
		}
		commit, err := maker.source.peel(ctx, *tip)
		if err != nil {
			return err
		}
		// an annotated tag, or a tag of one, stands in the pack beside its commit
		for named := *tip; named != commit; {
			if !slices.Contains(oids, named) {
				oids = append(oids, named)
			}
			_, content, err := self.objects.ReadGitObject(ctx, named)
			if err != nil {
				return err
			}
			tag, err := EvsGitTagDecode(content)
			if err != nil {
				return err
			}
			named = tag.ObjectOid
		}
		gets, err := maker.source.past(ctx, commit, maker.listed)
		if err != nil {
			return err
		}
		order, bound, err := maker.source.carriedOrder(ctx, commit, gets)
		if err != nil {
			return err
		}
		oids, bounds = append(oids, order...), append(bounds, bound...)
	}
	inputs, err := maker.inputs(ctx, oids, bounds)
	if err != nil {
		return err
	}
	builder := &gitPackBuilder{
		settings: self.settings,
		read: func(ctx context.Context, oid EvsGitOid) (*gitPackedObject, error) {
			return gitReadObject(ctx, self.objects.OpenGitObject, oid)
		},
		open: func(ctx context.Context, oid EvsGitOid) (*gitPackStream, error) {
			_, _, content, err := self.objects.OpenGitObject(ctx, oid)
			if err != nil {
				return nil, err
			}
			return &gitPackStream{Reader: content, Closer: content}, nil
		},
	}
	_, _, err = builder.build(ctx, inputs, out)
	return err
}

// What the pack holds: named, commits and tags, and of their trees all that the trees of bounds don't have.
func (self *gitHostPushMaker) inputs(ctx context.Context, named []EvsGitOid, bounds []EvsGitOid) ([]*gitPackInput, error) {
	objects := self.repository.objects
	// each oid seen, and whether the host has it
	seen := map[EvsGitOid]bool{}
	inputs := []*gitPackInput{}
	add := func(oid EvsGitOid, nameHash uint32) error {
		kind, size, content, err := objects.OpenGitObject(ctx, oid)
		if err != nil {
			return err
		}
		content.Close()
		packType, err := evsGitPackType(kind)
		if err != nil {
			return err
		}
		inputs = append(inputs, &gitPackInput{oid: oid, packType: packType, size: size, nameHash: nameHash})
		return nil
	}
	// each tree is read once, and of a path the walk keeps its name hash alone
	tally := newGitTreeOnceTally(self.repository.settings)
	read := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return objects.ReadTree(ctx, oid) }
	var walk func(tree EvsGitOid, prefixHash uint32, held bool) error
	walk = func(tree EvsGitOid, prefixHash uint32, held bool) error {
		if _, again := seen[tree]; again {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		seen[tree] = held
		if !held {
			if err := add(tree, prefixHash); err != nil {
				return err
			}
		}
		opened, err := tally.openTrees(0, read, &tree)
		if err != nil {
			return err
		}
		defer tally.leave()
		for _, entry := range opened[0] {
			switch EvsGitCanonMode(entry.Mode) {
			case EvsGitModeGitlink:
			case EvsGitModeDirectory:
				folderHash := gitPackNameHashFrom(gitPackNameHashFrom(prefixHash, entry.Name), []byte{'/'})
				if err := walk(entry.Oid, folderHash, held); err != nil {
					return err
				}
			default:
				if _, again := seen[entry.Oid]; again {
					continue
				}
				seen[entry.Oid] = held
				// a file left on the host at the clone is the host's already
				if held || objects.Promised(entry.Oid) {
					continue
				}
				if err := add(entry.Oid, gitPackNameHashFrom(prefixHash, entry.Name)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, held := range []bool{true, false} {
		oids := bounds
		if !held {
			oids = named
		}
		for _, oid := range oids {
			if _, again := seen[oid]; again {
				continue
			}
			seen[oid] = held
			kind, content, err := objects.ReadGitObject(ctx, oid)
			if err != nil {
				return nil, err
			}
			if !held {
				if err := add(oid, 0); err != nil {
					return nil, err
				}
			}
			if kind != evsGitCommitKind {
				continue
			}
			treeOid, _, err := EvsGitCommitGraph(content)
			if err != nil {
				return nil, err
			}
			if err := walk(treeOid, 0, held); err != nil {
				return nil, err
			}
		}
	}
	return inputs, nil
}
