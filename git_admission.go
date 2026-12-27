//go:build !ios_extension && !sidecar_http

// What a worktree may read of the device's store (DESIGN-COMPUTE §52.2's taint rows, §13.6; D-JJ-2, R-JJ-3, I-9). The
// store holds what every run on this device fetched, so an object standing there says nothing of where it came from.
//
//	admitted  what this worktree has judged already: what its own refs, index and replay states name, what an admitted
//	          commit, tree or tag names in turn, and what a push this command judged carries (git_fetch.go). It is
//	          worked out anew by each command, kept in memory alone, and never read from the store
//	outside   any other object, asked for by its oid: its provenance is unknown, so the run is tainted, and the worktree
//	          marked, before its kind, its size or a byte of it is answered. With no run to taint it is refused
//	proof     an oid not admitted yet is looked for from the worktree's refs: through commits alone for a commit or a
//	          tag, through their trees for the rest, each read once a command. What cannot be read proves nothing
//	replay    a replay's "held" is this proof, never the store's (EvsGitCheckUpdate's Held skips the committer rule and
//	          the tree's rebuild for a held commit), so a worktree on a shared store takes and refuses what a fresh
//	          one does
//
// Refs are the evidence, so a ref is set only to an admitted object (GitRefs.admit). A worktree's .git is written by
// the porcelain alone in the local profile (harness_git_path.go); in a container every run is tainted already.
//
// Not safe for concurrent use: one command's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// An object of the store the worktree's refs do not reach, with no run to taint: refused, failing closed.
var ErrGitObjectOutside = errors.New("git: an object this worktree's refs do not reach, and no run to taint before reading it")

// What one command may read of the store: see the file header.
type gitAdmission struct {
	// Reads an object of the worktree or the store with no question asked.
	open gitObjectOpen
	// What the worktree's refs, replay states and index name: commits, tags and trees to walk from, and blobs.
	roots func(ctx context.Context) ([]EvsGitOid, []EvsGitOid, error)
	// Taints the run and marks the worktree; nil refuses.
	taint GitFetchTaint
	// Registers an outside object with the store before it is used, so nothing prunes it; nil for nothing to register.
	keep func(ctx context.Context, oid EvsGitOid) error
	// The run is tainted and the worktree marked: nothing is left to hold back.
	tainted bool

	admitted map[EvsGitOid]struct{}
	rooted   bool
	// commits and tags to walk from still, the newest first, the trees of those walked, and all walked
	commits *evsGitObjectQueue
	trees   *evsGitObjectQueue
	walked  map[EvsGitOid]struct{}
}

// An admission of nothing yet.
func newGitAdmission(open gitObjectOpen, roots func(ctx context.Context) ([]EvsGitOid, []EvsGitOid, error)) *gitAdmission {
	admission := &gitAdmission{open: open, roots: roots, admitted: map[EvsGitOid]struct{}{}, walked: map[EvsGitOid]struct{}{}}
	done := func(oid EvsGitOid) bool {
		_, walked := admission.walked[oid]
		return walked
	}
	admission.commits, admission.trees = newEvsGitObjectQueue(done), newEvsGitObjectQueue(done)
	return admission
}

// Admits an object a judged push carries, or the worktree wrote.
func (self *gitAdmission) add(oid EvsGitOid) {
	self.admitted[oid] = struct{}{}
}

// Whether oid is admitted already, nothing looked for.
func (self *gitAdmission) known(oid EvsGitOid) bool {
	_, known := self.admitted[oid]
	return known
}

// Admits what an admitted object's content names (gitObjectNames).
func (self *gitAdmission) names(kind string, content []byte) {
	for _, oid := range gitObjectNames(kind, content) {
		self.add(oid)
	}
}

// Reads the worktree's roots, once.
func (self *gitAdmission) readRoots(ctx context.Context) error {
	if self.rooted {
		return nil
	}
	walks, blobs, err := self.roots(ctx)
	if err != nil {
		return err
	}
	for _, oid := range walks {
		self.add(oid)
	}
	for _, oid := range blobs {
		self.add(oid)
	}
	self.commits.push(walks...)
	self.rooted = true
	return nil
}

// Whether the worktree's refs reach oid, of kind: walked for where it is not known, nothing tainted. A tree or a blob
// is looked for a commit at a time, newest first, so what stands near a tip is found near it.
func (self *gitAdmission) reaches(ctx context.Context, oid EvsGitOid, kind string) (bool, error) {
	if self.known(oid) {
		return true, nil
	}
	if err := self.readRoots(ctx); err != nil {
		return false, err
	}
	for !self.known(oid) {
		var next EvsGitOid
		switch {
		case 0 < self.trees.count() && kind != evsGitCommitKind && kind != evsGitTagKind:
			next = self.trees.takeLast()
		case 0 < self.commits.count():
			next = self.commits.takeFirst()
		default:
			return false, nil
		}
		if _, walked := self.walked[next]; walked {
			continue
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		self.walked[next] = struct{}{}
		object, err := gitReadObject(ctx, self.open, next)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			continue
		}
		if err != nil {
			return false, err
		}
		named := gitObjectNames(object.kind, object.content)
		for _, oid := range named {
			self.add(oid)
		}
		switch object.kind {
		case evsGitCommitKind:
			if 0 < len(named) {
				self.trees.push(named[0])
				self.commits.push(named[1:]...)
			}
		case evsGitTagKind:
			self.commits.push(named...)
		case evsGitTreeKind:
			if entries, err := EvsGitTreeRead(object.content); err == nil {
				for _, entry := range entries {
					if EvsGitCanonMode(entry.Mode) == EvsGitModeDirectory {
						self.trees.push(entry.Oid)
					}
				}
			}
		}
	}
	return true, nil
}

// Admits oid, of kind, to be read: at once where the worktree reaches it, else after the run's taint.
func (self *gitAdmission) admit(ctx context.Context, oid EvsGitOid, kind string) error {
	if self.known(oid) {
		return nil
	}
	if !self.tainted {
		reached, err := self.reaches(ctx, oid, kind)
		if err != nil || reached {
			return err
		}
		if self.taint == nil {
			return ErrGitObjectOutside
		}
		if err := self.taint(ctx); err != nil {
			return fmt.Errorf("git: the run's taint did not persist, so nothing was read: %w", err)
		}
		self.tainted = true
		testHookBarrier("git.admission_taint", "")
	}
	if self.keep != nil {
		if err := self.keep(ctx, oid); err != nil {
			return err
		}
	}
	self.add(oid)
	return nil
}
