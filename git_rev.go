//go:build !ios_extension && !sidecar_http

// Naming a commit (DESIGN-COMPUTE §13.5's diff, log, show and reset rows; GIT-M13-04): the revisions the porcelain
// takes, as git's rev-parse reads them, of the forms §13.5's commands name:
//
//	names    HEAD or @; a branch, a tag or origin/<branch>, looked up as git's dwim_ref does (refs/<name>,
//	         refs/tags/<name>, refs/heads/<name>, refs/remotes/<name>), or a full refs/ name
//	oids     40 hex digits, or at least ShortOidLength of them naming one object the worktree or its store holds
//	suffixes <rev>~<n> the n-th first parent, <rev>^<n> the n-th parent, ~ and ^ alone the first, chained
//	peels    an annotated tag peeled to its commit; <rev>^{tree} and <rev>:<path> are show's (GIT-M13-05)
//
// Not safe for concurrent use: a GitRepository is one command's.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// A revision that names nothing this worktree holds, or that reads as no revision.
var ErrGitRevUnknown = errors.New("git: unknown revision or path not in the working tree")

// The commit rev names: see the file header.
func (self *GitRepository) ResolveRev(ctx context.Context, rev string) (EvsGitOid, error) {
	base, suffix := rev, ""
	if at := strings.IndexAny(rev, "~^"); 0 <= at {
		base, suffix = rev[:at], rev[at:]
	}
	oid, err := self.resolveName(ctx, base)
	if err != nil {
		return EvsGitOid{}, err
	}
	commit, err := self.peelCommit(ctx, oid)
	if err != nil {
		return EvsGitOid{}, err
	}
	for len(suffix) != 0 {
		step := suffix[0]
		suffix = suffix[1:]
		digits := 0
		for digits < len(suffix) && '0' <= suffix[digits] && suffix[digits] <= '9' {
			digits += 1
		}
		count := 1
		if 0 < digits {
			parsed, err := strconv.Atoi(suffix[:digits])
			if err != nil {
				return EvsGitOid{}, fmt.Errorf("%w: %s", ErrGitRevUnknown, harnessShownName(rev))
			}
			count = parsed
		}
		suffix = suffix[digits:]
		switch step {
		case '~':
			for ; 0 < count; count -= 1 {
				view, err := self.objects.ReadCommit(ctx, commit)
				if err != nil {
					return EvsGitOid{}, err
				}
				if len(view.ParentOids) == 0 {
					return EvsGitOid{}, fmt.Errorf("%w: %s", ErrGitRevUnknown, harnessShownName(rev))
				}
				commit = view.ParentOids[0]
			}
		case '^':
			if count == 0 {
				continue
			}
			view, err := self.objects.ReadCommit(ctx, commit)
			if err != nil {
				return EvsGitOid{}, err
			}
			if len(view.ParentOids) < count {
				return EvsGitOid{}, fmt.Errorf("%w: %s", ErrGitRevUnknown, harnessShownName(rev))
			}
			commit = view.ParentOids[count-1]
		default:
			return EvsGitOid{}, fmt.Errorf("%w: %s", ErrGitRevUnknown, harnessShownName(rev))
		}
	}
	return commit, nil
}

// The oid a name without suffixes names: HEAD, a ref by git's dwim order, or hex.
func (self *GitRepository) resolveName(ctx context.Context, name string) (EvsGitOid, error) {
	if name == GitHeadRef || name == "@" {
		oid, err := self.refs.ResolveHead()
		if err != nil {
			return EvsGitOid{}, err
		}
		if oid == nil {
			return EvsGitOid{}, fmt.Errorf("%w: HEAD names a branch with no commit yet", ErrGitRevUnknown)
		}
		return *oid, nil
	}
	if name == "" {
		return EvsGitOid{}, fmt.Errorf("%w: an empty revision", ErrGitRevUnknown)
	}
	candidates := []string{"refs/" + name, GitTagPrefix + name, GitBranchPrefix + name, "refs/remotes/" + name}
	if strings.HasPrefix(name, gitRefsPrefix) {
		candidates = []string{name}
	}
	for _, candidate := range candidates {
		if GitCheckRefName(candidate) != nil {
			continue
		}
		oid, err := self.refs.Read(candidate)
		if err != nil {
			return EvsGitOid{}, err
		}
		if oid != nil {
			return *oid, nil
		}
	}
	return self.resolveHex(ctx, name)
}

// An object named by hex: all 40 digits, or a prefix of at least ShortOidLength naming one object here. One the
// worktree's refs do not reach taints the run before it is answered (git_admission.go); where a prefix names several,
// the one they reach is meant.
func (self *GitRepository) resolveHex(ctx context.Context, name string) (EvsGitOid, error) {
	unknown := fmt.Errorf("%w: %s", ErrGitRevUnknown, harnessShownName(name))
	if len(name) < self.settings.Diff.ShortOidLength || 2*len(EvsGitOid{}) < len(name) {
		return EvsGitOid{}, unknown
	}
	prefix := EvsGitOid{}
	if _, err := hex.Decode(prefix[:], []byte(strings.ToLower(name)+strings.Repeat("0", 2*len(prefix)-len(name)))); err != nil {
		return EvsGitOid{}, unknown
	}
	oids := []EvsGitOid{prefix}
	if len(name) < 2*len(prefix) {
		var err error
		if oids, err = self.objects.candidates(prefix, len(name), self.settings.Diff.ShortOidCandidateCount); err != nil {
			return EvsGitOid{}, err
		}
	}
	if 1 < len(oids) {
		reached := []EvsGitOid{}
		for _, oid := range oids {
			held, err := self.objects.Reached(ctx, oid)
			if err != nil {
				return EvsGitOid{}, err
			}
			if held {
				reached = append(reached, oid)
			}
		}
		if len(reached) != 1 {
			return EvsGitOid{}, fmt.Errorf("%w: short object id %s is ambiguous", ErrGitRevUnknown, harnessShownName(name))
		}
		oids = reached
	}
	if len(oids) == 0 {
		return EvsGitOid{}, unknown
	}
	if err := self.objects.Admit(ctx, oids[0]); errors.Is(err, ErrEvsGitObjectMissing) {
		return EvsGitOid{}, unknown
	} else if err != nil {
		return EvsGitOid{}, err
	}
	return oids[0], nil
}

// The commit an oid names, an annotated tag peeled; a tree, a blob or a tag of one names none.
func (self *GitRepository) peelCommit(ctx context.Context, oid EvsGitOid) (EvsGitOid, error) {
	peeled, _, err := evsGitPeel(ctx, self.objects, oid)
	if errors.Is(err, ErrEvsGitUpdateInvalid) {
		return EvsGitOid{}, fmt.Errorf("%w: %s names no commit", ErrGitRevUnknown, oid)
	}
	return peeled, err
}
