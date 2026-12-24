//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What pushes introduced within a git-lfs prune's window (§11.11's prune row; D-EVS-41's reading 9): the commits that
// are of the window by when they were pushed, whatever their own dates say. A commit made two months ago and pushed
// yesterday is one, and so is one whose branch was deleted or forced elsewhere since, which no tip reaches any more.
//
//	pushes   each git-mode ref's signed statements as evs holds them, deleted refs' among them, verified and chained by
//	         the walk a replaying reader makes (EvsVerifier.Walk), to the version and chain the mount's sync engine
//	         applied: a log that breaks off, or ends in another chain, answers an error and never fewer commits
//	of the   a push is of the window when its time_ms is at or after since. Of each ref the versions before its first
//	window   such push are aged, and every version from there on is taken as the window's, so a push whose signer's
//	         clock ran behind another's counts too
//	commits  what the tips those pushes set reach that no aged tip of any ref does: a branch pushed anew at old history
//	         introduces nothing
//	stood    beside them, the tip each ref a push of the window moved or deleted had as the window began, however old
//	         its commit: a file taken out yesterday, a branch deleted or one forced back stays whole for the window
//	         after it stood, so a person who thinks better of it finds its large files. What stood later in the window
//	         was pushed in it, or touched by the tip check when an old commit was made a tip again
//	missing  a tip of the window, or one that stood as it began, that is not in the mount's repository answers
//	         ErrEvsLfsPruneCommitMissing: what it required cannot be told. The mount's git gc keeps what nothing reaches
//	         for the window and longer (EvsGitSyncEngine.gcPruneAge), counted from when it last packed it
//	marks    a caller that keeps the marks between its prunes, as the daily host does, walks each log from where it was
//	         aged at the last one instead of from its start. A mark is used only for a window that begins no earlier than
//	         the one it was set for; a longer window, a mark the log does not continue and a mark ahead of the mount each
//	         walk the log whole
//
// Nothing here logs. Safe for concurrent use, each marks map by one prune at a time.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Where a ref's log stood at a prune: every version up to Version, whose chain value is Chain, was pushed before
// BeforeMs.
type EvsLfsPruneMark struct {
	Version  uint64            `json:"version"`
	Chain    [sha256.Size]byte `json:"chain"`
	BeforeMs int64             `json:"before_ms"`
}

// The commits of a window of repo, read through mount (EvsLfsPruneArgs.PushedSince): see the file header. marks,
// by ref, are used and, once every ref was read, replaced; nil keeps none.
func EvsLfsMountPushedSince(mount *EvsLocalRepo, repo *EvsRepo, marks map[Id]EvsLfsPruneMark) EvsLfsPushedFunction {
	return func(ctx context.Context, tips []*EvsLfsPruneTip, since time.Time) ([]EvsGitOid, error) {
		engine := mount.Sync()
		if engine == nil {
			return nil, fmt.Errorf("%w: a mount with no sync engine", errInvalidSettings)
		}
		pushed, aged, stood := []EvsGitOid{}, []EvsGitOid{}, []EvsGitOid{}
		moved := map[Id]EvsLfsPruneMark{}
		for _, tip := range tips {
			read := &evsLfsPushRead{engine: engine, repo: repo, refId: tip.RefId, sinceMs: since.UnixMilli()}
			ref, err := engine.GitRef(ctx, tip.RefId)
			if err != nil {
				return nil, err
			}
			if ref.Version < tip.Version {
				return nil, fmt.Errorf("%w: a ref at version %d", ErrEvsLfsPruneRefMissing, tip.Version)
			}
			mark, marked := marks[tip.RefId]
			if marked && mark.BeforeMs <= read.sinceMs && mark.Version <= ref.Version {
				err = read.from(ctx, ref, mark)
			} else {
				marked = false
			}
			if !marked || errors.Is(err, ErrEvsChainBroken) {
				read.pushed, read.aged = nil, nil
				err = read.from(ctx, ref, EvsLfsPruneMark{Chain: EvsChainStart(repo.repoId, tip.RefId), BeforeMs: read.sinceMs})
			}
			if err != nil {
				return nil, err
			}
			pushed = append(pushed, read.pushed...)
			if read.aged != nil {
				aged = append(aged, *read.aged)
				if read.mark.Version < ref.Version {
					stood = append(stood, *read.aged)
				}
			}
			moved[tip.RefId] = read.mark
		}
		gitRepo := &EvsLfsGitRepo{Git: mount.git, Dir: mount.BareDir, Settings: repo.client.settings}
		if missingCount, err := evsLfsMissingCount(ctx, gitRepo, slices.Concat(pushed, aged)); err != nil {
			return nil, err
		} else if missingCount != 0 {
			return nil, fmt.Errorf("%w: %d of them", ErrEvsLfsPruneCommitMissing, missingCount)
		}
		commits, err := evsLfsRevList(ctx, gitRepo, pushed, aged)
		if err != nil {
			return nil, err
		}
		// a tag's peeled to its commit
		stoodCommits, err := evsLfsRevList(ctx, gitRepo, stood, nil, "--no-walk")
		if err != nil {
			return nil, err
		}
		commits = append(commits, stoodCommits...)
		if marks != nil {
			clear(marks)
			maps.Copy(marks, moved)
		}
		return commits, nil
	}
}

// One ref's log as a prune reads it.
type evsLfsPushRead struct {
	engine  *EvsGitSyncEngine
	repo    *EvsRepo
	refId   Id
	sinceMs int64

	// the tips the window's pushes set, the tip the ref had before the first of them, nil for none, and where its aged
	// versions end
	pushed []EvsGitOid
	aged   *EvsGitOid
	mark   EvsLfsPruneMark
}

// Walks the log from mark to the version ref records, which must end in the chain ref records.
func (self *evsLfsPushRead) from(ctx context.Context, ref *EvsGitRef, mark EvsLfsPruneMark) error {
	self.mark = EvsLfsPruneMark{Version: mark.Version, Chain: mark.Chain, BeforeMs: self.sinceMs}
	version, chain := mark.Version, mark.Chain
	step := uint64(max(1, self.repo.client.settings.LfsPruneWalkVersionCount))
	isAged := true
	for version < ref.Version {
		walked, err := self.repo.client.verifier.walkRange(ctx, self.repo.repoId, self.refId, version, chain, min(version+step, ref.Version))
		if err != nil {
			return err
		}
		if len(walked) == 0 {
			return fmt.Errorf("%w: a log with nothing past version %d", ErrEvsChainBroken, version)
		}
		for _, statement := range walked {
			if isAged && statement.Statement.Push.GetTimeMs() < self.sinceMs {
				self.mark.Version, self.mark.Chain = statement.Version, statement.Chain
				continue
			}
			isAged = false
			tip, held, err := self.engine.TipAt(ctx, self.refId, statement.Version)
			if err != nil {
				return err
			}
			// a version that left no tip, a DELETE, and one this device refused introduce nothing
			if held && (len(self.pushed) == 0 || self.pushed[len(self.pushed)-1] != tip) {
				self.pushed = append(self.pushed, tip)
			}
		}
		last := walked[len(walked)-1]
		version, chain = last.Version, last.Chain
	}
	if version != ref.Version || !bytes.Equal(chain[:], ref.Chain[:]) {
		return fmt.Errorf("%w: a log that ends in another chain than the mount applied", ErrEvsChainBroken)
	}
	if self.mark.Version == 0 {
		return nil
	}
	tip, held, err := self.engine.TipAt(ctx, self.refId, self.mark.Version)
	if err != nil {
		return err
	}
	if held {
		self.aged = &tip
	}
	return nil
}

// How many of oids, each counted once, the repository does not hold. One that is neither a commit nor a tag fails it.
func evsLfsMissingCount(ctx context.Context, repo *EvsLfsGitRepo, oids []EvsGitOid) (int, error) {
	asked := []EvsGitOid{}
	seen := map[EvsGitOid]bool{}
	input := &bytes.Buffer{}
	for _, oid := range oids {
		if !seen[oid] {
			seen[oid] = true
			asked = append(asked, oid)
			fmt.Fprintf(input, "%s\n", oid)
		}
	}
	if len(asked) == 0 {
		return 0, nil
	}
	out, err := repo.Git.RunWith(ctx, &EvsGitRunArgs{Dir: repo.Dir, Args: []string{"cat-file", "--batch-check=%(objectname) %(objecttype)"}, Input: input, Env: repo.Env})
	if err != nil {
		return 0, err
	}
	// "<oid> <type>" for one held and "<oid> missing" for one not, in the input's order
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(asked) {
		return 0, fmt.Errorf("%w: cat-file answered %d objects of %d", ErrEvsGitFailed, len(lines), len(asked))
	}
	missingCount := 0
	for i, oid := range asked {
		switch lines[i] {
		case oid.String() + " " + evsGitCommitKind, oid.String() + " " + evsGitTagKind:
		case oid.String() + " missing":
			missingCount += 1
		default:
			return 0, fmt.Errorf("%w: a ref's tip is neither a commit nor a tag", ErrEvsGitFailed)
		}
	}
	return missingCount, nil
}
