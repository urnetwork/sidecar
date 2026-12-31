//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Conflict branches (DESIGN-DETAILS 8.2.7; QD-602, owner decision 240): a local ref holding commits evs's ref does
// not hold, when evs's ref has moved elsewhere or will not take them (an owned ref whose sidecar's state was restored
// or copied, a queued update evs refused for good, a ref moved outside the daemon), keeps them on a branch of its own
// before it follows evs.
//
//	conflict(r)  one git update-ref --stdin transaction: create
//	             refs/heads/ur/<sidecar_id>/conflicts/<r's name bytes>/<time> at L's commit, and update r from L to E
//	             (delete when E is none); <time> UTC yyyymmddThhmmssZ, a second later while the name is taken
//	             then: r's journal updates deleted, a queue update (LOCAL, kind 4) added for the conflict branch, and
//	             SidecarEvent evs_conflict {RepoId, RefId: r's, Path: the conflict ref's name}
//	lifecycle    an owned ref of this sidecar like any other: the queue publishes it, as an overlay of r (the base search
//	             finds r's tip on its line), so the commits are safe off the device and visible to the member's other
//	             devices; nothing merges it, moves it or deletes it but its owner, with stock git (D-EVS-8); `ur status`
//	             lists each until its ref is deleted
//	bound        a ref with ConflictBranchCount conflict branches stops settling, its local ref left alone, and `ur
//	             status` says so, until one is deleted
//
// A conflict branch is never made for a commit evs's ref holds: settle follows whenever L is E or an ancestor of it,
// before it considers a conflict (G9).
//
// Desktop legs only. Called under L_r; the conflict branch's own journal is written after it, under that ref's L.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A conflict branch settle made.
type evsGitConflictMade struct {
	name   []byte
	commit *EvsGitOid
	from   *Id
	// a tainted run made one of the updates it took
	tainted bool
}

// The durable handoff of an active Community journal. The Git ref transaction creates RefName at Commit and
// moves the original ref from Previous together. Only the named prefix of the original journal transfers.
type evsGitConflictIntent struct {
	RefName  []byte
	Commit   EvsGitOid
	Previous EvsGitOid
	Through  uint64
	Attempts []Id
	// A pinned prefix can diverge while a later force or deletion remains on the original branch.
	PrefixOnly bool `json:"prefix_only,omitempty"`
}

// Makes ref's conflict branch at local's commit and moves the local ref to evsTip in one transaction (see the file
// header); nil at the bound, having made nothing.
func (self *EvsGitSyncEngine) conflictWithLock(
	ctx context.Context, ref *EvsGitRef, gitRef string, local, evsTip *EvsGitOid, source *evsCacheStoreRef,
) (*evsGitConflictMade, error) {
	return self.gitConflictWithLock(ctx, ref, gitRef, local, evsTip, source, 0)
}

// A nonzero prefix transfers only an earlier pinned commit. Later edits keep the original local ref.
func (self *EvsGitSyncEngine) gitConflictWithLock(
	ctx context.Context, ref *EvsGitRef, gitRef string, local, evsTip *EvsGitOid, source *evsCacheStoreRef, prefixSeq uint64,
) (*evsGitConflictMade, error) {
	mount := self.mount
	sidecarId, err := self.client.ownSidecarId()
	if err != nil {
		return nil, err
	}
	prefix := evsGitBranchPrefix + string(EvsOwnedRefName(sidecarId, "conflicts/")) + string(ref.Name) + "/"
	out, err := mount.Git(ctx, "for-each-ref", "--format=%(refname)", prefix)
	if err != nil {
		return nil, err
	}
	standing := map[string]bool{}
	for _, line := range strings.Fields(string(out)) {
		standing[line] = true
	}
	if self.settings.ConflictBranchCount <= len(standing) {
		self.client.log.Warningf("[evs]ref %s of repo %s has %d conflict branches and stops settling", ref.RefId, self.repo.repoId, len(standing))
		return nil, nil
	}
	if local == nil {
		// nothing local to keep: the deletion of a local ref is followed
		return &evsGitConflictMade{}, mount.updateRefs(ctx, []string{evsUpdateRefLine(gitRef, evsTip, local)})
	}
	commit, err := mount.peel(ctx, *local)
	if err != nil {
		return nil, err
	}
	at := self.clock.Now().UTC().Truncate(time.Second)
	name := EvsConflictRefName(sidecarId, ref.Name, at)
	for standing[evsGitBranchPrefix+string(name)] {
		at = at.Add(time.Second)
		name = EvsConflictRefName(sidecarId, ref.Name, at)
	}
	journal, err := self.state.journal(ref.RefId)
	if err != nil {
		return nil, err
	}
	tainted := journal.tainted()
	var from *Id
	if source != nil {
		if journal.Conflict != nil {
			return nil, fmt.Errorf("%w: a conflict branch handoff is already pending", ErrEvsJournalInvalid)
		}
		self.client.setJournalStore(ctx, journal, source)
		journal.Conflict = &evsGitConflictIntent{RefName: name, Commit: commit, Previous: *local, Through: journal.NextSeq}
		if prefixSeq != 0 {
			journal.Conflict.PrefixOnly = true
			journal.Conflict.Through = prefixSeq
		}
		for _, attempt := range journal.Attempts {
			journal.Conflict.Attempts = append(journal.Conflict.Attempts, attempt.PushId)
		}
		if err := self.state.writeJournal(ref.RefId, journal); err != nil {
			return nil, err
		}
		fromRef := ref.RefId
		from = &fromRef
	}
	lines := []string{evsUpdateRefLine(evsGitBranchPrefix+string(name), &commit, nil)}
	if prefixSeq == 0 {
		lines = append(lines, evsUpdateRefLine(gitRef, evsTip, local))
	}
	if err := mount.updateRefs(ctx, lines); err != nil {
		return nil, fmt.Errorf("evs: a conflict branch's transaction: %w", err)
	}
	if from == nil {
		// The hosted journal's conflict branch is still recovered by its local ref.
		journal.Updates, journal.Attempts, journal.HoldCode, journal.HoldMs, journal.HoldLocal, journal.HoldLfsOids = nil, nil, "", 0, "", nil
		if err := self.state.writeJournal(ref.RefId, journal); err != nil {
			return nil, err
		}
	}
	repoId, refId := self.repo.repoId, ref.RefId
	self.client.emit(SidecarEvent{Kind: SidecarEventEvsConflict, RepoId: &repoId, RefId: &refId, Path: string(name)})
	self.client.log.Warningf("[evs]ref %s of repo %s diverged: its local commits are on a conflict branch", refId, repoId)
	return &evsGitConflictMade{name: name, commit: &commit, from: from, tainted: tainted}, nil
}

// Creates the target journal before clearing the original Community handoff. Also called to finish an interrupted move.
func (self *EvsGitSyncEngine) queueConflict(ctx context.Context, settled *evsGitSettled) error {
	if settled == nil || settled.conflictCommit == nil {
		return nil
	}
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	var transfer *EvsJournalRef
	if source != nil {
		if settled.conflictFrom == nil {
			return errEvsQueueStoreChanged
		}
		from, err := self.state.journal(*settled.conflictFrom)
		if err != nil {
			return err
		}
		if err := from.checkSource(source); err != nil {
			return err
		}
		transfer = from
		intent := from.Conflict
		if intent == nil {
			return nil
		}
		if !bytes.Equal(intent.RefName, settled.conflictRef) || intent.Commit != *settled.conflictCommit {
			return fmt.Errorf("%w: the conflict handoff changed", ErrEvsJournalInvalid)
		}
	}
	refId, err := self.repo.resolveRefId(ctx, settled.conflictRef, nil)
	if err != nil {
		return err
	}
	release, err := self.mount.locks.LockApply(ctx, refId)
	if err != nil {
		return err
	}
	err = func() error {
		defer release()
		journal, err := self.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		if source != nil {
			local, err := self.mount.localRef(ctx, EvsGitRefOfName(settled.conflictRef))
			if err != nil {
				return err
			}
			if !evsOidEqual(local, settled.conflictCommit) && (transfer == nil || !transfer.Remade) {
				return fmt.Errorf("%w: the conflict ref changed before its journal was kept", ErrEvsJournalInvalid)
			}
			if transfer != nil {
				linked, err := self.transferGit(*settled.conflictFrom, transfer, refId, journal)
				if err != nil || linked {
					return err
				}
			}
			for _, update := range journal.Updates {
				if update.Kind == EvsJournalKindConflict && update.New == evsOidText(settled.conflictCommit) {
					return nil
				}
			}
			ref, err := self.state.gitRef(refId)
			if err != nil {
				return err
			}
			if evsOidEqual(ref.Tip, settled.conflictCommit) {
				return nil
			}
		}
		self.client.setJournalStore(ctx, journal, source)
		journal.Remade = journal.Remade || transfer != nil && transfer.Remade
		journal.RefName = settled.conflictRef
		update := journal.add(nil, settled.conflictCommit, EvsJournalLocal, EvsJournalKindConflict, self.clock.Now())
		update.Tainted = settled.conflictTainted || transfer != nil && transfer.tainted()
		return self.state.writeJournal(refId, journal)
	}()
	if err != nil {
		return err
	}
	if settled.conflictFrom != nil {
		if err := self.finishConflictHandoff(ctx, source, settled); err != nil {
			return err
		}
	}
	self.wakeQueue(refId)
	return nil
}

// Clears only the work transferred by this durable handoff, leaving later updates in their original journal.
func (self *EvsGitSyncEngine) finishConflictHandoff(ctx context.Context, source *evsCacheStoreRef, settled *evsGitSettled) error {
	from := *settled.conflictFrom
	release, err := self.mount.locks.LockApply(ctx, from)
	if err != nil {
		return err
	}
	defer release()
	journal, err := self.state.journal(from)
	if err != nil {
		return err
	}
	if err := journal.checkSource(source); err != nil {
		return err
	}
	intent := journal.Conflict
	if intent == nil {
		return nil
	}
	if !bytes.Equal(intent.RefName, settled.conflictRef) || intent.Commit != *settled.conflictCommit {
		return fmt.Errorf("%w: the conflict handoff changed", ErrEvsJournalInvalid)
	}
	journal.Updates = slices.DeleteFunc(journal.Updates, func(update *EvsJournalUpdate) bool {
		return update.Seq <= intent.Through
	})
	journal.Attempts = slices.DeleteFunc(journal.Attempts, func(attempt *EvsJournalAttempt) bool {
		return slices.Contains(intent.Attempts, attempt.PushId)
	})
	if journal.NextSeq <= intent.Through {
		journal.HoldCode, journal.HoldMs, journal.HoldLocal, journal.HoldLfsOids = "", 0, "", nil
	}
	journal.Conflict = nil
	return self.state.writeJournal(from, journal)
}

// Recovers a ref transaction interrupted before its target journal was written.
func (self *EvsGitSyncEngine) recoverConflictHandoff(ctx context.Context, from Id, source *evsCacheStoreRef) error {
	// The most common journal has no handoff. Recheck under the apply lock before touching one.
	journal, err := self.state.journal(from)
	if err != nil || journal.Conflict == nil {
		return err
	}
	var settled *evsGitSettled
	err = func() error {
		release, err := self.mount.locks.LockApply(ctx, from)
		if err != nil {
			return err
		}
		defer release()
		journal, err := self.state.journal(from)
		if err != nil || journal.Conflict == nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		intent := journal.Conflict
		if journal.Remade {
			// the refs went with the old bare repository: the work moves in the journals alone, and mend looks at it there
			settled = &evsGitSettled{conflictRef: intent.RefName, conflictCommit: &intent.Commit, conflictFrom: &from}
			return nil
		}
		local, err := self.mount.localRef(ctx, EvsGitRefOfName(intent.RefName))
		if err != nil {
			return err
		}
		if local != nil && *local == intent.Commit {
			settled = &evsGitSettled{conflictRef: intent.RefName, conflictCommit: local, conflictFrom: &from}
			return nil
		}
		original, err := self.state.gitRef(from)
		if err != nil {
			return err
		}
		previous, err := self.mount.localRef(ctx, EvsGitRefOfName(original.Name))
		if err != nil {
			return err
		}
		if local == nil && (intent.PrefixOnly || previous != nil && *previous == intent.Previous) {
			journal.Conflict = nil
			return self.state.writeJournal(from, journal)
		}
		return fmt.Errorf("%w: the refs do not match the interrupted conflict handoff", ErrEvsJournalInvalid)
	}()
	if err != nil {
		return err
	}
	return self.queueConflict(ctx, settled)
}

// The conflict branches of the mount's refs that stand, by ref name: what `ur status` lists.
func (self *EvsGitSyncEngine) ConflictBranches(ctx context.Context) ([][]byte, error) {
	sidecarId, err := self.client.ownSidecarId()
	if err != nil {
		return nil, err
	}
	prefix := evsGitBranchPrefix + string(EvsOwnedRefName(sidecarId, "conflicts/"))
	out, err := self.mount.Git(ctx, "for-each-ref", "--format=%(refname)", prefix)
	if err != nil {
		return nil, err
	}
	names := [][]byte{}
	for _, line := range strings.Fields(string(out)) {
		names = append(names, []byte(strings.TrimPrefix(line, evsGitBranchPrefix)))
	}
	return names, nil
}
