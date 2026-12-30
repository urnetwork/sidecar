//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A journal beside a bare repository that was made again (standWithSlot). The commits it names, their pins and the
// local ref went with the old one, and the replays bring back only what evs holds. Its mark, EvsJournalRef.Remade,
// keeps the queue off it until mend has looked at it once:
//
//	open      an attempt whose outcome the history still owes, or a conflict handoff, ends first
//	replay    every followed ref, since any of them can bring a commit back
//	received  a receive that was cut never answered its client: its update goes
//	lost      an update whose commit is still missing is over. Its queue record ends refused with EVS_QUEUE_CONTENT at
//	          its turn, and what was made after it goes on. A ref with no queue record is held where its newest update
//	          is lost, so `ur status` says so until the next push or `ur evs retry`
//	kept      the others are pinned again, and the local ref goes back to where the newest left it. A deletion needs no
//	          commit, so it stays
//
// Desktop legs only.

package sidecar

import (
	"context"
	"slices"
	"strings"
)

// The hold of a ref whose newest push went with the bare repository, as `ur status` shows it.
const evsLocalLostHoldCode = "its commits went with the deleted git store, push them again"

// Marks every journal that holds work for mend, and wakes its queue.
func (self *EvsGitSyncEngine) markJournals(ctx context.Context) error {
	refIds, err := self.state.journalRefIds()
	if err != nil {
		return err
	}
	for _, refId := range refIds {
		if err := func() error {
			release, err := self.mount.locks.LockApply(ctx, refId)
			if err != nil {
				return err
			}
			defer release()
			journal, err := self.state.journal(refId)
			if err != nil {
				return err
			}
			if len(journal.Updates) == 0 && journal.Conflict == nil {
				return nil
			}
			journal.Remade = true
			return self.state.writeJournal(refId, journal)
		}(); err != nil {
			return err
		}
		self.wakeQueue(refId)
	}
	return nil
}

// Whether something else must end before mend can judge the journal.
func (self *EvsJournalRef) open() bool {
	return len(self.Attempts) != 0 || self.Conflict != nil || self.TransferFrom != nil
}

// Looks at a marked journal: see the file header. It holds the publish lock, so no receive of the ref is under way.
func (self *EvsGitReceiver) mend(ctx context.Context, refId Id) error {
	journal, err := self.engine.state.journal(refId)
	if err != nil || !journal.Remade || journal.open() {
		return err
	}
	releaseUpkeep, err := self.mount.locks.LockUpkeepShared(ctx)
	if err != nil {
		return err
	}
	defer releaseUpkeep()
	releasePublish, err := self.mount.locks.LockPublish(ctx, refId)
	if err != nil {
		return err
	}
	defer releasePublish()
	if err := self.engine.ReplayFollowed(ctx); err != nil {
		return err
	}
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	return self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil || !journal.Remade || journal.open() {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		return self.mendWithLock(ctx, refId, journal)
	})
}

// mend's look and its writes, the journal last, so one that was cut starts again. The caller holds the ref's L_r.
func (self *EvsGitReceiver) mendWithLock(ctx context.Context, refId Id, journal *EvsJournalRef) error {
	for _, update := range slices.Clone(journal.Updates) {
		if update.State == EvsJournalReceived {
			journal.deleteUpdate(update.Seq)
		}
	}
	oids := []string{}
	for _, update := range journal.Updates {
		oids = append(oids, update.pinned())
	}
	missing, err := self.mount.missing(ctx, oids)
	if err != nil {
		return err
	}
	lostCount, held := 0, false
	for _, update := range slices.Clone(journal.Updates) {
		if update.New == "" || !missing[update.New] {
			continue
		}
		if update.Queue != nil {
			if err := self.loseGit(refId, journal, update); err != nil {
				return err
			}
		}
		lostCount += 1
		held = update.Queue == nil && update == journal.Updates[len(journal.Updates)-1]
		journal.deleteUpdate(update.Seq)
	}
	for _, update := range journal.Updates {
		if update.Queue != nil && !missing[update.pinned()] {
			if err := self.pinLegacy(ctx, update); err != nil {
				return err
			}
		}
	}
	gitRef := EvsGitRefOfName(journal.RefName)
	local, err := self.mount.localRef(ctx, gitRef)
	if err != nil {
		return err
	}
	if 0 < len(journal.Updates) {
		newest, err := evsOidOfText(journal.Updates[len(journal.Updates)-1].New)
		if err != nil {
			return err
		}
		if !evsOidEqual(local, newest) {
			if err := self.mount.updateRefs(ctx, []string{evsUpdateRefLine(gitRef, newest, local)}); err != nil {
				return err
			}
			local = newest
		}
	}
	if 0 < lostCount {
		self.client.log.Warningf("[evs]%d pushes of repo %s ref %s went with its deleted git store before they were sent", lostCount, self.mount.RepoId, refId)
	}
	switch {
	case held:
		journal.HoldCode, journal.HoldMs, journal.HoldLocal, journal.HoldLfsOids = evsLocalLostHoldCode, self.clock.Now().UnixMilli(), evsOidText(local), nil
	case len(journal.Updates) == 0:
		// a hold was of what is over now
		journal.HoldCode, journal.HoldMs, journal.HoldLocal, journal.HoldLfsOids = "", 0, "", nil
	}
	journal.Remade = false
	return self.engine.state.writeJournal(refId, journal)
}

// Notes on an update's queue record that its commits are gone, which ends it at its turn (deliverGit).
func (self *EvsGitReceiver) loseGit(refId Id, journal *EvsJournalRef, update *EvsJournalUpdate) error {
	queue := self.client.writeQueue()
	record, err := queue.gitRecord(self.mount.RepoId, refId, journal, update)
	if err != nil || record.Git.retired() {
		return err
	}
	record.Git.Lost = true
	return queue.keep(record)
}

// Whether base, what a waiting update began at, is an ancestor of next (ancestorOf). One that went with the bare repository
// is none: the update after it is a force push or a push that mend kept, and it ends by the ref's tip instead of failing for
// good at the head of the queue.
func (self *EvsLocalRepo) baseReaches(ctx context.Context, base *EvsGitOid, next *EvsGitOid) (bool, error) {
	reaches, err := self.ancestorOf(ctx, base, next)
	if err == nil || base == nil {
		return reaches, err
	}
	if missing, lookErr := self.missing(ctx, []string{evsOidText(base)}); lookErr != nil || !missing[evsOidText(base)] {
		return false, err
	}
	return false, nil
}

// The oid the update's queue pin holds: its new tip, a deletion's old one.
func (self *EvsJournalUpdate) pinned() string {
	if self.New == "" {
		return self.Old
	}
	return self.New
}

// Those of oids, in hex, that the bare repository lacks.
func (self *EvsLocalRepo) missing(ctx context.Context, oids []string) (map[string]bool, error) {
	missing := map[string]bool{}
	if len(oids) == 0 {
		return missing, nil
	}
	out, err := self.git.RunWith(ctx, &EvsGitRunArgs{
		Dir: self.BareDir, Input: strings.NewReader(strings.Join(oids, "\n") + "\n"), Args: []string{"cat-file", "--batch-check"},
	})
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if oid, isMissing := strings.CutSuffix(line, " missing"); isMissing {
			missing[oid] = true
		}
	}
	return missing, nil
}
