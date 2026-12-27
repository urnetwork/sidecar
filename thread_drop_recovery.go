//go:build !ios_extension && !sidecar_http

// Restart handling for §36.13. Recovery may complete an already effected decision in the log, and puts back work that a
// removal or a restoration left in part (thread_drop_settle.go). It never resumes a destructive filesystem operation or
// takes a different person's place.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// A resumed append and a direct append describe the same completed work.
func (self *threadDropJournal) applyRecord(t *Thread, restoring bool) {
	t.DropMillis = 0
	if restoring {
		t.State, t.Close = ThreadStateOpen, nil
		t.WaitsOn = ThreadWaitsOnPerson
		t.Next = "Review the restored work"
	} else {
		t.State = ThreadStateDropped
		t.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: self.Receipt.ClosedMillis, Evidence: ThreadEvidenceDropped, Text: "Archived and dropped"}
		if strings.HasPrefix(t.Next, threadDropWaits) {
			t.Next = ""
		}
	}
}

// An attempt that certainly ended before removal grants no further action and has no undo period.
func (self *threadDrops) retire(j *threadDropJournal) error {
	j.Phase = "retired"
	clear(j.Receipt.Key)
	j.Receipt.Key = nil
	j.Receipt.UntilMillis = self.clock.Now().UnixMilli()
	return self.save(j)
}

// Never wait for the vault or the thread store with the lock used by a preview. Only the monitor
// runs cleanup and reconciliation. A live apply has exclusive access until its final phase is saved.
func (self *threadDrops) reconcile(ctx context.Context) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	list, err := self.journals()
	if err != nil {
		return err
	}
	var pending error
	for _, j := range list {
		switch j.Phase {
		case "retired", "restored", "dropped":
			continue
		}
		pending = errors.Join(pending, self.reconcileOne(ctx, j))
	}
	return pending
}

// revision and the versions written after it that take nothing back of the drop the person decided. Until the drop is on
// record, holder files what its scan sees, the work gone or no longer uncommitted, and the thread can be snoozed or renamed.
// An act that closed it another way is not one of them.
func threadSeenSince(versions map[Id]*ThreadVersion, revision Id, holder Id) map[Id]bool {
	seen := map[Id]bool{revision: true}
	for grew := true; grew; {
		grew = false
		for id, version := range versions {
			closed := version.Thread.Close
			if seen[id] || version.Replaces == nil || !seen[*version.Replaces] ||
				!version.Thread.State.Counted() && (version.WriterSidecarId != holder || closed == nil || closed.By != ThreadCloserEvidence) {
				continue
			}
			seen[id], grew = true, true
		}
	}
	return seen
}

// An old protected backup cannot supersede the signed close or advance the cutoff. An authenticated
// new close can complete an interrupted journal save, but no different holder, fork or target can.
func (self *threadDrops) reconcileOne(ctx context.Context, j *threadDropJournal) error {
	r := &j.Receipt
	place, _, err := self.resolve()
	if err != nil {
		return err
	}
	if place != r.Label.Place || self.store == nil {
		return ErrSidecarApprovalAuthority
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	versions, syncErr, err := store.newest(ctx)
	if err != nil || syncErr != nil {
		return errors.Join(err, syncErr)
	}
	v := versions[r.Label.Thread]
	if v == nil || v.Forked || v.Pending {
		return ErrThreadReviewChanged
	}
	t := v.Thread
	files := self.filesOf(ctx, place, t)
	container, held := files.(*threadContainerFiles)
	all, syncErr, err := store.versions(ctx, nil)
	if err != nil || syncErr != nil {
		return errors.Join(err, syncErr)
	}
	// where the work lies is scanned, by this device or by the enclave
	holder := place.Holder
	if held {
		holder = threadHolder(v)
	}
	seen := threadSeenSince(all, r.Label.Revision, holder)
	signedChild := func(parent Id) bool {
		return v.Replaces != nil && *v.Replaces == parent && v.WriterSidecarId == place.Holder
	}
	dropped := t.State == ThreadStateDropped && v.Replaces != nil && seen[*v.Replaces] && signedChild(*v.Replaces) && t.Close != nil &&
		t.Close.Evidence == ThreadEvidenceDropped && t.Close.By == ThreadCloserPerson
	// nothing was asked of the work yet, whatever became of its thread since
	untouched := !dropped && (j.Phase == "writing" || j.Phase == "verified")
	restoring := j.Phase == "restoring" || j.Phase == "reopening"
	if restoring && signedChild(j.DroppedRevision) && t.State == ThreadStateOpen {
		r.Restored = true
		j.Phase = "restored"
		return self.save(j)
	}
	if dropped {
		if r.ClosedMillis != 0 && r.ClosedMillis != t.Close.AtMillis {
			return ErrThreadReviewChanged
		}
		r.ClosedMillis = t.Close.AtMillis
		r.UntilMillis = time.UnixMilli(r.ClosedMillis).Add(self.settings.DroppedKept).UnixMilli()
		if self.clock.Now().UnixMilli() >= r.UntilMillis {
			return self.retire(j)
		}
	} else if !untouched && (!seen[v.EntryId] || t.State == ThreadStateFinishing || v.EntryId == r.Label.Revision && !t.State.Counted()) {
		return ErrThreadReviewChanged
	}
	if restoring && (!dropped || j.DroppedRevision != v.EntryId) {
		return ErrThreadReviewChanged
	}
	raw, err := r.read(ctx, self.resolve, self.clock.Now(), self.settings.ArchiveByteCount)
	if err != nil {
		// A refused first upload has no authenticated entry, and never reached a file operation.
		if errors.Is(err, ErrEvsPathAbsent) && j.Phase == "writing" && !dropped && r.Version == 0 {
			local, e := self.local.threadFoldersStore()
			if e != nil {
				return e
			}
			return local.Remove(j.name())
		}
		return err
	}
	if untouched {
		return self.retire(j)
	}
	snapshot, err := readThreadDropSnapshot(raw, t)
	if err != nil {
		return err
	}
	// an enclave that stopped left no work to look at: what was archived is dropped
	gone := held && container.gone
	if !restoring && dropped {
		// A backup from before this upload was acknowledged may have the same source revision.
		// Attach the receipt only if its own removal had begun and no restored destination exists.
		if j.Phase != "removed" && j.Phase != "removing" {
			return ErrThreadReviewChanged
		}
		if err := files.restorable(ctx, t, snapshot); err != nil && !gone {
			return err
		}
		j.Phase = "dropped"
		j.DroppedRevision = v.EntryId
		return self.save(j)
	}
	switch j.Phase {
	case "restoring", "reopening":
		err := files.restorable(ctx, t, snapshot)
		if errors.Is(err, errThreadContainerUnreachable) && !gone {
			return err
		}
		if err == nil || gone {
			// The holder was interrupted before restoring anything. A new preview is required.
			j.Phase = "dropped"
			return self.save(j)
		}
		whole, settleErr := files.settle(ctx, t, snapshot)
		if settleErr != nil {
			// a run's branch, and an enclave of an older build
			original := t.Clone()
			original.Where.Fingerprint = nil
			current, err := files.inspect(ctx, original)
			if err != nil {
				return errors.Join(settleErr, err)
			}
			if !maps.Equal(current.Refs, snapshot.Refs) || !slices.Equal(current.Work, snapshot.Work) {
				return settleErr
			}
		} else if !whole {
			// something else stands there by now, so the archive waits for the person to clear its place
			j.Phase = "dropped"
			return self.save(j)
		}
	case "removing", "removed":
		// A crash between the last check and the filesystem operation conveys no right to try again.
		target := t.Clone()
		target.State = ThreadStateDropped
		if err := files.restorable(ctx, target, snapshot); err != nil && !gone {
			var settleErr error
			if j.Phase == "removing" {
				var whole bool
				if whole, settleErr = files.settle(ctx, target, snapshot); whole && settleErr == nil {
					return self.retire(j)
				}
				// where part of it went and other work stands there since, what went is only in the archive, which Restore opens
			}
			if j.Phase == "removed" || settleErr != nil {
				current, err := files.inspect(ctx, t)
				if err == nil {
					if data, err := json.Marshal(current); err == nil && sha256.Sum256(data) == r.Label.Inventory {
						return self.retire(j)
					}
				}
				// a removal known to be whole is recorded whatever stands there since
				if settleErr != nil {
					return errors.Join(settleErr, err)
				}
			}
		}
		if r.ClosedMillis == 0 {
			if j.RemovingMillis <= 0 || j.RemovingMillis > self.clock.Now().UnixMilli() {
				return ErrThreadReviewChanged
			}
			r.ClosedMillis = j.RemovingMillis
			r.UntilMillis = time.UnixMilli(r.ClosedMillis).Add(self.settings.DroppedKept).UnixMilli()
		}
	default:
		return ErrThreadInvalid
	}
	if _, _, err := r.open(ctx, self.resolve); err != nil {
		return err
	}
	after, err := store.changeReviewed(ctx, t.Id, &v.EntryId, RecordSourceApprover, func(t *Thread) error {
		j.applyRecord(t, restoring)
		t.ActivityMillis = max(t.ActivityMillis, self.clock.Now().UnixMilli())
		return nil
	})
	if err != nil {
		return err
	}
	if restoring {
		j.Phase = "restored"
		r.Restored = true
	} else {
		j.Phase = "dropped"
		j.DroppedRevision = after.EntryId
	}
	return self.save(j)
}
