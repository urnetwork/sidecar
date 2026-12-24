//go:build !ios_extension

// A file-mode ref's names partition brought up to its head (§11.14's coverage row; DESIGN-COMPUTE §39.5). Each writer
// folds in what changed since the partition's own push, but only as far back as a find looks (EvsSettings.NamePushCount
// and NameChangeCount): past that it writes no names and a find says "indexing", so one device takes on the rest.
//
//	due      the oldest push past the partition that changed a name is BackfillAge old; or NamesVersionCount versions
//	         passed that changed none, which a find has to look through all the same
//	fold     the pushes' names, or all that stand where there is no partition or it is too far behind
//	commit   right after the head it read (indexPush.exact), so the partition holds every push below its manifest's own
//	         and no find has to read any of them again (indexView.namesThrough)
package sidecar

import (
	"context"
	"errors"
	"strings"
)

// Brings the partition to the head if it is due.
func (self *IndexBackfiller) backfillNames(ctx context.Context) error {
	if self.args.companion || self.args.padKey == nil || len(self.args.contents) != 1 {
		return nil
	}
	content := self.args.contents[0]
	named, ok := content.(indexNamedContent)
	if !ok {
		return nil
	}
	for range max(1, self.settings.AttemptCount) {
		done, err := self.attemptNames(ctx, content, named)
		if errors.Is(err, errIndexCollected) || isIndexRefusal(err, indexRefusalConflict) || isIndexRefusal(err, indexRefusalIndexEpoch) || errors.Is(err, errIndexPushLifePassed) {
			continue
		}
		if err != nil || done {
			return err
		}
	}
	return errIndexBackfillAttempts
}

// One build of the names and its push: true when nothing more is due.
func (self *IndexBackfiller) attemptNames(ctx context.Context, content indexContentRef, named indexNamedContent) (bool, error) {
	signedTime := self.clock.Now()
	view, err := self.loadView(ctx)
	if err != nil {
		return false, err
	}
	switch {
	case view.erasureSetUnreadable:
		return false, errIndexErasureSetUnreadable
	case view.newerFormat:
		return false, errIndexMergeNewerFormat
	case view.writeRoot().off(), view.head.version == 0:
		return true, nil
	}
	through, head := view.namesThrough(), view.head.version
	floor := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return max(self.namesFloor, through)
	}()
	limit := uint64(max(0, self.settings.BuildVersionCount))
	whole := through == 0 || limit != 0 && through+limit < head
	versions := map[uint64]bool{}
	if !whole {
		pushes, err := content.Pushes(ctx, floor, head)
		if err != nil {
			return false, err
		}
		oldestMs := int64(0)
		for _, push := range pushes {
			for _, change := range push.changes {
				if !strings.HasPrefix(change.path, indexFileModePrefix) {
					if versions[push.version] = true; oldestMs == 0 || push.signedTimeMs < oldestMs {
						oldestMs = push.signedTimeMs
					}
					break
				}
			}
		}
		stale := self.settings.NamesVersionCount
		if len(versions) == 0 && (stale <= 0 || head-through < uint64(stale)) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.namesFloor = max(self.namesFloor, head)
			return true, nil
		}
		if len(versions) != 0 && signedTime.UnixMilli()-self.settings.BackfillAge.Milliseconds() < oldestMs {
			return true, nil
		}
	}
	fold, err := indexNamesFoldOf(ctx, content, named, self.args.refKey, versions, whole)
	if err != nil {
		return false, err
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return false, err
	}
	padKey, err := self.args.padKey(ctx)
	if err != nil {
		return false, err
	}
	files, removals, err := view.foldNames(ctx, self.args.refKey, []*indexNamesFold{fold}, normalizer, padKey)
	if err != nil {
		return false, err
	}
	if len(files) == 0 {
		if files, removals, err = view.rewriteNames(ctx, self.args.refKey, padKey); err != nil {
			return false, err
		}
	}
	guard, err := indexNewEpochGuard(view)
	if err != nil {
		return false, err
	}
	push, err := guard.push(indexPushIndex, signedTime.UnixMilli(), files, removals)
	if err != nil {
		return false, err
	}
	push.exact = true
	if _, err := indexSendPush(ctx, self.args.store, push, signedTime, self.clock, self.args.format.PushLife); err != nil {
		return false, err
	}
	testHookBarrier("evs.index.backfill.names", self.barrierKey())
	return true, nil
}
