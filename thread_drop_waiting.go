//go:build !ios_extension && !sidecar_http

// A drop the person made on a device that does not hold the folder (DESIGN-COMPUTE §36.13's who, K-99): the thread says
// what it waits for, and the device that holds the folder archives the work and then removes it when it is next online.
// The person's sheet there could list only what the record names. So the holder goes ahead only where its own copy
// still stands as they saw it and every file it would remove is in the archive. Otherwise it asks again (QD-2064), also
// where the folder isn't there now.
//
// An enclave archives nothing itself (thread_container_work.go). A drop of its work that found it out of reach waits on
// the device it was made on, which alone carries it out, once the enclave answers.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The next step of a waiting drop the holder could not carry out as the person saw it.
const (
	threadDropChanged   = "This changed after you dropped it. Look at it again"
	threadDropIgnored   = "Dropping this deletes files no archive keeps. Look at it again on "
	threadDropUnwatched = "This folder isn't one you added. Add it, then drop this again on "
	threadDropMissing   = "The folder %s isn't there now. Look at it again on "
)

// Carries out the drops that wait for this device. One the vault cannot take yet keeps waiting.
func (self *threadWorkHost) carryDrops(ctx context.Context) error {
	drops := self.drops
	if drops == nil || drops.store == nil || drops.asker == nil {
		return nil
	}
	store, err := drops.store()
	if err != nil {
		return err
	}
	versions, syncErr, err := store.versions(ctx, nil)
	if err != nil {
		return err
	}
	current, err := store.List(ctx)
	if err != nil {
		return err
	}
	var pending error
	for _, version := range current {
		thread := version.Thread
		if thread.DropMillis == 0 || thread.State != ThreadStateOpen || thread.Source.SidecarId == nil {
			continue
		}
		place, _, err := drops.resolve()
		if err != nil {
			return errors.Join(pending, err)
		}
		if *thread.Source.SidecarId != place.Holder &&
			(threadDropAsked(versions, version).WriterSidecarId != place.Holder || drops.containerOf(ctx, place, *thread.Source.SidecarId) == nil) {
			continue
		}
		if syncErr != nil {
			// a later decision of the person's may not have come yet
			return errors.Join(pending, syncErr)
		}
		// the scan here and the drop there may have parted (thread_join.go)
		if version, err = store.settle(ctx, version); err != nil {
			pending = errors.Join(pending, err)
			continue
		}
		pending = errors.Join(pending, self.carryDrop(ctx, store, versions, version))
	}
	return pending
}

// The version of a waiting drop that the person's own device wrote. A scan since may have refreshed the thread.
func threadDropAsked(versions map[Id]*ThreadVersion, version *ThreadVersion) *ThreadVersion {
	asked := version
	for asked.Replaces != nil {
		prior := versions[*asked.Replaces]
		if prior == nil || prior.Thread.Id != version.Thread.Id || prior.Thread.DropMillis != version.Thread.DropMillis {
			break
		}
		asked = prior
	}
	return asked
}

// Carries out one drop, or asks the person again.
func (self *threadWorkHost) carryDrop(ctx context.Context, store *ThreadStore, versions map[Id]*ThreadVersion, version *ThreadVersion) error {
	asked := threadDropAsked(versions, version)
	if version.Forked || version.Pending || !self.drops.asker(asked.WriterSidecarId) {
		return ErrThreadReviewChanged
	}
	if !asked.Thread.sameStateAs(version.Thread) {
		return askDropAgain(ctx, store, version, threadDropChanged)
	}
	againOn := func(next string) error {
		device := self.drops.holderName(ctx, *version.Thread.Source.SidecarId)
		return askDropAgain(ctx, store, version, threadTextCut(next+device, store.Settings().NextMaxCharCount))
	}
	if self.folderGone(version) {
		// the person was shown an archive and a removal, and a disk that isn't plugged in reads the same: the sheet on
		// this device says that nothing is removed, and closes the thread alone
		return againOn(fmt.Sprintf(threadDropMissing, HarnessSanitizeLine(filepath.Base(version.Thread.Where.Repository))))
	}
	choice := &ThreadChoice{Id: threadReviewId(version.Thread.Id), Verb: ThreadDrop}
	decision := &threadDecision{store: store, version: version, work: &threadWorkDecision{}}
	err := self.previewDrop(ctx, decision, choice)
	if err == nil && decision.work.drop == nil {
		// still out of reach
		return errThreadContainerUnreachable
	}
	if err == nil {
		for _, file := range decision.preview.Loss.Files {
			if file.State == threadDropIgnoredState {
				return againOn(threadDropIgnored)
			}
		}
		err = self.applyDrop(ctx, decision, choice)
	}
	if errors.Is(err, ErrThreadFolderUnwatched) {
		return againOn(threadDropUnwatched)
	}
	if errors.Is(err, ErrGitWorkspaceFull) {
		return askDropAgain(ctx, store, version, threadTextCut(err.Error(), store.Settings().NextMaxCharCount))
	}
	if errors.Is(err, ErrThreadReviewChanged) || errors.Is(err, ErrThreadNeedsOwner) {
		return askDropAgain(ctx, store, version, threadDropChanged)
	}
	return err
}

// Whether version's work was in a folder of this device that is no longer there, so nothing of it can be archived or
// removed. One the device cannot read is not gone, and an enclave's or another device's folder is theirs to tell.
func (self *threadWorkHost) folderGone(version *ThreadVersion) bool {
	thread := version.Thread
	if self.drops == nil || !threadLocalWork(thread) || thread.What == ThreadWhatWorkspace {
		return false
	}
	place, _, err := self.drops.resolve()
	if err != nil || threadHolder(version) != place.Holder {
		return false
	}
	_, err = os.Lstat(thread.Where.Repository)
	return errors.Is(err, fs.ErrNotExist)
}

// Wakes the monitor the first time a read of the review finds a drop that waits for this device, so a laptop in use does
// not wait for its next sweep.
func (self *threadDrops) notice(versions []*ThreadVersion) {
	if self == nil || self.waiting == nil {
		return
	}
	for _, version := range versions {
		thread := version.Thread
		if thread.DropMillis == 0 || thread.Source.SidecarId == nil {
			continue
		}
		place, _, err := self.resolve()
		if err != nil {
			return
		}
		if *thread.Source.SidecarId != place.Holder && version.WriterSidecarId != place.Holder {
			continue
		}
		fresh := func() bool {
			self.noticeLock.Lock()
			defer self.noticeLock.Unlock()
			if self.noticed[version.EntryId] {
				return false
			}
			if self.noticed == nil {
				self.noticed = map[Id]bool{}
			}
			self.noticed[version.EntryId] = true
			return true
		}()
		if !fresh {
			continue
		}
		select {
		case self.wake <- struct{}{}:
		default:
		}
	}
}

// Reads a thread's repository again where it moved on since the last scan, so the sheet shows the work as it is now
// (§36.13's removed). A version this device wrote and the vault has yet to take is as good to go on from as any. False
// where the repository no longer holds what the thread names.
func (self *threadWorkHost) refreshDrop(ctx context.Context, decision *threadDecision) bool {
	store, version := decision.store, decision.version
	thread := version.Thread
	if version.Forked || thread.What == ThreadWhatWorkspace {
		return false
	}
	if held := self.containerOf(ctx, version); held != nil {
		// its path is one of the enclave's container, which reads it itself
		again := self.lookAgain(ctx, store, held.look, version)
		if again == nil {
			return false
		}
		decision.renew(again)
		return true
	}
	settings := store.Settings()
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: thread.Where.Repository, Settings: settings, Reader: self.reader})
	if err != nil || scan.Unverified != nil {
		return false
	}
	for _, finding := range scan.Findings {
		if finding.Key() != thread.Key() || finding.Unverified {
			continue
		}
		changed, err := store.changeReviewed(ctx, thread.Id, &version.EntryId, RecordSourceObserved, func(held *Thread) error {
			merged, _ := threadMergeFiling(held, finding, false, store.Now().UnixMilli(), settings)
			*held = *merged
			return nil
		})
		if err != nil || changed.EntryId == version.EntryId {
			return false
		}
		decision.renew(changed)
		return true
	}
	return false
}

// Goes on with version, as the sheet of a decision that found it first would: the person confirms the same words.
func (self *threadDecision) renew(version *ThreadVersion) {
	self.version = version
	self.preview.Title, self.preview.Revision = version.Thread.Title, threadReviewId(version.EntryId)
	self.preview.Untrusted = self.preview.Untrusted || version.Flagged
}

// Has the enclave read version's repository again, where the work there is no longer what the thread says and no run is
// there whose end would say so, and answers how the thread stands since. nil where it names nothing there any more, or the
// enclave could not look: the review then shows what does.
func (self *threadWorkHost) lookAgain(ctx context.Context, store *ThreadStore, look func(ctx context.Context, thread *Thread) error, version *ThreadVersion) *ThreadVersion {
	if version.Forked || look(ctx, version.Thread) != nil {
		return nil
	}
	newest, syncErr, err := store.newest(ctx)
	if err != nil || syncErr != nil {
		return nil
	}
	again := newest[version.Thread.Id]
	if again == nil || again.Forked || !again.Thread.State.Counted() || again.EntryId == version.EntryId {
		return nil
	}
	return again
}

// Leaves the thread open with why its drop did not happen. The person's own later act wins.
func askDropAgain(ctx context.Context, store *ThreadStore, version *ThreadVersion, next string) error {
	_, err := store.changeReviewed(ctx, version.Thread.Id, &version.EntryId, RecordSourceObserved, func(thread *Thread) error {
		thread.DropMillis, thread.Next = 0, next
		thread.ActivityMillis = max(thread.ActivityMillis, store.Now().UnixMilli())
		return nil
	})
	return err
}

// A device's name in the member's signed config, or empty.
func (self *harnessSidecarThreads) deviceName(device Id) string {
	state, head, ok := self.sidecar.computeConfigHead()
	if !ok {
		return ""
	}
	table, err := head.Names()
	if err != nil {
		return ""
	}
	rows := []*bridge.SidecarRow{}
	for _, sidecarId := range state.SidecarIds() {
		rows = append(rows, state.SidecarRow(sidecarId))
	}
	names, err := ConfigNames(table, rows, state.TeamScopeLabels())
	if err != nil {
		return ""
	}
	return names[device]
}

// Whether a device may record this member's own drop: one of the member's that can take their approval.
func (self *harnessSidecarThreads) dropAsker(device Id) bool {
	place, _, err := self.archivePlace()
	if err != nil {
		return false
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return false
	}
	authority, err := NewMemberHarnessConfigAuthority(follower.Client().State())
	if err != nil {
		return false
	}
	member, ok := authority.Member(device)
	return ok && member == place.Member && authority.ApprovalCapable(device)
}
